//! Core `tracing_subscriber::Layer` extracting spans, correlation IDs, mandatory redaction,
//! Alphonso-scoped flight-ring capture, runtime gap detection, and multi-sink dispatch.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::crash::{pop_active_span, push_active_span};
use crate::gaps::{detect_record_gaps, detect_span_latency_gap};
use crate::identity::{boottime_ns, monotonic_ns, realtime_ms};
use crate::record::{IcuRecord, Severity};
use crate::redact::{FieldValue, redact_field, redact_text};
use crate::sinks::emit_stderr;
use crate::snapshot_writer::IcuCore;

#[derive(Debug, Clone)]
struct SpanData {
    name: String,
    callsite: String,
    op_id: Option<String>,
    parent_op: Option<String>,
    start_mono_ns: u64,
    child_time_ns: u64,
    budget_us: Option<u64>,
}

/// Custom `tracing_subscriber::Layer` powering Alphonso ICU telemetry.
#[derive(Debug, Clone)]
pub(crate) struct IcuLayer {
    core: Arc<IcuCore>,
}

impl IcuLayer {
    #[must_use]
    pub(crate) fn new(core: Arc<IcuCore>) -> Self {
        Self { core }
    }
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    event_name: Option<String>,
    op_id: Option<String>,
    parent_op: Option<String>,
    budget_us: Option<u64>,
    fields: BTreeMap<String, FieldValue>,
}

impl FieldCollector {
    fn insert_str(&mut self, name: &str, value: String) {
        match name {
            "message" => self.message = Some(value),
            "event" => self.event_name = Some(value),
            "op_id" => {
                if !value.is_empty() {
                    self.op_id = Some(value);
                }
            }
            "parent_op" => {
                if !value.is_empty() {
                    self.parent_op = Some(value);
                }
            }
            _ => {
                self.fields.insert(name.to_owned(), FieldValue::Str(value));
            }
        }
    }
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert_str(field.name(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert_str(field.name(), value.to_owned());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "budget_us" && value > 0 {
            self.budget_us = u64::try_from(value).ok();
            return;
        }
        self.fields
            .insert(field.name().to_owned(), FieldValue::Int(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "budget_us" {
            self.budget_us = Some(value);
            return;
        }
        self.fields
            .insert(field.name().to_owned(), FieldValue::Uint(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields
            .insert(field.name().to_owned(), FieldValue::Float(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), FieldValue::Bool(value));
    }
}

impl<S> Layer<S> for IcuLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        // Capture DEBUG+ from Alphonso crates into the flight ring; defer third-party crates to EnvFilter.
        if metadata.target().starts_with("alphonso_") && *metadata.level() <= Level::DEBUG {
            return Interest::always();
        }
        self.core
            .sink_filter
            .read()
            .map(|f| Layer::<S>::register_callsite(&*f, metadata))
            .unwrap_or_else(|_| Interest::never())
    }

    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        let filter_max = self
            .core
            .sink_filter
            .read()
            .ok()
            .and_then(|f| Layer::<S>::max_level_hint(&*f))
            .unwrap_or(tracing::metadata::LevelFilter::INFO);
        Some(filter_max.max(tracing::metadata::LevelFilter::DEBUG))
    }

    fn enabled(&self, metadata: &Metadata<'_>, ctx: Context<'_, S>) -> bool {
        if metadata.target().starts_with("alphonso_") && *metadata.level() <= Level::DEBUG {
            return true;
        }
        self.core
            .sink_filter
            .read()
            .map(|f| Layer::enabled(&*f, metadata, ctx))
            .unwrap_or(false)
    }

    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut collector = FieldCollector::default();
        attrs.record(&mut collector);
        let meta = attrs.metadata();
        let raw_callsite = match (meta.file(), meta.line()) {
            (Some(f), Some(l)) => format!("{f}:{l}"),
            _ => meta.target().to_owned(),
        };
        let data = SpanData {
            name: meta.name().to_owned(),
            callsite: redact_text(&raw_callsite, &self.core.policy),
            op_id: collector.op_id,
            parent_op: collector.parent_op,
            start_mono_ns: monotonic_ns(),
            child_time_ns: 0,
            budget_us: collector.budget_us,
        };
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(data);
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let mut collector = FieldCollector::default();
        values.record(&mut collector);
        if let Some(span) = ctx.span(id)
            && let Some(data) = span.extensions_mut().get_mut::<SpanData>()
        {
            if let Some(op) = collector.op_id {
                data.op_id = Some(op);
            }
            if let Some(pop) = collector.parent_op {
                data.parent_op = Some(pop);
            }
            if let Some(budget) = collector.budget_us {
                data.budget_us = Some(budget);
            }
        }
    }

    fn on_enter(&self, id: &Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let (name, op_id) = span
                .extensions()
                .get::<SpanData>()
                .map(|d| (d.name.clone(), d.op_id.clone()))
                .unwrap_or_else(|| (span.metadata().name().to_owned(), None));
            push_active_span(name, op_id);
        }
    }

    fn on_exit(&self, _id: &Id, _ctx: Context<'_, S>) {
        pop_active_span();
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let closed_data = span.extensions().get::<SpanData>().cloned();
        let Some(data) = closed_data else {
            return;
        };
        let total_ns = monotonic_ns().saturating_sub(data.start_mono_ns);

        if let Some(parent) = span.parent()
            && let Some(parent_data) = parent.extensions_mut().get_mut::<SpanData>()
        {
            parent_data.child_time_ns = parent_data.child_time_ns.saturating_add(total_ns);
        }

        if let Some(budget_us) = data.budget_us {
            let total_us = total_ns / 1_000;
            let child_us = data.child_time_ns / 1_000;
            if let Some(gap) = detect_span_latency_gap(
                &self.core.identity.proc_name,
                &data.name,
                &data.callsite,
                total_us,
                child_us,
                budget_us,
                realtime_ms(),
            ) && let Ok(mut pending) = self.core.pending_gaps.lock()
                && pending.len() < 512
            {
                pending.push(gap);
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        let severity = Severity::from_tracing(meta.level());
        let is_alphonso = meta.target().starts_with("alphonso_");
        let sink_enabled = self
            .core
            .sink_filter
            .read()
            .map(|f| Layer::enabled(&*f, meta, ctx.clone()))
            .unwrap_or(true);
        let ring_capture = is_alphonso && severity >= Severity::Debug;

        // Drop non-Alphonso events that are disabled by EnvFilter before doing any work.
        if !sink_enabled && !ring_capture {
            return;
        }

        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        let callsite = match (meta.file(), meta.line()) {
            (Some(f), Some(l)) => Some(redact_text(&format!("{f}:{l}"), &self.core.policy)),
            _ => None,
        };

        let mut span_stack = Vec::new();
        let mut inherited_op: Option<String> = None;
        let mut inherited_parent_op: Option<String> = None;
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(data) = span.extensions().get::<SpanData>() {
                    span_stack.push(data.name.clone());
                    if data.op_id.is_some() {
                        inherited_op.clone_from(&data.op_id);
                    }
                    if data.parent_op.is_some() {
                        inherited_parent_op.clone_from(&data.parent_op);
                    }
                } else {
                    span_stack.push(span.metadata().name().to_owned());
                }
            }
        }

        let op_id = collector.op_id.or(inherited_op);
        let parent_op = collector
            .parent_op
            .or(inherited_parent_op)
            .or_else(|| self.core.identity.parent_op_id.clone());

        // Mandatory always-on privacy redaction BEFORE any sink or ring buffer sees the record.
        let message = redact_text(
            collector.message.as_deref().unwrap_or(""),
            &self.core.policy,
        );
        let mut redacted_fields = BTreeMap::new();
        for (k, v) in collector.fields {
            redacted_fields.insert(k.clone(), redact_field(&k, v, &self.core.policy));
        }

        let mut record = IcuRecord::new(
            &self.core.identity,
            realtime_ms(),
            monotonic_ns(),
            boottime_ns(),
            severity,
            meta.target(),
            message,
        );
        record.event = collector.event_name;
        record.callsite = callsite;
        record.op_id = op_id;
        record.parent_op = parent_op;
        record.span_stack = span_stack;
        record.fields = redacted_fields;

        self.core.events_counter.inc();
        if record.event.as_deref() == Some("icu.invariant.violated") {
            self.core.invariants_counter.inc();
        }

        // Run pure runtime blind-spot gap detectors (non-reentrant).
        if is_alphonso && record.event.as_deref() != Some("icu.gap.detected") {
            let detected = detect_record_gaps(&record);
            if !detected.is_empty()
                && let Ok(mut pending) = self.core.pending_gaps.lock()
            {
                for gap in detected {
                    if pending.len() < 512 {
                        pending.push(gap);
                    }
                }
            }
        }

        // Emit to durable/configured sinks first so ring-only DEBUG moves `record` without cloning.
        if sink_enabled {
            let mut journald_ok = false;
            if let Some(ref journald) = self.core.journald {
                journald_ok = journald.emit(&record).is_ok();
            }
            if (!journald_ok && self.core.use_fmt_stderr) || self.core.tee_stderr {
                emit_stderr(&record);
            }
            if let Some(ref jsonl) = self.core.jsonl {
                let _ = jsonl.emit(&record);
            }
        }

        if ring_capture
            && let Ok(mut ring) = self.core.ring.lock()
        {
            let evicted = ring.push(record);
            if evicted > 0 {
                self.core.ring_evicted_counter.inc_by(evicted as u64);
            }
        }
    }
}

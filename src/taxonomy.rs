//! Compact sorted event taxonomy (`O(log N)` binary search) and naming-grammar validator.
//!
//! Every structured event emitted across Alphonso Desktop must match
//! `<domain>.<subject>[.<past_tense_verb>]` within the 18 closed domains and
//! appear in [`EVENTS`].

use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::record::Severity;

/// Closed set of 19 allowed event domain prefixes.
pub const DOMAINS: &[&str] = &[
    "app", "comp", "config", "dbus", "greeter", "icu", "input", "ipc", "lock", "notify", "polkit",
    "portal", "render", "seat", "session", "shell", "store", "ui", "xwm",
];

/// Strictly sorted registry of `(event_name, nominal_severity)` pairs for `O(log N)` lookup.
pub const EVENTS: &[(&str, Severity)] = &[
    ("app.lifecycle.changed", Severity::Info),
    ("comp.backend.selected", Severity::Info),
    ("comp.client.connected", Severity::Debug),
    ("comp.client.disconnected", Severity::Debug),
    ("comp.client.protocol_error", Severity::Warn),
    ("comp.drm.flip_watchdog_fired", Severity::Warn),
    ("comp.output.hotplugged", Severity::Info),
    ("comp.output.removed", Severity::Info),
    ("comp.vt.switched", Severity::Info),
    ("comp.xwayland.failed", Severity::Warn),
    ("comp.xwayland.ready", Severity::Info),
    ("config.schema.defaulted", Severity::Debug),
    ("config.schema.loaded", Severity::Debug),
    ("config.schema.noop_skipped", Severity::Debug),
    ("config.schema.parse_failed", Severity::Warn),
    ("config.schema.reloaded", Severity::Info),
    ("config.schema.written", Severity::Debug),
    ("dbus.call.completed", Severity::Debug),
    ("dbus.call.failed", Severity::Warn),
    ("dbus.call.timed_out", Severity::Warn),
    ("dbus.connection.reconnected", Severity::Info),
    ("greeter.auth.errored", Severity::Warn),
    ("greeter.auth.failed", Severity::Info),
    ("greeter.auth.rate_limited", Severity::Info),
    ("greeter.auth.succeeded", Severity::Info),
    ("greeter.login.started", Severity::Info),
    ("icu.anomaly.detected", Severity::Warn),
    ("icu.bound.exceeded", Severity::Error),
    ("icu.bound.warning", Severity::Warn),
    ("icu.bundle.written", Severity::Info),
    ("icu.filter.reloaded", Severity::Info),
    ("icu.gap.detected", Severity::Debug),
    ("icu.invariant.violated", Severity::Error),
    ("icu.lock.contended", Severity::Warn),
    ("icu.loop.stalled", Severity::Warn),
    ("icu.process.panicked", Severity::Error),
    ("icu.process.started", Severity::Info),
    ("icu.process.stopped", Severity::Info),
    ("input.device.added", Severity::Info),
    ("input.device.removed", Severity::Info),
    ("input.quirks.loaded", Severity::Info),
    ("input.xkb.compiled", Severity::Info),
    ("ipc.message.failed", Severity::Warn),
    ("ipc.message.sent", Severity::Debug),
    ("lock.output.uncovered", Severity::Warn),
    ("lock.surface.crashed", Severity::Error),
    ("lock.transition.applied", Severity::Info),
    ("lock.transition.rejected", Severity::Warn),
    ("notify.toast.delivered", Severity::Debug),
    ("polkit.auth.completed", Severity::Info),
    ("portal.request.completed", Severity::Info),
    ("render.adapter.selected", Severity::Info),
    ("render.backend.fell_back", Severity::Warn),
    ("render.dmabuf.import_failed", Severity::Warn),
    ("render.scanout.fell_back", Severity::Warn),
    ("render.syncobj.timed_out", Severity::Warn),
    ("seat.backend.selected", Severity::Info),
    ("seat.device.revoked", Severity::Warn),
    ("seat.session.paused", Severity::Info),
    ("seat.session.resumed", Severity::Info),
    ("session.child_log.dropped", Severity::Warn),
    ("session.env.exported", Severity::Info),
    ("session.idle.timers_rebuilt", Severity::Info),
    ("session.phase.completed", Severity::Info),
    ("session.power.resumed", Severity::Info),
    ("session.power.sleep_prepared", Severity::Info),
    ("session.ready", Severity::Info),
    ("session.service.backing_off", Severity::Warn),
    ("session.service.exited", Severity::Warn),
    ("session.service.restart_storm", Severity::Error),
    ("session.service.retry_exhausted", Severity::Error),
    ("session.service.spawned", Severity::Info),
    ("session.shutdown.completed", Severity::Info),
    ("session.startup.started", Severity::Info),
    ("shell.surface.ready", Severity::Info),
    ("store.appstream.loaded", Severity::Info),
    ("store.appstream.parse_failed", Severity::Warn),
    ("store.catalog.fallback_activated", Severity::Warn),
    ("store.catalog.merged", Severity::Info),
    ("store.command.completed", Severity::Info),
    ("store.command.failed", Severity::Error),
    ("store.list.completed", Severity::Info),
    ("store.search.completed", Severity::Info),
    ("store.snapd.connected", Severity::Info),
    ("store.snapd.request_completed", Severity::Debug),
    ("store.snapd.request_failed", Severity::Warn),
    ("store.ui.build_failed", Severity::Warn),
    ("store.ui.built", Severity::Debug),
    ("ui.redraw.rate_exceeded", Severity::Warn),
    ("ui.surface.configured", Severity::Debug),
    ("ui.update.slow", Severity::Warn),
    ("xwm.process.crashed", Severity::Error),
    ("xwm.process.ready", Severity::Info),
    ("xwm.process.spawned", Severity::Info),
    ("xwm.x11.errored", Severity::Warn),
];

/// Looks up an event's nominal [`Severity`] in `O(log N)` time.
#[must_use]
pub fn lookup_event(name: &str) -> Option<Severity> {
    EVENTS
        .binary_search_by_key(&name, |&(ev, _)| ev)
        .ok()
        .map(|idx| EVENTS[idx].1)
}

/// Validates event name grammar (`<domain>.<subject>[.<verb>]`) and registry membership.
///
/// # Errors
///
/// Returns [`IcuErrorKind::Taxonomy`] when the name violates grammar or is unregistered.
pub fn validate_event_name(name: &str) -> IcuResult<Severity> {
    let mut parts = name.split('.');
    let domain = parts.next().unwrap_or("");
    if DOMAINS.binary_search(&domain).is_err() {
        return Err(IcuError::new(
            IcuErrorKind::Taxonomy,
            format!("event '{name}' has unknown domain '{domain}'"),
        ));
    }
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() || rest.len() > 2 {
        return Err(IcuError::new(
            IcuErrorKind::Taxonomy,
            format!("event '{name}' must have 2 or 3 dot-separated segments"),
        ));
    }
    for seg in &rest {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(IcuError::new(
                IcuErrorKind::Taxonomy,
                format!("event '{name}' contains invalid segment '{seg}'"),
            ));
        }
    }
    lookup_event(name).ok_or_else(|| {
        IcuError::new(
            IcuErrorKind::Taxonomy,
            format!("event '{name}' is not registered in taxonomy::EVENTS"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_and_events_are_strictly_sorted_unique_and_valid() {
        for pair in DOMAINS.windows(2) {
            assert!(pair[0] < pair[1], "DOMAINS unsorted: {} >= {}", pair[0], pair[1]);
        }
        for pair in EVENTS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "EVENTS unsorted: {} >= {}", pair[0].0, pair[1].0);
        }
        for &(name, expected) in EVENTS {
            assert_eq!(validate_event_name(name).ok(), Some(expected));
        }
    }

    #[test]
    fn unknown_and_malformed_events_are_rejected() {
        assert!(validate_event_name("unknown.foo.bar").is_err());
        assert!(validate_event_name("session.Unregistered.Event").is_err());
        assert!(validate_event_name("session.not.registered").is_err());
        assert!(validate_event_name("session").is_err());
    }
}

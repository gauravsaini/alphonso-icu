//! Integration test verifying pure-Rust systemd journal native wire protocol over
//! a real local `UnixDatagram` socket (inline datagram + multiline + oversized `memfd` `SCM_RIGHTS`).

#![cfg(feature = "enabled")]
#![expect(clippy::expect_used, reason = "integration test assertions")]

use std::fs;
use std::io::{IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;

use alphonso_icu::identity::{EnvSnapshot, identity_from};
use alphonso_icu::record::{IcuRecord, Severity};
use alphonso_icu::sinks::JournaldSink;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

#[test]
fn journald_sink_sends_inline_multiline_and_oversized_memfd_datagrams() {
    let dir = std::env::temp_dir().join(format!("alphonso-icu-jwire-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let sock_path = dir.join("journal.sock");

    let server = UnixDatagram::bind(&sock_path).expect("bind mock journald socket");
    let sink = JournaldSink::connect(&sock_path).expect("connect JournaldSink");

    let id = identity_from(
        &EnvSnapshot::default(),
        "alphonso-comp",
        "0.1.0",
        101,
        "boot-xyz",
        "sess-abc",
    );

    // 1. Inline single-line + multiline message.
    let mut rec = IcuRecord::new(
        &id,
        1_700_000_000_000,
        5_000,
        5_000,
        Severity::Info,
        "alphonso_comp::runtime",
        "first line\nsecond line",
    );
    rec.event = Some("comp.backend.selected".to_owned());
    rec.op_id = Some("op-123".to_owned());
    sink.emit(&rec).expect("emit inline record");

    let mut buf = vec![0_u8; 8192];
    let n = server.recv(&mut buf).expect("recv inline datagram");
    let wire = &buf[..n];
    let wire_lossy = String::from_utf8_lossy(wire);
    assert!(wire_lossy.contains("PRIORITY=6\n"));
    assert!(wire_lossy.contains("ALPHONSO_EVENT=comp.backend.selected\n"));
    assert!(wire_lossy.contains("ALPHONSO_OP_ID=op-123\n"));
    assert!(wire_lossy.contains("ALPHONSO_SESSION_ID=sess-abc\n"));
    // Multiline MESSAGE uses binary length-prefixed framing.
    let mut expected_msg = Vec::new();
    expected_msg.extend_from_slice(b"MESSAGE\n");
    expected_msg.extend_from_slice(&(22_u64).to_le_bytes());
    expected_msg.extend_from_slice(b"first line\nsecond line\n");
    assert!(
        wire.windows(expected_msg.len()).any(|w| w == expected_msg.as_slice()),
        "expected length-prefixed multiline MESSAGE frame"
    );

    // 2. Oversized > 60 KiB payload switches to sealed memfd + SCM_RIGHTS.
    let big_msg = "A".repeat(70 * 1024);
    let big_rec = IcuRecord::new(
        &id,
        1_700_000_000_100,
        6_000,
        6_000,
        Severity::Warn,
        "alphonso_comp::runtime",
        big_msg,
    );
    sink.emit(&big_rec).expect("emit oversized memfd record");

    let mut recv_buf = [0_u8; 64];
    let mut iov = [IoSliceMut::new(&mut recv_buf)];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut anc = RecvAncillaryBuffer::new(&mut cmsg_space);
    let _res = recvmsg(server.as_fd(), &mut iov, &mut anc, RecvFlags::empty())
        .expect("recvmsg SCM_RIGHTS");

    let mut received_fd = None;
    for msg in anc.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = msg {
            for fd in fds {
                received_fd = Some(fd);
            }
        }
    }
    let fd = received_fd.expect("expected memfd via SCM_RIGHTS");
    let mut file = fs::File::from(fd);
    let mut contents = String::new();
    file.read_to_string(&mut contents).expect("read memfd");
    assert!(contents.contains("PRIORITY=4\n"));
    assert!(contents.len() > 70 * 1024);

    let _ = fs::remove_dir_all(&dir);
}

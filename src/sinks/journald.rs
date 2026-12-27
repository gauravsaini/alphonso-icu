//! Pure-Rust systemd journal native datagram sink with `memfd` + `SCM_RIGHTS` fallback
//! and automatic single-shot reconnect on `systemd-journald` restarts.

use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, TryLockError};

use rustix::fs::{MemfdFlags, SealFlags, SeekFrom, fcntl_add_seals, memfd_create, seek};
use rustix::io::write as rustix_write;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::record::{IcuRecord, encode_journald_payload, to_journald_fields};

/// Standard Linux systemd journal native socket path.
pub const DEFAULT_JOURNALD_SOCKET: &str = "/run/systemd/journal/socket";
/// Datagram payload threshold above which `memfd` + `SCM_RIGHTS` is used (`60 KiB`).
pub const MAX_INLINE_DATAGRAM_BYTES: usize = 60 * 1024;

/// Pure-Rust sink transmitting [`IcuRecord`] frames over systemd's native journal socket.
#[derive(Debug)]
pub struct JournaldSink {
    socket: Mutex<UnixDatagram>,
    socket_path: PathBuf,
}

impl JournaldSink {
    /// Connects to `/run/systemd/journal/socket` if present on this host.
    #[must_use]
    pub fn try_default() -> Option<Self> {
        let path = Path::new(DEFAULT_JOURNALD_SOCKET);
        if !path.exists() {
            return None;
        }
        Self::connect(path).ok()
    }

    /// Connects a `SOCK_DGRAM` Unix socket to `socket_path`.
    ///
    /// # Errors
    ///
    /// Returns [`IcuErrorKind::Journald`] when socket creation or connection fails.
    pub fn connect(socket_path: impl AsRef<Path>) -> IcuResult<Self> {
        let path = socket_path.as_ref().to_path_buf();
        let socket = open_connected(&path)?;
        Ok(Self {
            socket: Mutex::new(socket),
            socket_path: path,
        })
    }

    /// Encodes and sends one redacted [`IcuRecord`] to systemd-journald.
    ///
    /// Reconnects once if `systemd-journald` restarted (`ECONNREFUSED`/`ENOTCONN`).
    ///
    /// # Errors
    ///
    /// Returns [`IcuErrorKind::Journald`] when transmission fails even after reconnect.
    pub fn emit(&self, record: &IcuRecord) -> IcuResult<()> {
        let payload = encode_journald_payload(&to_journald_fields(record));
        self.send_payload(&payload)
    }

    /// Best-effort non-blocking emit used inside the panic hook (never deadlocks).
    pub(crate) fn try_emit_nonblocking(&self, record: &IcuRecord) {
        let payload = encode_journald_payload(&to_journald_fields(record));
        let guard = match self.socket.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let _ = send_over_socket(&guard, &payload);
    }

    /// Sends a pre-encoded systemd journal native payload, using `memfd` + `SCM_RIGHTS`
    /// whenever the payload exceeds [`MAX_INLINE_DATAGRAM_BYTES`] or returns `EMSGSIZE`.
    ///
    /// # Errors
    ///
    /// Returns [`IcuErrorKind::Journald`] if transmission fails.
    pub fn send_payload(&self, payload: &[u8]) -> IcuResult<()> {
        let mut guard = self
            .socket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match send_over_socket(&guard, payload) {
            Ok(()) => Ok(()),
            Err(_) => {
                // Single-shot reconnect in case systemd-journald restarted.
                if let Ok(fresh) = open_connected(&self.socket_path) {
                    *guard = fresh;
                    return send_over_socket(&guard, payload);
                }
                Err(IcuError::new(
                    IcuErrorKind::Journald,
                    format!(
                        "journald send and reconnect failed for {}",
                        self.socket_path.display()
                    ),
                ))
            }
        }
    }
}

fn open_connected(path: &Path) -> IcuResult<UnixDatagram> {
    let socket = UnixDatagram::unbound().map_err(|err| {
        IcuError::with_source(
            IcuErrorKind::Journald,
            format!("failed creating UnixDatagram for journald: {err}"),
            err,
        )
    })?;
    socket.connect(path).map_err(|err| {
        IcuError::with_source(
            IcuErrorKind::Journald,
            format!("failed connecting journald socket {}: {err}", path.display()),
            err,
        )
    })?;
    let _ = socket.set_nonblocking(true);
    Ok(socket)
}

fn send_over_socket(socket: &UnixDatagram, payload: &[u8]) -> IcuResult<()> {
    if payload.len() <= MAX_INLINE_DATAGRAM_BYTES {
        match socket.send(payload) {
            Ok(_) => return Ok(()),
            Err(err) if is_msg_too_large(&err) => {}
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) => {
                return Err(IcuError::with_source(
                    IcuErrorKind::Journald,
                    format!("journald inline datagram send failed: {err}"),
                    err,
                ));
            }
        }
    }
    send_via_memfd(socket, payload)
}

fn send_via_memfd(socket: &UnixDatagram, payload: &[u8]) -> IcuResult<()> {
    let fd = memfd_create(
        c"alphonso-icu-journal",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .map_err(|err| {
        IcuError::new(
            IcuErrorKind::Journald,
            format!("journald memfd_create failed: {err}"),
        )
    })?;

    let mut offset = 0_usize;
    while offset < payload.len() {
        let written = rustix_write(&fd, &payload[offset..]).map_err(|err| {
            IcuError::new(
                IcuErrorKind::Journald,
                format!("journald memfd write failed: {err}"),
            )
        })?;
        if written == 0 {
            return Err(IcuError::new(
                IcuErrorKind::Journald,
                "short write populating journald memfd",
            ));
        }
        offset += written;
    }

    let _ = seek(&fd, SeekFrom::Start(0));
    let _ = fcntl_add_seals(
        &fd,
        SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
    );

    let empty_iov = [IoSlice::new(&[])];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut cmsg_space);
    let fds = [fd.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(IcuError::new(
            IcuErrorKind::Journald,
            "failed encoding SCM_RIGHTS ancillary buffer for journald",
        ));
    }
    match sendmsg(socket.as_fd(), &empty_iov, &mut control, SendFlags::NOSIGNAL) {
        Ok(_) | Err(rustix::io::Errno::AGAIN) => Ok(()),
        Err(err) => Err(IcuError::new(
            IcuErrorKind::Journald,
            format!("journald SCM_RIGHTS sendmsg failed: {err}"),
        )),
    }
}

fn is_msg_too_large(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(rustix::io::Errno::MSGSIZE.raw_os_error())
}

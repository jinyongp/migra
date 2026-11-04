//! Real framing wrapper over an in-memory fragmented peer; no socket/TLS/DB.
use super::*;
use std::{sync::atomic::AtomicUsize, task::Waker};
struct Peer {
    bytes: Vec<u8>,
    position: usize,
    chunk: usize,
    yields: bool,
    pending: bool,
    writes: Vec<u8>,
    flushes: usize,
    bindings: Arc<AtomicUsize>,
}
impl Peer {
    fn new(bytes: Vec<u8>, chunk: usize, yields: bool) -> Self {
        Self {
            bytes,
            position: 0,
            chunk,
            yields,
            pending: yields,
            writes: vec![],
            flushes: 0,
            bindings: Arc::new(AtomicUsize::new(0)),
        }
    }
}
impl AsyncRead for Peer {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending {
            this.pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let count = (this.bytes.len() - this.position)
            .min(this.chunk)
            .min(output.remaining());
        output.put_slice(&this.bytes[this.position..this.position + count]);
        this.position += count;
        this.pending = this.yields;
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().writes.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flushes += 1;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl TlsStream for Peer {
    fn channel_binding(&self) -> ChannelBinding {
        self.bindings.fetch_add(1, Ordering::SeqCst);
        ChannelBinding::none()
    }
}
fn message(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind];
    bytes.extend_from_slice(&(payload.len() as u32 + 4).to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn collect(stream: &mut FrameStream<Peer>, capacity: usize) -> (Vec<u8>, Option<io::Error>) {
    let mut result = Vec::new();
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..20000 {
        let mut buffer = vec![0; capacity];
        let mut output = ReadBuf::new(&mut buffer);
        match Pin::new(&mut *stream).poll_read(&mut context, &mut output) {
            Poll::Pending => continue,
            Poll::Ready(Err(error)) => return (result, Some(error)),
            Poll::Ready(Ok(())) if output.filled().is_empty() => return (result, None),
            Poll::Ready(Ok(())) => result.extend_from_slice(output.filled()),
        }
    }
    panic!("bounded in-memory peer did not complete");
}
#[test]
fn fragmented_headers_and_payloads_remain_byte_exact_across_pending_and_small_buffers() {
    let bytes: Vec<_> = [
        message(b'R', &[0, 0, 0, 0]),
        message(b'1', &[]),
        message(b'D', &vec![7; 1024]),
        message(b'Z', b"I"),
    ]
    .concat();
    for fragment in [1, 3, 5, 64] {
        for capacity in [1, 4, 33] {
            for yields in [false, true] {
                let state = Arc::new(SessionState::new());
                let mut stream = FrameStream::new(
                    Peer::new(bytes.clone(), fragment, yields),
                    state.clone(),
                    2048,
                    8192,
                );
                let (observed, error) = collect(&mut stream, capacity);
                assert!(error.is_none());
                assert_eq!(observed, bytes);
                assert!(!state.poisoned.load(Ordering::Acquire));
                assert_eq!(state.read_failure.load(Ordering::Acquire), 0);
            }
        }
    }
}
#[test]
fn peer_declared_giant_frames_are_rejected_before_forwarding_the_header_or_reading_payload() {
    let mut header = vec![b'D'];
    header.extend_from_slice(&i32::MAX.to_be_bytes());
    let state = Arc::new(SessionState::new());
    let mut stream = FrameStream::new(Peer::new(header, 5, false), state.clone(), 65536, 131072);
    let (bytes, error) = collect(&mut stream, 32);
    assert!(error.is_some());
    assert!(bytes.is_empty());
    assert_eq!(stream.inner.position, 5);
    assert_eq!(state.read_failure.load(Ordering::Acquire), READ_BUDGET);
    assert!(state.poisoned.load(Ordering::Acquire));
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut context, b"must not dispatch"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut context),
        Poll::Ready(Err(_))
    ));
    assert!(stream.inner.writes.is_empty());
    assert_eq!(stream.inner.flushes, 0);
    assert_eq!(state.read_failure.load(Ordering::Acquire), READ_BUDGET);
}
#[test]
fn cumulative_session_budget_keeps_prior_frames_but_never_promotes_an_extra_header() {
    let first = message(b'D', b"12345");
    let second = message(b'D', b"67890");
    let state = Arc::new(SessionState::new());
    let mut stream = FrameStream::new(
        Peer::new([first.clone(), second].concat(), 2, true),
        state.clone(),
        16,
        16,
    );
    let (bytes, error) = collect(&mut stream, 64);
    assert!(error.is_some());
    assert_eq!(bytes, first);
    assert_eq!(stream.inner.position, 15);
    assert_eq!(state.read_failure.load(Ordering::Acquire), READ_BUDGET);
}
#[test]
fn truncated_or_invalid_framing_is_not_silently_accepted_as_a_complete_response() {
    for bytes in [
        vec![b'D', 0, 0],
        vec![b'D', 0, 0, 0, 3],
        vec![b'D', 255, 255, 255, 255],
        vec![b'D', 0, 0, 0, 8, 1, 2],
    ] {
        let state = Arc::new(SessionState::new());
        let mut stream = FrameStream::new(Peer::new(bytes, 2, false), state.clone(), 64, 128);
        let (_, error) = collect(&mut stream, 8);
        assert!(error.is_some());
        assert_eq!(state.read_failure.load(Ordering::Acquire), READ_INVALID);
        assert!(state.poisoned.load(Ordering::Acquire));
    }
}
#[test]
fn empty_reads_do_not_consume_peer_bytes_and_channel_binding_delegates_to_the_original_tls_stream()
{
    let state = Arc::new(SessionState::new());
    let mut stream = FrameStream::new(Peer::new(message(b'Z', b"I"), 64, false), state, 64, 128);
    let mut context = Context::from_waker(Waker::noop());
    let mut bytes = [];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut context, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.inner.position, 0);
    let _binding = stream.channel_binding();
    assert_eq!(stream.inner.bindings.load(Ordering::SeqCst), 1);
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut context, b"literal transport bytes"),
        Poll::Ready(Ok(23))
    ));
    assert_eq!(stream.inner.writes, b"literal transport bytes");
}

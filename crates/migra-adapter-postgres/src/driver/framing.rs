//! Check decrypted PostgreSQL backend lengths before forwarding headers to the
//! upstream decoder, which otherwise reserves according to peer-declared size.
use super::*;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};

pub(super) const READ_BUDGET: u8 = 1;
pub(super) const READ_INVALID: u8 = 2;
pub(super) struct Factory {
    inner: MakeRustlsConnect,
    state: Arc<SessionState>,
    frame: usize,
    total: u64,
}
impl Factory {
    pub(super) fn new(
        inner: MakeRustlsConnect,
        state: Arc<SessionState>,
        frame: usize,
        total: u64,
    ) -> Self {
        Self {
            inner,
            state,
            frame,
            total,
        }
    }
}
pub struct Connector<C> {
    inner: C,
    state: Arc<SessionState>,
    frame: usize,
    total: u64,
}
pub struct FrameStream<T> {
    inner: T,
    state: Arc<SessionState>,
    frame: usize,
    total: u64,
    header: [u8; 5],
    read: usize,
    sent: usize,
    checked: bool,
    payload: usize,
}
impl<T> FrameStream<T> {
    pub(super) fn new(inner: T, state: Arc<SessionState>, frame: usize, total: u64) -> Self {
        Self {
            inner,
            state,
            frame,
            total,
            header: [0; 5],
            read: 0,
            sent: 0,
            checked: false,
            payload: 0,
        }
    }
    fn reject(&self, kind: u8) -> io::Error {
        let _ =
            self.state
                .read_failure
                .compare_exchange(0, kind, Ordering::AcqRel, Ordering::Acquire);
        self.state.poisoned.store(true, Ordering::Release);
        io::Error::new(
            io::ErrorKind::InvalidData,
            if kind == READ_BUDGET {
                "PostgreSQL response budget exceeded"
            } else {
                "Invalid PostgreSQL response framing"
            },
        )
    }
    fn reset(&mut self) {
        self.read = 0;
        self.sent = 0;
        self.checked = false;
        self.payload = 0;
    }
}
impl<S> MakeTlsConnect<S> for Factory
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = FrameStream<<MakeRustlsConnect as MakeTlsConnect<S>>::Stream>;
    type TlsConnect = Connector<<MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect>;
    type Error = <MakeRustlsConnect as MakeTlsConnect<S>>::Error;
    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        Ok(Connector {
            inner: <MakeRustlsConnect as MakeTlsConnect<S>>::make_tls_connect(
                &mut self.inner,
                domain,
            )?,
            state: self.state.clone(),
            frame: self.frame,
            total: self.total,
        })
    }
}
impl<S, C> TlsConnect<S> for Connector<C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: TlsConnect<S> + Send + 'static,
    C::Stream: Unpin + Send + 'static,
    C::Future: Send + 'static,
    C::Error: 'static,
{
    type Stream = FrameStream<C::Stream>;
    type Error = C::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;
    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let stream = self.inner.connect(stream).await?;
            Ok(FrameStream::new(stream, self.state, self.frame, self.total))
        })
    }
}
impl<T: TlsStream + Unpin> TlsStream for FrameStream<T> {
    fn channel_binding(&self) -> ChannelBinding {
        self.inner.channel_binding()
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for FrameStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.state.read_failure.load(Ordering::Acquire) != 0 {
            return Poll::Ready(Err(this.reject(READ_INVALID)));
        }
        while this.read < 5 {
            let needed = 5 - this.read;
            if this.total < needed as u64 {
                return Poll::Ready(Err(this.reject(READ_BUDGET)));
            }
            let mut header = ReadBuf::new(&mut this.header[this.read..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut header) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let count = header.filled().len();
                    if count == 0 {
                        return if this.read == 0 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(this.reject(READ_INVALID)))
                        };
                    }
                    this.read += count;
                    this.total -= count as u64;
                }
            }
        }
        if !this.checked {
            let length =
                i32::from_be_bytes(this.header[1..5].try_into().expect("four length bytes"));
            if length < 4 {
                return Poll::Ready(Err(this.reject(READ_INVALID)));
            }
            this.payload = length as usize - 4;
            if length as usize + 1 > this.frame || this.payload as u64 > this.total {
                return Poll::Ready(Err(this.reject(READ_BUDGET)));
            }
            this.checked = true;
        }
        if this.sent < 5 {
            let count = (5 - this.sent).min(output.remaining());
            output.put_slice(&this.header[this.sent..this.sent + count]);
            this.sent += count;
            if this.sent == 5 && this.payload == 0 {
                this.reset();
            }
            return Poll::Ready(Ok(()));
        }
        let count = this.payload.min(output.remaining()).min(16384);
        let mut payload = ReadBuf::new(output.initialize_unfilled_to(count));
        match Pin::new(&mut this.inner).poll_read(cx, &mut payload) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let count = payload.filled().len();
                if count == 0 {
                    return Poll::Ready(Err(this.reject(READ_INVALID)));
                }
                output.advance(count);
                this.payload -= count;
                this.total -= count as u64;
                if this.payload == 0 {
                    this.reset();
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for FrameStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.state.read_failure.load(Ordering::Acquire) != 0 {
            return Poll::Ready(Err(this.reject(READ_INVALID)));
        }
        Pin::new(&mut this.inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.state.read_failure.load(Ordering::Acquire) != 0 {
            return Poll::Ready(Err(this.reject(READ_INVALID)));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.state.read_failure.load(Ordering::Acquire) != 0 {
            return Poll::Ready(Err(this.reject(READ_INVALID)));
        }
        Pin::new(&mut this.inner).poll_write_vectored(cx, bytes)
    }
}

#[cfg(test)]
mod tests;

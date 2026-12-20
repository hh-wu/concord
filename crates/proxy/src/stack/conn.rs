use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use concord_common::Stream;
use concord_common::waiters::{Ticket, send_future};
use concord_netstack::{NetReadHalf, NetStream, NetWriteHalf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::util::lock;

use super::{Inner, Stack, datagram_cost};

pub struct TcpConn {
    pub(super) stream: NetStream,
    pub(super) active: Active,
}

/// Keeps the stack's count of live connections.
pub(crate) struct Active(pub(super) Arc<Stack>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TcpConn {
    pub(crate) fn into_split(self) -> (NetReadHalf, NetWriteHalf, Active) {
        let (read, write) = self.stream.into_split();
        (read, write, self.active)
    }

    pub fn poll_established(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_established(cx)
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Stream for TcpConn {
    concord_common::stream_policy!(stream;
        forward: direct;
        default: into_split, read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, into_tcp);
}

pub struct UdpPort {
    pub(super) stack: Arc<Stack>,
    pub(super) port: u16,
}

impl UdpPort {
    pub(crate) fn close(&self) {
        let mut inner = lock(&self.stack.inner);
        if let Some(mut slot) = inner.udp.remove(&self.port)
            && let Some(waker) = slot.waker.take()
        {
            waker.wake();
        }
        inner.send_wakers.wake_all();
    }

    pub(crate) async fn send_to(&self, data: &[u8], dst: SocketAddr) -> io::Result<()> {
        send_future(move |cx, ticket| self.poll_send_with(cx, ticket, data, dst)).await
    }

    pub(super) fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        data: &[u8],
        dst: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let port = self.port;
        let src = |inner: &Inner| Ok(SocketAddr::new(inner.local_for(dst.ip())?, port));
        self.stack.poll_send_udp(cx, ticket, data, src, dst)
    }

    pub(crate) fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut inner = lock(&self.stack.inner);
        inner.live()?;
        let Some(slot) = inner.udp.get_mut(&self.port) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        let Some((from, data)) = slot.queue.pop_front() else {
            slot.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        slot.queued_bytes -= datagram_cost(&data);
        let Some(dst) = buf.get_mut(..data.len()) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram larger than the buffer",
            )));
        };
        dst.copy_from_slice(&data);
        Poll::Ready(Ok((data.len(), from)))
    }
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        lock(&self.stack.inner).udp.remove(&self.port);
        self.stack.active.fetch_sub(1, Ordering::Relaxed);
    }
}

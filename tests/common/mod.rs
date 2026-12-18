//! A tokio TCP transport for integration tests: Direct TCP framing over a `TcpStream`.

use simsmb::Transport;
use simsmb::framing::{FrameDecoder, frame};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Largest message accepted from the server; must cover the client's `Limits::max_message_bytes`.
pub(crate) const MAX_MESSAGE: usize = 16 << 20;

#[derive(Debug)]
pub(crate) struct TcpTransport {
    stream: TcpStream,
    decoder: FrameDecoder,
}

impl TcpTransport {
    pub(crate) async fn connect(addr: &str) -> io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(Self { stream, decoder: FrameDecoder::new(MAX_MESSAGE) })
    }
}

impl Transport for TcpTransport {
    async fn send(&mut self, message: Vec<u8>) -> io::Result<()> {
        self.stream.write_all(&frame(&message).map_err(io::Error::other)?).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        let mut buf = vec![0; 64 * 1024];
        loop {
            if let Some(message) = self.decoder.next_message().map_err(io::Error::other)? {
                return Ok(message);
            }
            match self.stream.read(&mut buf).await? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => self.decoder.extend(&buf[..n]),
            }
        }
    }
}

//! [`MemoryTransport`]: a message transport connected to a shared [`MemoryServer`].

use super::{ConnectionId, Fault, MemoryServer};
use std::collections::VecDeque;
use std::future::{Future, Ready, ready};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// One client connection to a [`MemoryServer`], carrying unframed SMB messages.
///
/// `send` hands the message to [`MemoryServer::handle`] under the shared lock and queues the responses; `receive`
/// pops the next queued response. Both futures are ready immediately: no runtime is needed, and `receive` with no
/// response queued fails with `io::ErrorKind::WouldBlock` (or `UnexpectedEof` once the server has disconnected),
/// because the in-memory server never produces a response later on its own.
///
/// It has the shape of the client's `Transport` trait (`send(Vec<u8>)`, `receive() -> Vec<u8>`, both `Send`
/// futures). Dropping it closes the connection on the server.
#[derive(Debug)]
pub struct MemoryTransport {
    server: Arc<Mutex<MemoryServer>>,
    connection: ConnectionId,
    queue: VecDeque<Vec<u8>>,
}

fn lock(server: &Mutex<MemoryServer>) -> MutexGuard<'_, MemoryServer> {
    server.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remove the first queued fault matching `wanted`.
fn take_fault(server: &mut MemoryServer, wanted: Fault) -> bool {
    let faults = &mut server.state.faults;
    faults.iter().position(|&f| f == wanted).map(|i| faults.remove(i)).is_some()
}

impl MemoryTransport {
    pub(crate) fn new(server: Arc<Mutex<MemoryServer>>) -> Self {
        let connection = lock(&server).open_connection();
        Self { server, connection, queue: VecDeque::new() }
    }

    /// The connection this transport is bound to.
    #[must_use]
    pub fn connection(&self) -> ConnectionId {
        self.connection
    }

    /// The server this transport is connected to.
    #[must_use]
    pub fn server(&self) -> &Arc<Mutex<MemoryServer>> {
        &self.server
    }

    /// Responses queued and not yet received.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Deliver one message to the server synchronously.
    ///
    /// # Errors
    /// `BrokenPipe` after [`Fault::FailSend`] or once the server has disconnected.
    pub fn send_now(&mut self, message: &[u8]) -> io::Result<()> {
        let mut server = lock(&self.server);
        if take_fault(&mut server, Fault::FailSend) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "injected send failure"));
        }
        if !server.is_connected(self.connection) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "server closed the connection"));
        }
        let responses = server.handle(self.connection, message);
        self.queue.extend(responses);
        Ok(())
    }

    /// Take the next queued response synchronously.
    ///
    /// # Errors
    /// `ConnectionReset` after [`Fault::FailReceive`], `UnexpectedEof` when nothing is queued and the server has
    /// disconnected, `WouldBlock` when nothing is queued.
    pub fn receive_now(&mut self) -> io::Result<Vec<u8>> {
        let mut server = lock(&self.server);
        if take_fault(&mut server, Fault::FailReceive) {
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "injected receive failure"));
        }
        match self.queue.pop_front() {
            Some(message) => Ok(message),
            None if !server.is_connected(self.connection) => {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the connection"))
            }
            None => Err(io::Error::new(io::ErrorKind::WouldBlock, "no response queued")),
        }
    }

    /// Send one unframed SMB message (same signature as `Transport::send`).
    pub fn send(&mut self, message: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let result: Ready<_> = ready(self.send_now(&message));
        result
    }

    /// Receive one unframed SMB message (same signature as `Transport::receive`).
    pub fn receive(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send + use<> {
        ready(self.receive_now())
    }
}

impl Drop for MemoryTransport {
    fn drop(&mut self) {
        lock(&self.server).close_connection(self.connection);
    }
}

impl crate::Transport for MemoryTransport {
    fn send(&mut self, message: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send {
        MemoryTransport::send(self, message)
    }

    fn receive(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send {
        MemoryTransport::receive(self)
    }
}

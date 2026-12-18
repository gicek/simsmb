//! A step driver for running client workflows without an async runtime.

use super::client::Transport;
use crate::{Error, Result};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

/// What the caller of [`Driver::advance`] must do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<T> {
    /// Send this message (unframed) to the server, then receive one complete message and pass it to the next
    /// [`Driver::advance`] call.
    Send(Vec<u8>),
    /// Receive one more complete message from the server and pass it to the next [`Driver::advance`] call (the
    /// previous one was an interim response or an unsolicited notification).
    Receive,
    /// The workflow finished with this output.
    Done(T),
}

#[derive(Debug, Default)]
struct Slot {
    outgoing: Option<Vec<u8>>,
    incoming: Option<Vec<u8>>,
    waiting: bool,
}

fn lock(slot: &Mutex<Slot>) -> MutexGuard<'_, Slot> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The [`Transport`] a [`Driver`] hands to its workflow. `send` stores the message for the driver to return as
/// [`Step::Send`]; `receive` stays pending until the driver is given a message.
#[derive(Debug)]
pub struct DriverTransport {
    slot: Arc<Mutex<Slot>>,
}

impl Transport for DriverTransport {
    fn send(&mut self, message: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send {
        let slot = Arc::clone(&self.slot);
        async move {
            let mut slot = lock(&slot);
            if slot.outgoing.is_some() {
                return Err(io::Error::other("driver transport: second message sent before receiving"));
            }
            slot.outgoing = Some(message);
            Ok(())
        }
    }

    fn receive(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send {
        let slot = Arc::clone(&self.slot);
        std::future::poll_fn(move |_| {
            let mut slot = lock(&slot);
            match slot.incoming.take() {
                Some(message) => Poll::Ready(Ok(message)),
                None => {
                    slot.waiting = true;
                    Poll::Pending
                }
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    AwaitMessage,
    Finished,
}

/// Runs a client workflow step by step, for callers that do their own I/O (blocking sockets, event loops, FFI).
///
/// The workflow is any future built from the [`DriverTransport`] passed to the `start` closure, typically an async
/// block that connects a [`Client`](crate::Client) and performs some operations. The driver polls it with a no-op
/// waker; it must only wait on the driver transport.
///
/// Call [`Self::advance`] with `None` first, then with exactly one complete server message after every
/// [`Step::Send`] or [`Step::Receive`], until [`Step::Done`]. Calls out of that order fail with
/// [`Error::InvalidArgument`] and end the workflow.
///
/// ```no_run
/// use simsmb::{Client, ClientConfig, Credentials, Driver, Step, SystemEnvironment};
/// # fn exchange(_: Option<Vec<u8>>) -> Vec<u8> { unimplemented!() }
/// let config = ClientConfig::new("server", Credentials::new("user", "password"));
/// let mut driver = Driver::new(|transport| async move {
///     let mut client = Client::connect(config, transport, SystemEnvironment).await?;
///     client.list_shares().await
/// });
/// let mut step = driver.advance(None)?;
/// let shares = loop {
///     step = match step {
///         Step::Send(request) => driver.advance(Some(exchange(Some(request))))?,
///         Step::Receive => driver.advance(Some(exchange(None)))?,
///         Step::Done(result) => break result?,
///     };
/// };
/// # Ok::<_, simsmb::Error>(())
/// ```
pub struct Driver<F: Future> {
    future: Pin<Box<F>>,
    slot: Arc<Mutex<Slot>>,
    state: State,
}

impl<F: Future> fmt::Debug for Driver<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver").field("state", &self.state).finish_non_exhaustive()
    }
}

impl<F: Future> Driver<F> {
    /// Build the workflow from the transport it must use. Nothing runs until the first [`Self::advance`].
    pub fn new(start: impl FnOnce(DriverTransport) -> F) -> Self {
        let slot = Arc::new(Mutex::new(Slot::default()));
        let future = Box::pin(start(DriverTransport { slot: Arc::clone(&slot) }));
        Self { future, slot, state: State::Start }
    }

    /// Run the workflow until it needs I/O or finishes.
    ///
    /// # Errors
    /// [`Error::InvalidArgument`] if called out of order (a message before the first step or after `Done`, or no
    /// message after `Send`/`Receive`), if the workflow waits on something other than the driver transport, sends
    /// two messages without receiving, or finishes with a message undelivered. The driver is unusable afterwards.
    pub fn advance(&mut self, message: Option<Vec<u8>>) -> Result<Step<F::Output>> {
        match (self.state, message) {
            (State::Start, None) => {}
            (State::AwaitMessage, Some(message)) => lock(&self.slot).incoming = Some(message),
            (State::Finished, _) => return Err(Error::InvalidArgument("driver already finished")),
            _ => return Err(self.fail("Driver::advance called out of order")),
        }
        lock(&self.slot).waiting = false;
        let mut cx = Context::from_waker(Waker::noop());
        let poll = self.future.as_mut().poll(&mut cx);
        let mut slot = lock(&self.slot);
        match poll {
            Poll::Ready(output) => {
                let leftover = slot.outgoing.is_some() || slot.incoming.is_some();
                drop(slot);
                if leftover {
                    return Err(self.fail("workflow finished with an undelivered message"));
                }
                self.state = State::Finished;
                Ok(Step::Done(output))
            }
            Poll::Pending if !slot.waiting || slot.incoming.is_some() => {
                drop(slot);
                Err(self.fail("workflow is waiting on something other than the driver transport"))
            }
            Poll::Pending => {
                let outgoing = slot.outgoing.take();
                drop(slot);
                self.state = State::AwaitMessage;
                Ok(outgoing.map_or(Step::Receive, Step::Send))
            }
        }
    }

    fn fail(&mut self, reason: &'static str) -> Error {
        self.state = State::Finished;
        Error::InvalidArgument(reason)
    }
}

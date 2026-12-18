//! DCE/RPC over the `srvsvc` named pipe: connection-oriented PDUs, an NDR 2.0 subset and NetrShareEnum level 1.
//!
//! The layer is transport-agnostic: [`SrvsvcClient`] produces PDU bytes to write to the pipe and consumes the bytes
//! read back; [`SrvsvcServer`] is the opposite side for the in-memory test server. See `docs/DESIGN.md`.

mod ndr;
mod pdu;
mod srvsvc;
#[cfg(test)]
mod tests;

pub use srvsvc::Share;
#[cfg(any(test, feature = "testing"))]
pub(crate) use srvsvc::SrvsvcServer;
pub(crate) use srvsvc::{Action, SrvsvcClient};
#[cfg(feature = "fuzzing")]
pub(crate) use {
    pdu::{Header as PduHeader, Pdu, PduBuffer, Reassembler},
    srvsvc::{ShareEnumRequest, ShareEnumResponse},
};

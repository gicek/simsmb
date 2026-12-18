//! The SMB client: configuration, the sans-IO engine, the async [`Client`] and the step [`Driver`].

#[allow(clippy::module_inception)]
mod client;
mod config;
mod driver;
mod engine;
mod handshake;
mod types;

#[cfg(test)]
mod tests;

pub use client::{Client, Transport};
pub use config::{ClientConfig, EncryptionPolicy, Limits};
pub use driver::{Driver, DriverTransport, Step};
pub use types::{BasicInfo, CreateOptions, Disposition, Open, SessionInfo, TreeId, TreeInfo};

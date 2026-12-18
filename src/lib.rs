//! Sans-IO SMB 2/3 client.
//!
//! simsmb speaks SMB 2.0.2 through 3.1.1 with NTLMv2 authentication, mandatory signing and optional encryption
//! over a [`Transport`] you provide. It opens no sockets and starts no threads or timers; randomness and the clock
//! come from an [`Environment`]. See `docs/DESIGN.md` for the architecture and security rules.
//!
//! - [`Client`] is an async client over any [`Transport`] (one unframed SMB message per `send`/`receive`; use
//!   [`framing`] for Direct TCP on port 445).
//! - [`Driver`] runs a client workflow step by step without an async runtime, for blocking or callback-based I/O.
//!
//! ```no_run
//! use simsmb::{Client, ClientConfig, CreateOptions, Credentials, SystemEnvironment, Transport};
//!
//! async fn example(transport: impl Transport) -> simsmb::Result<()> {
//!     let config = ClientConfig::new("fileserver", Credentials::new("alice", "secret").with_domain("EXAMPLE"));
//!     let mut client = Client::connect(config, transport, SystemEnvironment).await?;
//!     for share in client.list_shares().await? {
//!         println!("{} ({})", share.name, share.remark);
//!     }
//!     let tree = client.tree_connect("public").await?;
//!     let file = client.create(tree, "docs/readme.txt", &CreateOptions::new()).await?;
//!     let data = client.read_range(tree, file.file_id, 0, file.info.size as usize).await?;
//!     client.close(tree, file.file_id).await?;
//!     println!("{} bytes", data.len());
//!     client.logoff().await?;
//!     Ok(())
//! }
//! ```
#![cfg_attr(docsrs, feature(doc_cfg))]

#[allow(dead_code)]
mod codec;
mod dialect;
mod env;
mod error;
pub mod framing;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
#[cfg(feature = "testing")]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub mod testing;

// Internal protocol layers. They define complete wire vocabularies (constants, flags, both directions of every
// message) of which the client uses a subset and the in-memory test server another, so unused items are expected.
#[allow(dead_code)]
mod auth;
mod client;
#[allow(dead_code)]
mod crypto;
#[allow(dead_code)]
mod rpc;
#[allow(dead_code)]
mod smb2;

pub use auth::Credentials;
pub use client::{
    BasicInfo, Client, ClientConfig, CreateOptions, Disposition, Driver, DriverTransport, EncryptionPolicy, Limits, Open, SessionInfo,
    Step, Transport, TreeId, TreeInfo,
};
pub use crypto::{Cipher, SigningAlgorithm};
pub use dialect::Dialect;
pub use env::Environment;
#[cfg(any(test, feature = "testing"))]
pub use env::FixedEnvironment;
#[cfg(feature = "getrandom")]
pub use env::SystemEnvironment;
pub use error::{Command, Error, NtStatus, Result};
pub use rpc::Share;
pub use smb2::{CreateAction, DirectoryEntry, FileAttributes, FileId, FileInfo, FileTime, ShareType};

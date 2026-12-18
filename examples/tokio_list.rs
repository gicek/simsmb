//! Lists the shares of an SMB server and, optionally, one directory of a share, over tokio TCP.
//!
//! ```sh
//! SMB_PASSWORD=secret cargo run --example tokio_list -- fileserver:445 alice [share [directory]]
//! ```

use simsmb::framing::{FrameDecoder, frame};
use simsmb::{Client, ClientConfig, CreateOptions, Credentials, SystemEnvironment, Transport};
use std::error::Error;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Direct TCP ([MS-SMB2] 2.1): every message is preceded by a 4-byte length header.
struct Tcp {
    stream: TcpStream,
    decoder: FrameDecoder,
}

impl Transport for Tcp {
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(addr), Some(user)) = (args.next(), args.next()) else {
        return Err("usage: tokio_list <host[:port]> <user> [share [directory]] (password in SMB_PASSWORD)".into());
    };
    let password = std::env::var("SMB_PASSWORD").unwrap_or_default();
    let host = addr.split(':').next().unwrap_or(&addr).to_owned();
    let addr = if addr.contains(':') { addr } else { format!("{addr}:445") };

    let config = ClientConfig::new(host, Credentials::new(user, password));
    let stream = TcpStream::connect(&addr).await?;
    stream.set_nodelay(true)?;
    let transport = Tcp { stream, decoder: FrameDecoder::new(config.limits().max_message_bytes) };
    let mut client = Client::connect(config, transport, SystemEnvironment).await?;
    let session = client.session();
    println!("connected: {:?}, signing {:?}, cipher {:?}", session.dialect, session.signing, session.cipher);

    for share in client.list_shares().await? {
        println!("{:<20} {:#010x} {}", share.name, share.share_type, share.remark);
    }

    if let Some(share) = args.next() {
        let directory = args.next().unwrap_or_default();
        let tree = client.tree_connect(&share).await?;
        let dir = client.create(tree, &directory, &CreateOptions::new().directory()).await?;
        for entry in client.query_directory(tree, dir.file_id, "*").await? {
            let kind = if entry.attributes.is_directory() { "<DIR>" } else { "" };
            println!("{:>12} {kind:5} {}", entry.size, entry.name);
        }
        client.close(tree, dir.file_id).await?;
        client.tree_disconnect(tree).await?;
    }
    client.logoff().await?;
    Ok(())
}

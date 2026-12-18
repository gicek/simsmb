//! One scripted simsmb session against Samba, for recording test vectors (see `../record.sh`).
//!
//! ```sh
//! record-client PORT DIALECT PASSWORD [encrypt|badpassword]
//! ```
//!
//! Connects to 127.0.0.1:PORT, calls the server `SIMSMBSRV` and logs in as `SIMSMBTEST\simsmbtest` from workstation
//! `SIMSMBCLIENT`, offering only DIALECT (202, 210, 300, 302 or 311). Then: NetrShareEnum over IPC$, and on share
//! `public`: list the root, create/write/flush/read `notes.txt` (and read past its end), query and set information, rename it to
//! `summary.txt`, open a missing file, delete, echo, tree disconnect, logoff.

use simsmb::framing::{FrameDecoder, frame};
use simsmb::{
    BasicInfo, Client, ClientConfig, CreateOptions, Credentials, Dialect, Disposition, EncryptionPolicy, SystemEnvironment, Transport,
};
use std::error::Error;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [port, dialect, password, rest @ ..] = args.as_slice() else {
        return Err("usage: record-client PORT DIALECT PASSWORD [encrypt|badpassword]".into());
    };
    let dialect = match dialect.as_str() {
        "202" => Dialect::Smb202,
        "210" => Dialect::Smb210,
        "300" => Dialect::Smb300,
        "302" => Dialect::Smb302,
        "311" => Dialect::Smb311,
        _ => return Err("unknown dialect".into()),
    };
    let mode = rest.first().map(String::as_str).unwrap_or("");
    let password = if mode == "badpassword" { "wrong-password" } else { password.as_str() };
    let credentials = Credentials::new("simsmbtest", password).with_domain("SIMSMBTEST").with_workstation("SIMSMBCLIENT");
    let mut config = ClientConfig::new("SIMSMBSRV", credentials).with_dialects([dialect]);
    if mode == "encrypt" {
        config = config.with_encryption(EncryptionPolicy::Required);
    }
    let stream = TcpStream::connect(("127.0.0.1", port.parse::<u16>()?)).await?;
    stream.set_nodelay(true)?;
    let transport = Tcp { stream, decoder: FrameDecoder::new(config.limits().max_message_bytes) };
    let mut client = match Client::connect(config, transport, SystemEnvironment).await {
        Ok(client) => client,
        Err(e) if mode == "badpassword" => {
            println!("expected failure: {e}");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };

    let shares = client.list_shares().await?;
    println!("shares: {:?}", shares.iter().map(|s| &s.name).collect::<Vec<_>>());

    let tree = client.tree_connect("public").await?;
    let root = client.create(tree, "", &CreateOptions::new().directory()).await?;
    let entries = client.query_directory(tree, root.file_id, "*").await?;
    println!("root: {:?}", entries.iter().map(|e| &e.name).collect::<Vec<_>>());
    client.close(tree, root.file_id).await?;

    let options = CreateOptions::new().write(true).delete(true).disposition(Disposition::OverwriteIf).file();
    let file = client.create(tree, "notes.txt", &options).await?;
    client.write(tree, file.file_id, 0, b"simsmb test vector data\n").await?;
    client.flush(tree, file.file_id).await?;
    let data = client.read(tree, file.file_id, 0, 4096).await?;
    assert_eq!(data, b"simsmb test vector data\n");
    // Past the end of the file: STATUS_END_OF_FILE on the wire.
    let past_end = client.read(tree, file.file_id, 1 << 20, 16).await;
    println!("read past the end: {past_end:?}");
    let info = client.query_info(tree, file.file_id).await?;
    println!("info: size {}", info.size);
    client.set_basic_info(tree, file.file_id, &BasicInfo::new()).await?;
    client.set_end_of_file(tree, file.file_id, 12).await?;
    client.rename(tree, file.file_id, "summary.txt", true).await?;
    client.echo().await?;
    match client.create(tree, "missing.txt", &CreateOptions::new()).await {
        Err(e) => println!("missing.txt: {e}"),
        Ok(_) => return Err("missing.txt exists".into()),
    }
    client.delete(tree, file.file_id).await?;
    client.close(tree, file.file_id).await?;
    client.tree_disconnect(tree).await?;
    client.logoff().await?;
    Ok(())
}

//! Lists the shares of an SMB server with blocking `std::net` I/O and no async runtime, using [`Driver`].
//!
//! ```sh
//! SMB_PASSWORD=secret cargo run --example blocking_list -- fileserver:445 alice
//! ```

use simsmb::framing::{FrameDecoder, frame};
use simsmb::{Client, ClientConfig, Credentials, Driver, Step, SystemEnvironment};
use std::error::Error;
use std::io::{self, Read, Write};
use std::net::TcpStream;

/// Direct TCP ([MS-SMB2] 2.1): every message is preceded by a 4-byte length header.
fn receive(stream: &mut TcpStream, decoder: &mut FrameDecoder) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; 64 * 1024];
    loop {
        if let Some(message) = decoder.next_message().map_err(io::Error::other)? {
            return Ok(message);
        }
        match stream.read(&mut buf)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => decoder.extend(&buf[..n]),
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(addr), Some(user)) = (args.next(), args.next()) else {
        return Err("usage: blocking_list <host[:port]> <user> (password in SMB_PASSWORD)".into());
    };
    let password = std::env::var("SMB_PASSWORD").unwrap_or_default();
    let host = addr.split(':').next().unwrap_or(&addr).to_owned();
    let addr = if addr.contains(':') { addr } else { format!("{addr}:445") };

    let config = ClientConfig::new(host, Credentials::new(user, password));
    let mut decoder = FrameDecoder::new(config.limits().max_message_bytes);
    let mut stream = TcpStream::connect(&addr)?;
    stream.set_nodelay(true)?;

    let mut driver = Driver::new(|transport| async move {
        let mut client = Client::connect(config, transport, SystemEnvironment).await?;
        let shares = client.list_shares().await?;
        client.logoff().await?;
        Ok::<_, simsmb::Error>(shares)
    });
    let mut step = driver.advance(None)?;
    let shares = loop {
        step = match step {
            Step::Send(message) => {
                stream.write_all(&frame(&message)?)?;
                driver.advance(Some(receive(&mut stream, &mut decoder)?))?
            }
            Step::Receive => driver.advance(Some(receive(&mut stream, &mut decoder)?))?,
            Step::Done(result) => break result?,
        };
    };
    for share in shares {
        println!("{:<20} {:#010x} {}", share.name, share.share_type, share.remark);
    }
    Ok(())
}

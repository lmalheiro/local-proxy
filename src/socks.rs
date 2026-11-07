//! The server side of a SOCKS5 handshake (RFC 1928), for browsers that
//! reach the proxy through a Unix socket: there, Firefox can only use a
//! SOCKS proxy (PLAN.md §12, finding 8). Only `CONNECT` without
//! authentication is supported, which is all a browser needs.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The first byte of every SOCKS5 message.
pub const VERSION: u8 = 0x05;

const NO_AUTHENTICATION: u8 = 0x00;
const NO_ACCEPTABLE_METHOD: u8 = 0xFF;
const CONNECT: u8 = 0x01;
const IPV4: u8 = 0x01;
const DOMAIN: u8 = 0x03;
const IPV6: u8 = 0x04;

/// The reply codes the proxy uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Succeeded = 0x00,
    HostUnreachable = 0x04,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

/// Read a client's greeting and `CONNECT` request, and return the host
/// (lowercase, IPv6 without brackets) and port it asks for. The request is
/// not answered yet: the caller sends the [`Reply`]. A request the proxy
/// cannot serve is answered here, before the error is returned.
pub async fn accept<S>(client: &mut S) -> io::Result<(String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != VERSION {
        return Err(invalid("not a SOCKS5 greeting"));
    }
    let mut methods = vec![0u8; usize::from(greeting[1])];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&NO_AUTHENTICATION) {
        client.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Err(invalid("the client only offers authentication"));
    }
    client.write_all(&[VERSION, NO_AUTHENTICATION]).await?;
    client.flush().await?;

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    let [version, command, _reserved, address_type] = request;
    if version != VERSION {
        return Err(invalid("not a SOCKS5 request"));
    }
    let host = match address_type {
        IPV4 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Some(Ipv4Addr::from(ip).to_string())
        }
        IPV6 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Some(Ipv6Addr::from(ip).to_string())
        }
        DOMAIN => {
            let mut name = vec![0u8; usize::from(client.read_u8().await?)];
            client.read_exact(&mut name).await?;
            host_name(&name)
        }
        _ => {
            reply(client, Reply::AddressTypeNotSupported).await?;
            return Err(invalid("unknown address type"));
        }
    };
    let port = client.read_u16().await?;
    if command != CONNECT {
        reply(client, Reply::CommandNotSupported).await?;
        return Err(invalid("only CONNECT is supported"));
    }
    match host {
        Some(host) if port != 0 => Ok((host, port)),
        _ => {
            reply(client, Reply::HostUnreachable).await?;
            Err(invalid("invalid host name or port"))
        }
    }
}

/// A host name as a request target: lowercase, without a trailing dot, and
/// free of anything that has no place in one.
fn host_name(name: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(name).ok()?;
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    valid.then_some(name)
}

/// Answer the client's request. The bound address is left empty, as
/// browsers do not use it.
pub async fn reply<S>(client: &mut S, reply: Reply) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    client
        .write_all(&[VERSION, reply as u8, 0, IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    client.flush().await
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `accept` against what a client sends; the result and what the
    /// server wrote back.
    async fn handshake(sent: &[u8]) -> (io::Result<(String, u16)>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(sent).await.unwrap();
        let result = accept(&mut server).await;
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        (result, written)
    }

    fn connect(address: &[u8], port: u16) -> Vec<u8> {
        let mut request = vec![VERSION, 1, NO_AUTHENTICATION, VERSION, CONNECT, 0];
        request.extend_from_slice(address);
        request.extend_from_slice(&port.to_be_bytes());
        request
    }

    #[tokio::test]
    async fn connect_by_name() {
        let mut address = vec![DOMAIN, 12];
        address.extend_from_slice(b"Example.COM.");
        let (result, written) = handshake(&connect(&address, 443)).await;
        assert_eq!(result.unwrap(), ("example.com".to_string(), 443));
        // Only the method choice: the reply is the caller's.
        assert_eq!(written, [VERSION, NO_AUTHENTICATION]);
    }

    #[tokio::test]
    async fn connect_by_address() {
        let (result, _) = handshake(&connect(&[IPV4, 127, 0, 0, 1], 80)).await;
        assert_eq!(result.unwrap(), ("127.0.0.1".to_string(), 80));
        let mut ipv6 = vec![IPV6];
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let (result, _) = handshake(&connect(&ipv6, 8080)).await;
        assert_eq!(result.unwrap(), ("::1".to_string(), 8080));
    }

    #[tokio::test]
    async fn authentication_only_is_refused() {
        // Offers username/password (0x02) only.
        let (result, written) = handshake(&[VERSION, 1, 0x02]).await;
        assert!(result.is_err());
        assert_eq!(written, [VERSION, NO_ACCEPTABLE_METHOD]);
    }

    #[tokio::test]
    async fn only_connect_is_supported() {
        let mut bind = connect(&[IPV4, 127, 0, 0, 1], 80);
        bind[4] = 0x02;
        let (result, written) = handshake(&bind).await;
        assert!(result.is_err());
        assert_eq!(written[2..4], [VERSION, Reply::CommandNotSupported as u8]);
    }

    #[tokio::test]
    async fn bad_names_and_versions() {
        let mut address = vec![DOMAIN, 9];
        address.extend_from_slice(b"a/b@c d:e");
        let (result, written) = handshake(&connect(&address, 80)).await;
        assert!(result.is_err());
        assert_eq!(written[2..4], [VERSION, Reply::HostUnreachable as u8]);

        let (result, _) = handshake(&connect(&[IPV4, 127, 0, 0, 1], 0)).await;
        assert!(result.is_err());

        let (result, written) = handshake(&[0x04, 1, 0, 80, 127, 0, 0, 1, 0]).await;
        assert!(result.is_err());
        assert!(written.is_empty());
    }
}

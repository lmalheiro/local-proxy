//! Where a request is going: the origin it names, or the proxy itself.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// The host name the proxy answers to with its own pages (`http://local-proxy/`).
pub const ADMIN_HOST: &str = "local-proxy";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// The origin a request is forwarded to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub scheme: Scheme,
    /// Lowercase host name, or an IP literal without brackets.
    pub host: String,
    pub port: u16,
}

impl Target {
    /// `host[:port]` as it appears in a URL or a `Host` header; the port is
    /// left out when it is the scheme's default.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// The name to send in the TLS SNI extension: none for an IP literal.
    pub fn sni(&self) -> String {
        if self.host.parse::<IpAddr>().is_ok() {
            String::new()
        } else {
            self.host.clone()
        }
    }

    /// The cache key's primary part: the full URL with an explicit port.
    pub fn url(&self, path_and_query: &[u8]) -> Vec<u8> {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut url = format!("{}://{host}:{}", self.scheme.as_str(), self.port).into_bytes();
        if path_and_query.is_empty() {
            url.push(b'/');
        } else {
            url.extend_from_slice(path_and_query);
        }
        url
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme.as_str(), self.authority())
    }
}

/// Where a tunnel goes, handed to the HTTP layer with the tunnel's stream:
/// through `SslDigest::extension` for intercepted TLS, through
/// `ProxyDigest::user_data` for plain HTTP through SOCKS.
#[derive(Debug)]
pub struct TunnelInfo {
    /// The `host:port` the browser asked to `CONNECT` to.
    pub host: String,
    pub port: u16,
}

/// Split `host[:port]` (as in a `Host` header or a `CONNECT` target) into a
/// lowercase host, without IPv6 brackets, and an optional port.
pub fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let authority = authority.trim();
    if authority.is_empty() || authority.contains(['@', '/', ' ']) {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        match after {
            "" => (host, None),
            p => (host, Some(p.strip_prefix(':')?)),
        }
    } else {
        match authority.rsplit_once(':') {
            // A bare IPv6 address has several colons and no port.
            Some((h, _)) if h.contains(':') => return None,
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => None,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

/// An absolute-form request target (`http://host[:port]/path?query`) split
/// into its origin and its origin-form (`/path?query`).
pub fn parse_absolute_form(raw: &[u8]) -> Option<(Target, Vec<u8>)> {
    let (scheme, rest) = if starts_with_ignore_case(raw, b"http://") {
        (Scheme::Http, &raw[7..])
    } else if starts_with_ignore_case(raw, b"https://") {
        (Scheme::Https, &raw[8..])
    } else {
        return None;
    };
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = std::str::from_utf8(&rest[..end]).ok()?;
    let (host, port) = split_authority(authority)?;
    let mut origin_form = rest[end..].to_vec();
    if let Some(hash) = origin_form.iter().position(|b| *b == b'#') {
        origin_form.truncate(hash);
    }
    if origin_form.first() != Some(&b'/') {
        origin_form.insert(0, b'/');
    }
    let port = port.unwrap_or(scheme.default_port());
    Some((Target { scheme, host, port }, origin_form))
}

/// Whether connecting to `addr` would reach this proxy, listening on
/// `listen`: a request that would loop back to the proxy.
pub fn is_own_address(listen: SocketAddr, addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() == listen.port() && (ip == listen.ip() || ip.is_loopback() || ip.is_unspecified())
}

fn starts_with_ignore_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities() {
        assert_eq!(
            split_authority("Example.COM"),
            Some(("example.com".into(), None))
        );
        assert_eq!(
            split_authority("example.com:8080"),
            Some(("example.com".into(), Some(8080)))
        );
        assert_eq!(
            split_authority("example.com."),
            Some(("example.com".into(), None))
        );
        assert_eq!(
            split_authority("[::1]:443"),
            Some(("::1".into(), Some(443)))
        );
        assert_eq!(split_authority("[::1]"), Some(("::1".into(), None)));
        assert_eq!(split_authority("::1"), None);
        assert_eq!(split_authority("user@host"), None);
        assert_eq!(split_authority("host:0"), None);
        assert_eq!(split_authority("host:http"), None);
        assert_eq!(split_authority(""), None);
    }

    #[test]
    fn absolute_form() {
        let (t, p) = parse_absolute_form(b"http://Example.com/a/b?c=d").unwrap();
        assert_eq!(
            t,
            Target {
                scheme: Scheme::Http,
                host: "example.com".into(),
                port: 80
            }
        );
        assert_eq!(p, b"/a/b?c=d");

        let (t, p) = parse_absolute_form(b"HTTP://example.com:8080").unwrap();
        assert_eq!(t.port, 8080);
        assert_eq!(p, b"/");

        let (t, p) = parse_absolute_form(b"http://example.com?q#frag").unwrap();
        assert_eq!(t.port, 80);
        assert_eq!(p, b"/?q");

        let (t, _) = parse_absolute_form(b"https://[::1]:8443/").unwrap();
        assert_eq!(
            t,
            Target {
                scheme: Scheme::Https,
                host: "::1".into(),
                port: 8443
            }
        );

        assert!(parse_absolute_form(b"/just/a/path").is_none());
        assert!(parse_absolute_form(b"ftp://example.com/").is_none());
        assert!(parse_absolute_form(b"http://user@example.com/").is_none());
    }

    #[test]
    fn target_strings() {
        let t = Target {
            scheme: Scheme::Https,
            host: "example.com".into(),
            port: 443,
        };
        assert_eq!(t.authority(), "example.com");
        assert_eq!(t.url(b"/x?y"), b"https://example.com:443/x?y");
        assert_eq!(t.sni(), "example.com");
        let t = Target {
            scheme: Scheme::Http,
            host: "::1".into(),
            port: 8080,
        };
        assert_eq!(t.authority(), "[::1]:8080");
        assert_eq!(t.url(b""), b"http://[::1]:8080/");
        assert_eq!(t.sni(), "");
    }
}

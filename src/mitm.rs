//! The TLS side of an intercepted tunnel: the proxy answers the browser's
//! handshake with a certificate minted for the site (PLAN.md §5.2).

use std::any::Any;
use std::sync::Arc;

use async_trait::async_trait;
use openssl::ssl::{AlpnError, NameType, SslAcceptor, SslMethod, select_next_proto};
use pingora::listeners::TlsAccept;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::protocols::tls::server::handshake_with_callback;
use pingora::protocols::tls::{SslStream, TlsRef};
use pingora::tls::ext;

use crate::ca::CertAuthority;
use crate::target::TunnelInfo;

/// ALPN protocols accepted from the browser, in wire format and order of
/// preference. pingora serves HTTP/2 when it is selected.
const ALPN: &[u8] = b"\x02h2\x08http/1.1";

pub struct Mitm {
    ca: Arc<CertAuthority>,
    acceptor: SslAcceptor,
}

impl Mitm {
    pub fn new(ca: Arc<CertAuthority>) -> anyhow::Result<Self> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        builder.set_alpn_select_callback(|_, offered| {
            select_next_proto(ALPN, offered).ok_or(AlpnError::NOACK)
        });
        // No certificate here: the handshake pauses for one, and
        // `certificate_callback` supplies the site's.
        Ok(Self {
            ca,
            acceptor: builder.build(),
        })
    }

    /// Run the server side of the TLS handshake for a tunnel to `host:port`.
    pub async fn accept(
        &self,
        stream: L4Stream,
        host: &str,
        port: u16,
    ) -> pingora::Result<SslStream<L4Stream>> {
        let callbacks = TunnelCallbacks {
            ca: self.ca.clone(),
            host: host.to_string(),
            port,
        };
        handshake_with_callback(&self.acceptor, stream, &callbacks).await
    }
}

struct TunnelCallbacks {
    ca: Arc<CertAuthority>,
    host: String,
    port: u16,
}

#[async_trait]
impl TlsAccept for TunnelCallbacks {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        // The name the browser will check: the SNI, or the CONNECT host when
        // there is none (an IP address).
        let name = ssl
            .servername(NameType::HOST_NAME)
            .map(str::to_owned)
            .unwrap_or_else(|| self.host.clone());
        let cert = match self.ca.leaf_for(&name) {
            Ok(cert) => cert,
            Err(e) => {
                log::error!("cannot mint a certificate for {name}: {e:#}");
                return;
            }
        };
        if let Err(e) = ext::ssl_use_certificate(ssl, &cert)
            .and_then(|_| ext::ssl_use_private_key(ssl, self.ca.leaf_key()))
        {
            log::error!("cannot use the certificate for {name}: {e}");
        }
    }

    async fn handshake_complete_callback(
        &self,
        _ssl: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        // Reaches the HTTP layer as `SslDigest::extension`.
        Some(Arc::new(TunnelInfo {
            host: self.host.clone(),
            port: self.port,
        }))
    }
}

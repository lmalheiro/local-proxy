//! The local certificate authority, and the certificates it mints for the
//! sites whose HTTPS traffic the proxy intercepts (PLAN.md §5.2).

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use lru::LruCache;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509Builder, X509NameBuilder};

const CERT_FILE: &str = "ca.crt";
const KEY_FILE: &str = "ca.key";
const CA_VALIDITY_DAYS: u32 = 3650;
/// Under the 398 days browsers accept for a server certificate.
const LEAF_VALIDITY_DAYS: u32 = 397;
/// How many minted certificates are kept, by host name.
const LEAF_CACHE_SIZE: usize = 1024;

pub struct CertAuthority {
    cert: X509,
    key: PKey<Private>,
    /// One key pair shared by every minted certificate: minting is then a
    /// single signature.
    leaf_key: PKey<Private>,
    leaves: Mutex<LruCache<String, Arc<X509>>>,
    cert_path: PathBuf,
    cert_pem: Vec<u8>,
}

impl CertAuthority {
    /// Load the CA from `dir`, creating it on first use.
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Self> {
        let (cert_path, key_path) = paths(dir);
        if !cert_path.exists() && !key_path.exists() {
            create(dir)?;
            log::info!(
                "created a new local CA at {}; import it into your browsers",
                cert_path.display()
            );
        }
        Self::load(dir)
    }

    /// Replace the CA in `dir` with a new one.
    pub fn regenerate(dir: &Path) -> anyhow::Result<Self> {
        let (cert_path, key_path) = paths(dir);
        for path in [&cert_path, &key_path] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("cannot remove {}", path.display()));
                }
                _ => {}
            }
        }
        create(dir)?;
        Self::load(dir)
    }

    fn load(dir: &Path) -> anyhow::Result<Self> {
        let (cert_path, key_path) = paths(dir);
        let cert_pem =
            fs::read(&cert_path).with_context(|| format!("cannot read {}", cert_path.display()))?;
        let key_pem =
            fs::read(&key_path).with_context(|| format!("cannot read {}", key_path.display()))?;
        let cert = X509::from_pem(&cert_pem)
            .with_context(|| format!("{} is not a PEM certificate", cert_path.display()))?;
        let key = PKey::private_key_from_pem(&key_pem)
            .with_context(|| format!("{} is not a PEM private key", key_path.display()))?;
        if !cert.public_key()?.public_eq(&key) {
            bail!(
                "{} and {} do not belong together; run `local-proxy ca regenerate`",
                cert_path.display(),
                key_path.display()
            );
        }
        Ok(Self {
            cert,
            key,
            leaf_key: new_key()?,
            leaves: Mutex::new(LruCache::new(NonZeroUsize::new(LEAF_CACHE_SIZE).unwrap())),
            cert_path,
            cert_pem,
        })
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub fn cert_pem(&self) -> &[u8] {
        &self.cert_pem
    }

    pub fn leaf_key(&self) -> &PKey<Private> {
        &self.leaf_key
    }

    /// The certificate for `name` (a host name or an IP literal), minted on
    /// first use.
    pub fn leaf_for(&self, name: &str) -> anyhow::Result<Arc<X509>> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(cert) = self.leaves.lock().unwrap().get(&name) {
            return Ok(cert.clone());
        }
        let cert = Arc::new(self.mint(&name)?);
        self.leaves.lock().unwrap().put(name, cert.clone());
        Ok(cert)
    }

    fn mint(&self, name: &str) -> anyhow::Result<X509> {
        let mut builder = X509Builder::new()?;
        builder.set_version(2)?;
        builder.set_serial_number(&*random_serial()?)?;
        let mut subject = X509NameBuilder::new()?;
        // A common name is limited to 64 bytes; browsers only read the SAN.
        let cn = if name.len() <= 64 {
            name
        } else {
            "local-proxy"
        };
        subject.append_entry_by_nid(Nid::COMMONNAME, cn)?;
        let subject = subject.build();
        builder.set_subject_name(&subject)?;
        builder.set_issuer_name(self.cert.subject_name())?;
        builder.set_pubkey(&self.leaf_key)?;
        builder.set_not_before(&*time_from_now(-1)?)?;
        builder.set_not_after(&*time_from_now(LEAF_VALIDITY_DAYS as i64)?)?;
        builder.append_extension(BasicConstraints::new().critical().build()?)?;
        // An EC key signs; it does not encipher keys.
        builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        let mut san = SubjectAlternativeName::new();
        if name.parse::<IpAddr>().is_ok() {
            san.ip(name);
        } else {
            san.dns(name);
        }
        let san = san.build(&builder.x509v3_context(Some(&self.cert), None))?;
        builder.append_extension(san)?;
        let aki = AuthorityKeyIdentifier::new()
            .keyid(false)
            .build(&builder.x509v3_context(Some(&self.cert), None))?;
        builder.append_extension(aki)?;
        builder.sign(&self.key, MessageDigest::sha256())?;
        Ok(builder.build())
    }
}

fn paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join(CERT_FILE), dir.join(KEY_FILE))
}

fn new_key() -> anyhow::Result<PKey<Private>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

fn random_serial() -> anyhow::Result<openssl::asn1::Asn1Integer> {
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    Ok(serial.to_asn1_integer()?)
}

fn time_from_now(days: i64) -> anyhow::Result<Asn1Time> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    Ok(Asn1Time::from_unix(now + days * 24 * 3600)?)
}

/// Create a new CA in `dir`: `ca.crt` (world-readable) and `ca.key` (0600).
fn create(dir: &Path) -> anyhow::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))?;
    let key = new_key()?;
    let host = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into());
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "local-proxy")?;
    name.append_entry_by_nid(Nid::COMMONNAME, &format!("local-proxy CA ({host})"))?;
    let name = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*random_serial()?)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&*time_from_now(-1)?)?;
    builder.set_not_after(&*time_from_now(CA_VALIDITY_DAYS as i64)?)?;
    builder.append_extension(BasicConstraints::new().critical().ca().pathlen(0).build()?)?;
    builder.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;
    let ski = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(ski)?;
    builder.sign(&key, MessageDigest::sha256())?;
    let cert = builder.build();

    let (cert_path, key_path) = paths(dir);
    write_file(&key_path, &key.private_key_to_pem_pkcs8()?, 0o600)?;
    write_file(&cert_path, &cert.to_pem()?, 0o644)?;
    Ok(())
}

fn write_file(path: &Path, contents: &[u8], mode: u32) -> anyhow::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::stack::Stack;
    use openssl::x509::store::X509StoreBuilder;
    use openssl::x509::verify::X509VerifyParam;
    use openssl::x509::{X509StoreContext, X509VerifyResult};

    fn verifies(ca: &CertAuthority, leaf: &X509, host: Option<&str>, ip: Option<&str>) -> bool {
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(ca.cert.clone()).unwrap();
        let mut param = X509VerifyParam::new().unwrap();
        if let Some(host) = host {
            param.set_host(host).unwrap();
        }
        if let Some(ip) = ip {
            param.set_ip(ip.parse().unwrap()).unwrap();
        }
        store.set_param(&param).unwrap();
        let store = store.build();
        let mut ctx = X509StoreContext::new().unwrap();
        let chain = Stack::new().unwrap();
        ctx.init(&store, leaf, &chain, |c| {
            Ok(c.verify_cert()? && c.error() == X509VerifyResult::OK)
        })
        .unwrap()
    }

    #[test]
    fn create_load_and_mint() {
        let dir = tempfile::tempdir().unwrap();
        let ca_dir = dir.path().join("ca");
        let ca = CertAuthority::load_or_create(&ca_dir).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode(&ca_dir.join(KEY_FILE)), 0o600);
        assert_eq!(mode(&ca_dir), 0o700);

        let leaf = ca.leaf_for("Example.COM.").unwrap();
        assert!(verifies(&ca, &leaf, Some("example.com"), None));
        assert!(!verifies(&ca, &leaf, Some("other.example"), None));
        // Cached: the same certificate comes back.
        assert!(Arc::ptr_eq(&leaf, &ca.leaf_for("example.com").unwrap()));

        let ip = ca.leaf_for("127.0.0.1").unwrap();
        assert!(verifies(&ca, &ip, None, Some("127.0.0.1")));
        let long = format!("{}.example.com", "a".repeat(70));
        assert!(verifies(
            &ca,
            &ca.leaf_for(&long).unwrap(),
            Some(&long),
            None
        ));

        // Loading again gives the same CA; regenerating gives a new one.
        let again = CertAuthority::load_or_create(&ca_dir).unwrap();
        assert_eq!(again.cert_pem(), ca.cert_pem());
        assert!(verifies(&again, &leaf, Some("example.com"), None));
        let fresh = CertAuthority::regenerate(&ca_dir).unwrap();
        assert_ne!(fresh.cert_pem(), ca.cert_pem());
        assert!(!verifies(&fresh, &leaf, Some("example.com"), None));
    }
}

//! Durable host TLS key, cert, fingerprint pin, and QR payload.

use crate::FINGERPRINT_MISMATCH;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519, SanType};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use srx_proto::{PairingTicket, validate_pair_ticket_v2};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Loaded host certificate and PKCS#8 key.
pub struct HostTlsMaterial {
    pub cert_der: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
    pub cert_sha256: [u8; 32],
}

/// Returns the SHA-256 fingerprint of a DER certificate.
#[must_use]
pub fn cert_sha256(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// Pins `expected` against the host certificate fingerprint.
pub fn pin_fingerprint(expected: &[u8; 32], cert_der: &[u8]) -> Result<(), String> {
    let actual = cert_sha256(cert_der);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected[i] ^ actual[i];
    }
    if diff != 0 {
        return Err(FINGERPRINT_MISMATCH.to_owned());
    }
    Ok(())
}

fn pair_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("pair")
}

fn key_path(state_dir: &Path) -> PathBuf {
    pair_dir(state_dir).join("host.key")
}

fn cert_path(state_dir: &Path) -> PathBuf {
    pair_dir(state_dir).join("host.crt")
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create pair dir: {e}"))?;
    }
    let mut file = fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    Ok(())
}

fn decode_pem_block(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| format!("missing {label} PEM header"))?
        + begin.len();
    let stop = pem
        .find(&end)
        .ok_or_else(|| format!("missing {label} PEM footer"))?;
    let body: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    decode_base64(&body)
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".to_owned()),
        }
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

/// Generates `<state-dir>/pair/host.key` and `host.crt` when they are absent.
pub fn ensure_host_tls(state_dir: &Path) -> Result<HostTlsMaterial, String> {
    let key = key_path(state_dir);
    let cert = cert_path(state_dir);
    if key.is_file() && cert.is_file() {
        return load_host_tls(state_dir);
    }
    let key_pair =
        KeyPair::generate_for(&PKCS_ED25519).map_err(|e| format!("generate host key: {e}"))?;
    let mut params =
        CertificateParams::new(Vec::<String>::new()).map_err(|e| format!("cert params: {e}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "srx-pair.local");
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        "srx-pair.local"
            .try_into()
            .map_err(|e| format!("SAN: {e}"))?,
    )];
    let cert_obj = params
        .self_signed(&key_pair)
        .map_err(|e| format!("self-signed cert: {e}"))?;
    write_private(&key, key_pair.serialize_pem().as_bytes())?;
    write_private(&cert, cert_obj.pem().as_bytes())?;
    load_host_tls(state_dir)
}

/// Loads the durable host key and cert. Fails closed when either file is missing.
pub fn load_host_tls(state_dir: &Path) -> Result<HostTlsMaterial, String> {
    let key_pem =
        fs::read_to_string(key_path(state_dir)).map_err(|e| format!("read host.key: {e}"))?;
    let cert_pem =
        fs::read_to_string(cert_path(state_dir)).map_err(|e| format!("read host.crt: {e}"))?;
    let key_pkcs8 = decode_pem_block(&key_pem, "PRIVATE KEY")
        .or_else(|_| decode_pem_block(&key_pem, "PKCS8 PRIVATE KEY"))?;
    let cert_der = decode_pem_block(&cert_pem, "CERTIFICATE")?;
    let fingerprint = cert_sha256(&cert_der);
    Ok(HostTlsMaterial {
        cert_der,
        key_pkcs8,
        cert_sha256: fingerprint,
    })
}

/// Builds a rustls server config from loaded host material.
pub fn server_config(material: &HostTlsMaterial) -> Result<Arc<ServerConfig>, String> {
    let cert = CertificateDer::from(material.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(material.key_pkcs8.clone()));
    // `deny.toml` pins `ring` over `aws-lc-rs` in default builds.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("TLS server config: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Builds a rustls client config that pins the host certificate fingerprint.
pub fn client_config(expected: [u8; 32]) -> Result<Arc<ClientConfig>, String> {
    // `deny.toml` pins `ring` over `aws-lc-rs` in default builds.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinVerifier {
        expected,
        algs: provider.signature_verification_algorithms,
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Server name that matches the durable host certificate SAN.
pub fn host_server_name() -> Result<ServerName<'static>, String> {
    ServerName::try_from("srx-pair.local").map_err(|e| format!("server name: {e}"))
}

#[derive(Debug)]
struct PinVerifier {
    expected: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        pin_fingerprint(&self.expected, end_entity.as_ref())
            .map_err(|_| Error::General(FINGERPRINT_MISMATCH.to_owned()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Renders the QR payload for a `v2` ticket and `8`-character short code.
pub fn qr_payload(ticket: &PairingTicket, short_code: &str) -> Result<String, String> {
    validate_pair_ticket_v2(ticket).map_err(str::to_owned)?;
    if short_code.len() != 8 {
        return Err("short code must be 8 Crockford characters.".to_owned());
    }
    let hex: String = ticket
        .cert_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    serde_json::to_string(&serde_json::json!({
        "ticket_version": ticket.ticket_version,
        "ticket_id": ticket.ticket_id,
        "host_node_id": ticket.host_node_id,
        "nonce": ticket.nonce,
        "expires_ns": ticket.expires_ns,
        "cert_sha256": hex,
        "lan_url": ticket.lan_url,
        "short_code": short_code,
    }))
    .map_err(|e| format!("QR payload: {e}"))
}

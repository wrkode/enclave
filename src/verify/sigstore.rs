//! Sigstore's keyless signing: certificates from a Fulcio authority, checked against a trusted
//! root, and entries in a Rekor transparency log that show a signature was made public.

use std::time::Duration;

use base64::Engine;
use ring::digest::{digest, SHA256};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Deserialize;

use super::der::{self, Tlv};
use super::keys::PublicKey;

/// Sigstore's public trusted root, as its TUF repository published it.
pub const PUBLIC_GOOD_ROOT: &str = include_str!("sigstore_trusted_root.json");

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

// Object identifiers, as the bytes inside their DER encoding.
const EKU_CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const FULCIO_ISSUER_V1: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 0x01];
const FULCIO_ISSUER_V2: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 0x08];
const SCT_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

/// A span of time in seconds since the epoch; no end means it is still valid.
#[derive(Clone, Copy, Debug)]
pub(super) struct Validity {
    start: i64,
    end: Option<i64>,
}

impl Validity {
    pub(super) fn contains(&self, time: i64) -> bool {
        time >= self.start && self.end.is_none_or(|end| time <= end)
    }
}

#[derive(Debug)]
struct Log {
    id: Vec<u8>,
    key: PublicKey,
    valid: Validity,
}

#[derive(Debug)]
pub(super) struct Authority {
    // The issuing certificate first and the root last.
    pub(super) chain: Vec<Vec<u8>>,
    pub(super) valid: Validity,
}

impl Authority {
    // Checks that `leaf` chains to this authority as of `time`, for the purpose `usage`.
    pub(super) fn verifies(
        &self,
        leaf: &[u8],
        time: i64,
        usage: &'static [u8],
    ) -> Result<(), String> {
        let end_entity_der = CertificateDer::from(leaf);
        let end_entity = webpki::EndEntityCert::try_from(&end_entity_der)
            .map_err(|e| format!("unreadable certificate: {e:?}"))?;
        let when = UnixTime::since_unix_epoch(Duration::from_secs(
            u64::try_from(time).map_err(|_| "a time before 1970")?,
        ));
        let anchor_der = CertificateDer::from(self.chain.last().unwrap().as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&anchor_der)
            .map_err(|e| format!("unusable root certificate: {e:?}"))?
            .to_owned();
        let intermediates: Vec<CertificateDer<'_>> = self.chain[..self.chain.len() - 1]
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        end_entity
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &[anchor],
                &intermediates,
                when,
                webpki::KeyUsage::required(usage),
                None,
                None,
            )
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
}

/// The keys and certificates keyless signatures are checked against.
#[derive(Debug)]
pub struct TrustedRoot {
    tlogs: Vec<Log>,
    ctlogs: Vec<Log>,
    authorities: Vec<Authority>,
    pub(super) timestamp_authorities: Vec<Authority>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootJson {
    media_type: String,
    #[serde(default)]
    tlogs: Vec<LogJson>,
    #[serde(default)]
    ctlogs: Vec<LogJson>,
    #[serde(default)]
    certificate_authorities: Vec<AuthorityJson>,
    #[serde(default)]
    timestamp_authorities: Vec<AuthorityJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogJson {
    public_key: KeyJson,
    log_id: LogIdJson,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyJson {
    raw_bytes: String,
    #[serde(default)]
    valid_for: Option<ValidForJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogIdJson {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorityJson {
    cert_chain: ChainJson,
    #[serde(default)]
    valid_for: Option<ValidForJson>,
}

#[derive(Deserialize)]
struct ChainJson {
    certificates: Vec<RawBytes>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBytes {
    raw_bytes: String,
}

#[derive(Deserialize)]
struct ValidForJson {
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
}

fn validity(valid_for: &Option<ValidForJson>) -> Result<Validity, String> {
    let Some(valid_for) = valid_for else {
        return Ok(Validity {
            start: i64::MIN,
            end: None,
        });
    };
    Ok(Validity {
        start: match &valid_for.start {
            Some(start) => rfc3339(start)?,
            None => i64::MIN,
        },
        end: valid_for.end.as_deref().map(rfc3339).transpose()?,
    })
}

impl TrustedRoot {
    pub fn parse(json: &str) -> Result<Self, String> {
        let root: RootJson =
            serde_json::from_str(json).map_err(|e| format!("invalid trusted root: {e}"))?;
        if !root
            .media_type
            .starts_with("application/vnd.dev.sigstore.trustedroot")
        {
            return Err(format!(
                "not a Sigstore trusted root (media type {})",
                root.media_type
            ));
        }
        // A log with a key type this tool does not read is left out rather than failing all.
        let logs = |logs: &[LogJson]| -> Result<Vec<Log>, String> {
            let mut out = Vec::new();
            for log in logs {
                let spki = decode(&log.public_key.raw_bytes)?;
                if let Ok(key) = PublicKey::from_spki(&spki) {
                    out.push(Log {
                        id: decode(&log.log_id.key_id)?,
                        key,
                        valid: validity(&log.public_key.valid_for)?,
                    });
                }
            }
            Ok(out)
        };
        let authorities = |list: &[AuthorityJson]| -> Result<Vec<Authority>, String> {
            let mut out = Vec::new();
            for authority in list {
                let chain = authority
                    .cert_chain
                    .certificates
                    .iter()
                    .map(|c| decode(&c.raw_bytes))
                    .collect::<Result<Vec<_>, _>>()?;
                if chain.is_empty() {
                    return Err("a certificate authority without certificates".to_string());
                }
                out.push(Authority {
                    chain,
                    valid: validity(&authority.valid_for)?,
                });
            }
            Ok(out)
        };
        Ok(TrustedRoot {
            tlogs: logs(&root.tlogs)?,
            ctlogs: logs(&root.ctlogs)?,
            authorities: authorities(&root.certificate_authorities)?,
            timestamp_authorities: authorities(&root.timestamp_authorities)?,
        })
    }

    pub fn public_good() -> Self {
        TrustedRoot::parse(PUBLIC_GOOD_ROOT).expect("the built-in trusted root parses")
    }
}

/// Who a Fulcio certificate was issued to: the OIDC issuer that vouched, and the identities
/// in the certificate (an email address or a URI such as a CI workflow).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subjects: Vec<String>,
}

struct Extension<'a> {
    oid: &'a [u8],
    value: &'a [u8],
    raw: &'a [u8],
}

struct Certificate<'a> {
    tbs_fields: Vec<Tlv<'a>>,
    issuer: &'a [u8],
    subject: &'a [u8],
    spki: &'a [u8],
    extensions: Vec<Extension<'a>>,
}

fn parse_certificate(der_bytes: &[u8]) -> Result<Certificate<'_>, String> {
    let cert = der::single(der_bytes, der::SEQUENCE)?;
    let mut parts = der::Reader::new(cert.value);
    let tbs = parts.expect(der::SEQUENCE)?;
    let mut fields = der::Reader::new(tbs.value);
    let mut tbs_fields = Vec::new();
    while !fields.is_empty() {
        tbs_fields.push(fields.read()?);
    }
    // version is optional: [0]; then serial, signature, issuer, validity, subject, key.
    let offset = usize::from(tbs_fields.first().map(|f| f.tag) == Some(0xa0));
    let field = |i: usize| {
        tbs_fields
            .get(offset + i)
            .copied()
            .ok_or_else(|| "truncated certificate".to_string())
    };
    let issuer = field(2)?;
    let subject = field(4)?;
    let spki = field(5)?;
    let mut extensions = Vec::new();
    if let Some(wrapper) = tbs_fields.iter().find(|f| f.tag == 0xa3) {
        let list = der::single(wrapper.value, der::SEQUENCE)?;
        let mut items = der::Reader::new(list.value);
        while !items.is_empty() {
            let item = items.expect(der::SEQUENCE)?;
            let mut ext = der::Reader::new(item.value);
            let oid = ext.expect(der::OID)?;
            ext.optional(der::BOOLEAN)?;
            let value = ext.expect(der::OCTET_STRING)?;
            extensions.push(Extension {
                oid: oid.value,
                value: value.value,
                raw: item.raw,
            });
        }
    }
    Ok(Certificate {
        tbs_fields,
        issuer: issuer.raw,
        subject: subject.raw,
        spki: spki.raw,
        extensions,
    })
}

impl Certificate<'_> {
    fn extension(&self, oid: &[u8]) -> Option<&Extension<'_>> {
        self.extensions.iter().find(|e| e.oid == oid)
    }

    fn identity(&self) -> Result<Identity, String> {
        let issuer = if let Some(ext) = self.extension(FULCIO_ISSUER_V2) {
            let value = der::single(ext.value, der::UTF8_STRING)?;
            String::from_utf8(value.value.to_vec())
        } else if let Some(ext) = self.extension(FULCIO_ISSUER_V1) {
            String::from_utf8(ext.value.to_vec())
        } else {
            return Err("the certificate names no OIDC issuer".to_string());
        }
        .map_err(|_| "the certificate's issuer is not text".to_string())?;

        let mut subjects = Vec::new();
        if let Some(ext) = self.extension(SUBJECT_ALT_NAME) {
            let names = der::single(ext.value, der::SEQUENCE)?;
            let mut reader = der::Reader::new(names.value);
            while !reader.is_empty() {
                let name = reader.read()?;
                // rfc822Name [1] and uniformResourceIdentifier [6], both IA5String.
                if name.tag == 0x81 || name.tag == 0x86 {
                    if let Ok(text) = std::str::from_utf8(name.value) {
                        subjects.push(text.to_string());
                    }
                }
            }
        }
        if subjects.is_empty() {
            return Err("the certificate names no email address or URI".to_string());
        }
        Ok(Identity { issuer, subjects })
    }

    // The certificate as it was before the timestamps were added, which is what the
    // certificate transparency logs signed.
    fn tbs_without_scts(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for field in &self.tbs_fields {
            if field.tag == 0xa3 {
                let kept: Vec<u8> = self
                    .extensions
                    .iter()
                    .filter(|e| e.oid != SCT_LIST)
                    .flat_map(|e| e.raw.iter().copied())
                    .collect();
                out.extend(der::encode(0xa3, &der::encode(der::SEQUENCE, &kept)));
            } else {
                out.extend_from_slice(field.raw);
            }
        }
        Ok(der::encode(der::SEQUENCE, &out))
    }
}

/// Checks a Fulcio certificate as of `time`, when the transparency log recorded the
/// signature: its chain to an authority of the trusted root, its code-signing purpose, and a
/// certificate transparency timestamp. Returns who it was issued to and its key.
pub fn check_certificate(
    root: &TrustedRoot,
    leaf: &[u8],
    time: i64,
) -> Result<(Identity, PublicKey), String> {
    let cert = parse_certificate(leaf)?;
    let mut issuer_spki = None;
    let mut failures = Vec::new();
    for authority in root.authorities.iter().filter(|a| a.valid.contains(time)) {
        match authority.verifies(leaf, time, EKU_CODE_SIGNING) {
            Ok(()) => {
                // The certificate that issued the leaf, whose key the timestamps commit to.
                for candidate in &authority.chain {
                    let parsed = parse_certificate(candidate)?;
                    if parsed.subject == cert.issuer {
                        issuer_spki = Some(parsed.spki.to_vec());
                        break;
                    }
                }
                break;
            }
            Err(e) => failures.push(e),
        }
    }
    let issuer_spki = issuer_spki.ok_or_else(|| {
        if failures.is_empty() {
            "no certificate authority of the trusted root was valid at the signing time".to_string()
        } else {
            format!(
                "the certificate does not chain to the trusted root at the signing time ({})",
                failures.join("; ")
            )
        }
    })?;
    check_scts(root, &cert, &issuer_spki)?;
    let key = PublicKey::from_spki(cert.spki)?;
    Ok((cert.identity()?, key))
}

// At least one embedded certificate transparency timestamp must come from a log of the
// trusted root and verify, which shows the certificate's issuance was made public.
fn check_scts(
    root: &TrustedRoot,
    cert: &Certificate<'_>,
    issuer_spki: &[u8],
) -> Result<(), String> {
    let ext = cert
        .extension(SCT_LIST)
        .ok_or("the certificate has no certificate transparency timestamp")?;
    let list = der::single(ext.value, der::OCTET_STRING)?.value;
    let tbs = cert.tbs_without_scts()?;
    let issuer_key_hash = digest(&SHA256, issuer_spki);
    let mut tls = Tls(list);
    let mut scts = Tls(tls.vec16()?);
    while !scts.0.is_empty() {
        let mut sct = Tls(scts.vec16()?);
        let version = sct.u8()?;
        let log_id = sct.take(32)?;
        let timestamp = sct.take(8)?;
        let extensions = sct.vec16()?;
        let _hash = sct.u8()?;
        let _algorithm = sct.u8()?;
        let signature = sct.vec16()?;
        if version != 0 {
            continue;
        }
        let Some(log) = root.ctlogs.iter().find(|l| l.id == log_id) else {
            continue;
        };
        let millis = u64::from_be_bytes(timestamp.try_into().unwrap());
        if !log.valid.contains((millis / 1000) as i64) {
            continue;
        }
        let mut signed = vec![0u8, 0u8];
        signed.extend_from_slice(timestamp);
        signed.extend_from_slice(&[0, 1]);
        signed.extend_from_slice(issuer_key_hash.as_ref());
        let len = u32::try_from(tbs.len()).map_err(|_| "certificate too large")?;
        signed.extend_from_slice(&len.to_be_bytes()[1..]);
        signed.extend_from_slice(&tbs);
        signed.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        signed.extend_from_slice(extensions);
        if log.key.verifies(&signed, signature) {
            return Ok(());
        }
    }
    Err("no certificate transparency timestamp verifies against the trusted root".to_string())
}

// Reads the TLS encoding certificate transparency uses.
struct Tls<'a>(&'a [u8]);

impl<'a> Tls<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("truncated certificate transparency data".to_string());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn vec16(&mut self) -> Result<&'a [u8], String> {
        let len = self.take(2)?;
        self.take(u16::from_be_bytes([len[0], len[1]]) as usize)
    }
}

/// An entry of a Rekor transparency log, as a signature carries it.
#[derive(Debug)]
pub struct LogEntry {
    /// The entry's body, base64 as the log returned it.
    pub body: String,
    /// When the log says it recorded the entry; a log that relies on timestamps from a
    /// timestamp authority gives none.
    pub integrated_time: Option<i64>,
    pub log_index: i64,
    pub log_id: Vec<u8>,
    pub signed_entry_timestamp: Option<Vec<u8>>,
    pub proof: Option<InclusionProof>,
}

#[derive(Debug)]
pub struct InclusionProof {
    pub log_index: u64,
    pub tree_size: u64,
    pub root_hash: Vec<u8>,
    pub hashes: Vec<Vec<u8>>,
    pub checkpoint: String,
}

impl LogEntry {
    /// The decoded body, a JSON document describing what was signed.
    pub fn body_json(&self) -> Result<serde_json::Value, String> {
        serde_json::from_slice(&decode(&self.body)?)
            .map_err(|e| format!("invalid transparency log entry: {e}"))
    }
}

/// Checks that the log recorded `entry`. A log that signs the time it recorded an entry gives
/// a signed entry timestamp, which is checked and whose time is returned; an inclusion proof,
/// when there is one, is checked as well. A log that does not (Rekor v2) gives an inclusion
/// proof, which is then required, and no time: the signing time comes from `timestamps`,
/// verified times from timestamp authorities, at each of which the log's key must have been
/// valid.
pub fn check_log_entry(
    root: &TrustedRoot,
    entry: &LogEntry,
    timestamps: &[i64],
) -> Result<Option<i64>, String> {
    let log = root
        .tlogs
        .iter()
        .find(|l| l.id == entry.log_id)
        .ok_or("the transparency log is not in the trusted root")?;
    let logged = match (&entry.signed_entry_timestamp, entry.integrated_time) {
        (Some(set), Some(time)) => {
            if !log.valid.contains(time) {
                return Err(
                    "the transparency log's key was not valid at the recorded time".to_string(),
                );
            }
            let canonical = format!(
                "{{\"body\":{},\"integratedTime\":{},\"logID\":\"{}\",\"logIndex\":{}}}",
                serde_json::Value::String(entry.body.clone()),
                time,
                hex(&entry.log_id),
                entry.log_index
            );
            if !log.key.verifies(canonical.as_bytes(), set) {
                return Err("the log's signed entry timestamp does not verify".to_string());
            }
            Some(time)
        }
        (Some(_), None) => {
            return Err("a signed entry timestamp without the time it signs".to_string())
        }
        (None, _) => {
            if entry.proof.is_none() {
                return Err(
                    "the log entry has neither a signed entry timestamp nor an inclusion proof"
                        .to_string(),
                );
            }
            if timestamps.is_empty() {
                return Err("the log entry has no signed entry timestamp, and there is no timestamp from a timestamp authority to say when it was made".to_string());
            }
            if !timestamps.iter().all(|time| log.valid.contains(*time)) {
                return Err(
                    "the transparency log's key was not valid at the timestamped time".to_string(),
                );
            }
            None
        }
    };
    if let Some(proof) = &entry.proof {
        check_inclusion(log, &decode(&entry.body)?, proof)?;
    }
    Ok(logged)
}

fn node(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut data = vec![1u8];
    data.extend_from_slice(left);
    data.extend_from_slice(right);
    digest(&SHA256, &data).as_ref().to_vec()
}

// The Merkle tree inclusion check of RFC 9162, section 2.1.3.2, then the checkpoint that
// commits the log to that tree.
fn check_inclusion(log: &Log, body: &[u8], proof: &InclusionProof) -> Result<(), String> {
    if proof.log_index >= proof.tree_size {
        return Err("inclusion proof index outside the tree".to_string());
    }
    let mut leaf = vec![0u8];
    leaf.extend_from_slice(body);
    let mut hash = digest(&SHA256, &leaf).as_ref().to_vec();
    let mut fn_ = proof.log_index;
    let mut sn = proof.tree_size - 1;
    for sibling in &proof.hashes {
        if sn == 0 {
            return Err("inclusion proof longer than the tree".to_string());
        }
        if fn_ & 1 == 1 || fn_ == sn {
            hash = node(sibling, &hash);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            hash = node(&hash, sibling);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 || hash != proof.root_hash {
        return Err("the inclusion proof does not lead to the tree's root".to_string());
    }

    // A signed note: origin, size and root hash, a blank line, then signature lines.
    let (note, signatures) = proof
        .checkpoint
        .split_once("\n\n")
        .ok_or("malformed checkpoint")?;
    let note = format!("{note}\n");
    let mut lines = note.lines();
    let _origin = lines.next().ok_or("malformed checkpoint")?;
    let size: u64 = lines
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or("malformed checkpoint size")?;
    let root_hash = decode(lines.next().ok_or("malformed checkpoint root")?)?;
    if size != proof.tree_size || root_hash != proof.root_hash {
        return Err("the checkpoint is for another tree".to_string());
    }
    let hint = &log.id[..4];
    for line in signatures.lines() {
        let Some(rest) = line.strip_prefix("\u{2014} ") else {
            continue;
        };
        let Some((_, signature)) = rest.rsplit_once(' ') else {
            continue;
        };
        let Ok(bytes) = B64.decode(signature) else {
            continue;
        };
        if bytes.len() > 4 && &bytes[..4] == hint && log.key.verifies(note.as_bytes(), &bytes[4..])
        {
            return Ok(());
        }
    }
    Err("the checkpoint is not signed by the transparency log".to_string())
}

pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    B64.decode(text.trim())
        .map_err(|e| format!("invalid base64: {e}"))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Seconds since the epoch for an RFC 3339 time in UTC, such as `2021-01-12T11:53:27.000Z`.
pub fn rfc3339(text: &str) -> Result<i64, String> {
    let bad = || format!("invalid time {text:?}");
    let text = text.strip_suffix('Z').ok_or_else(bad)?;
    let (date, time) = text.split_once('T').ok_or_else(bad)?;
    let time = time.split('.').next().ok_or_else(bad)?;
    let numbers = |s: &str, sep: char| -> Result<Vec<i64>, String> {
        s.split(sep)
            .map(|n| n.parse::<i64>().map_err(|_| bad()))
            .collect()
    };
    let (d, t) = (numbers(date, '-')?, numbers(time, ':')?);
    let [year, month, day] = <[i64; 3]>::try_from(d).map_err(|_| bad())?;
    let [hour, minute, second] = <[i64; 3]>::try_from(t).map_err(|_| bad())?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(bad());
    }
    // Days from the civil date, after Howard Hinnant's algorithm.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_read_as_utc_seconds() {
        assert_eq!(rfc3339("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(rfc3339("2021-01-12T11:53:27.000Z").unwrap(), 1_610_452_407);
        assert_eq!(rfc3339("2024-02-29T23:59:59Z").unwrap(), 1_709_251_199);
        assert!(rfc3339("2021-01-12 11:53:27").is_err());
        assert!(rfc3339("2021-13-01T00:00:00Z").is_err());
    }

    #[test]
    fn the_built_in_root_has_logs_and_authorities() {
        let root = TrustedRoot::public_good();
        assert!(!root.tlogs.is_empty());
        assert!(!root.ctlogs.is_empty());
        assert!(root.authorities.len() >= 2);
        assert!(!root.timestamp_authorities.is_empty());
    }

    #[test]
    fn an_inclusion_proof_is_checked_against_its_root() {
        // A tree of five leaves; the proof for leaf 2 is [leaf 3, node(0,1), leaf 4].
        let leaf = |data: &[u8]| {
            let mut v = vec![0u8];
            v.extend_from_slice(data);
            digest(&SHA256, &v).as_ref().to_vec()
        };
        let leaves: Vec<Vec<u8>> = (0..5u8).map(|i| leaf(&[i])).collect();
        let n01 = node(&leaves[0], &leaves[1]);
        let n23 = node(&leaves[2], &leaves[3]);
        let n0123 = node(&n01, &n23);
        let root_hash = node(&n0123, &leaves[4]);
        let (pair, spki) = super::super::keys::tests::p256();
        let key = PublicKey::from_spki(&spki).unwrap();
        let id = digest(&SHA256, &spki).as_ref().to_vec();
        let note = format!("example.test - 1\n5\n{}\n", B64.encode(&root_hash));
        let mut signed = id[..4].to_vec();
        signed.extend(super::super::keys::tests::sign(&pair, note.as_bytes()));
        let log = Log {
            id,
            key,
            valid: Validity {
                start: 0,
                end: None,
            },
        };
        let mut proof = InclusionProof {
            log_index: 2,
            tree_size: 5,
            root_hash: root_hash.clone(),
            hashes: vec![leaves[3].clone(), n01.clone(), leaves[4].clone()],
            checkpoint: format!("{note}\n\u{2014} example.test {}\n", B64.encode(&signed)),
        };
        check_inclusion(&log, &[2], &proof).unwrap();
        assert!(check_inclusion(&log, &[9], &proof).is_err());
        proof.hashes.swap(0, 1);
        assert!(check_inclusion(&log, &[2], &proof).is_err());
    }
}

//! Checking the signatures of images and charts against a verification policy: public keys,
//! or Sigstore identities for keyless signatures.

pub mod der;
pub mod keys;
pub mod sigstore;
pub mod timestamp;

use std::path::Path;

use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::Value;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document};
use crate::store::{Entry, Kind, Store};
use keys::{pem_block, PublicKey};
use sigstore::{check_certificate, check_log_entry, decode, hex, LogEntry, TrustedRoot};

pub const API_VERSION: &str = "enclave.wrkode.dev/v1alpha1";
pub const KIND: &str = "VerificationPolicy";

/// What cosign 3 records when it signs an image: an in-toto statement of this type.
pub const COSIGN_SIGN_PREDICATE: &str = "https://sigstore.dev/cosign/sign/v1";

const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const ANN_SIGNATURE: &str = "dev.cosignproject.cosign/signature";
const ANN_CERTIFICATE: &str = "dev.sigstore.cosign/certificate";
const ANN_BUNDLE: &str = "dev.sigstore.cosign/bundle";
const BUNDLE_PREFIX: &str = "application/vnd.dev.sigstore.bundle";
const IN_TOTO: &str = "application/vnd.in-toto+json";
const STATEMENTS: &[&str] = &[
    "https://in-toto.io/Statement/v1",
    "https://in-toto.io/Statement/v0.1",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyFile {
    api_version: String,
    kind: String,
    #[serde(default)]
    metadata: Option<serde_json::Map<String, Value>>,
    spec: PolicySpec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicySpec {
    #[serde(default)]
    trusted_root: Option<String>,
    #[serde(default)]
    unmatched: Unmatched,
    #[serde(default)]
    images: Vec<RuleSpec>,
    #[serde(default)]
    charts: Option<Vec<RuleSpec>>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Unmatched {
    #[default]
    Refuse,
    Allow,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleSpec {
    #[serde(rename = "match")]
    pattern: String,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    identities: Vec<Identity>,
    #[serde(default)]
    attestations: Vec<String>,
}

/// An identity a keyless signature must have been made by.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// The OIDC issuer, compared exactly.
    pub issuer: String,
    /// The email address or URI in the certificate; `*` matches any run of characters.
    pub subject: String,
}

#[derive(Debug)]
struct Rule {
    pattern: String,
    keys: Vec<(String, PublicKey)>,
    identities: Vec<Identity>,
    attestations: Vec<String>,
}

/// Which images and charts must be signed, and by whom.
#[derive(Debug)]
pub struct Policy {
    rules: Vec<Rule>,
    /// Rules for charts; `None` when the policy has no `charts` section and leaves charts
    /// unchecked.
    chart_rules: Option<Vec<Rule>>,
    allow_unmatched: bool,
    root: Option<TrustedRoot>,
}

// What is being checked, for the messages.
#[derive(Clone, Copy)]
enum Subject {
    Image,
    Chart,
}

impl Subject {
    fn noun(self) -> &'static str {
        match self {
            Subject::Image => "image",
            Subject::Chart => "chart",
        }
    }
}

/// How an image passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified(pub String);

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::path(path, e))?;
        Policy::parse(&text, path.parent().unwrap_or(Path::new(".")))
    }

    /// Reads a policy; keys and the trusted root are read relative to `base_dir`.
    pub fn parse(text: &str, base_dir: &Path) -> Result<Self> {
        let file: PolicyFile =
            crate::yaml::from_str(text).map_err(|e| Error::yaml("verification policy", e))?;
        let _ = file.metadata;
        if file.api_version != API_VERSION {
            return Err(invalid(format!(
                "apiVersion must be {API_VERSION}, found {}",
                file.api_version
            )));
        }
        if file.kind != KIND {
            return Err(invalid(format!("kind must be {KIND}, found {}", file.kind)));
        }
        let read = |name: &str| {
            let path = base_dir.join(name);
            std::fs::read_to_string(&path).map_err(|e| Error::path(&path, e))
        };
        let rules = file
            .spec
            .images
            .into_iter()
            .map(|spec| rule(spec, &read))
            .collect::<Result<Vec<_>>>()?;
        let chart_rules = file
            .spec
            .charts
            .map(|specs| {
                specs
                    .into_iter()
                    .map(|spec| rule(spec, &read))
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let keyless = rules
            .iter()
            .chain(chart_rules.iter().flatten())
            .any(|r| !r.identities.is_empty());
        let root = if keyless {
            Some(match &file.spec.trusted_root {
                Some(name) => TrustedRoot::parse(&read(name)?).map_err(invalid)?,
                None => TrustedRoot::public_good(),
            })
        } else {
            None
        };
        Ok(Policy {
            rules,
            chart_rules,
            allow_unmatched: file.spec.unmatched == Unmatched::Allow,
            root,
        })
    }

    /// Checks the image `name`, whose manifest or index is `subject`, against the signatures
    /// and referrers among `entries` that are about it. The first rule whose pattern matches
    /// the image's repository decides; an image no rule matches is refused unless the policy
    /// allows it.
    pub fn check(
        &self,
        store: &Store,
        name: &str,
        subject: &Digest,
        entries: &[Entry],
    ) -> Result<Verified> {
        let repository = crate::reference::Reference::parse(name)
            .map(|r| format!("{}/{}", r.registry, r.repository))
            .map_err(|e| refused(name, e.to_string()))?;
        let rule = self.rule_for(&self.rules, name, &repository)?;
        let Some(rule) = rule else {
            return Ok(allowed());
        };
        self.check_rule(rule, Subject::Image, store, name, subject, entries)
    }

    /// True when the policy has a `charts` section, so that charts are checked at all.
    pub fn covers_charts(&self) -> bool {
        self.chart_rules.is_some()
    }

    /// Checks the chart filed as `name` (`<chart>:<version>`), whose manifest is `subject`,
    /// the way [`Policy::check`] checks an image, with the rules for charts matched against
    /// the chart's name. `None` when the policy leaves charts unchecked.
    pub fn check_chart(
        &self,
        store: &Store,
        name: &str,
        subject: &Digest,
        entries: &[Entry],
    ) -> Result<Option<Verified>> {
        let Some(rules) = &self.chart_rules else {
            return Ok(None);
        };
        let chart = name.split(':').next().unwrap_or(name);
        match self.rule_for(rules, name, chart)? {
            None => Ok(Some(allowed())),
            Some(rule) => self
                .check_rule(rule, Subject::Chart, store, name, subject, entries)
                .map(Some),
        }
    }

    /// Decides on the chart `chart` from a classic repository before it is fetched. Such a
    /// chart has no signatures, so it passes only when no rule for charts matches it and the
    /// policy allows what no rule matches. `None` when the policy leaves charts unchecked.
    pub fn check_unsigned_chart(&self, chart: &str) -> Result<Option<Verified>> {
        let Some(rules) = &self.chart_rules else {
            return Ok(None);
        };
        match self.rule_for(rules, chart, chart)? {
            None => Ok(Some(allowed())),
            Some(rule) => Err(refused(
                chart,
                format!(
                    "it comes from a chart repository, which carries no signatures, and the rule for {} requires one",
                    rule.pattern
                ),
            )),
        }
    }

    // The first rule whose pattern matches `key`; `None` when no rule does and the policy
    // allows that.
    fn rule_for<'a>(&self, rules: &'a [Rule], name: &str, key: &str) -> Result<Option<&'a Rule>> {
        match rules.iter().find(|r| glob(&r.pattern, key)) {
            Some(rule) => Ok(Some(rule)),
            None if self.allow_unmatched => Ok(None),
            None => Err(refused(
                name,
                "no rule of the policy matches it".to_string(),
            )),
        }
    }

    fn check_rule(
        &self,
        rule: &Rule,
        kind: Subject,
        store: &Store,
        name: &str,
        subject: &Digest,
        entries: &[Entry],
    ) -> Result<Verified> {
        let mut reasons = Vec::new();
        let mut found = 0;
        for entry in about(entries, subject) {
            let manifest = match store.read_document(&entry.descriptor.digest) {
                Ok(Document::Manifest(manifest)) => manifest,
                Ok(Document::Index(_)) => continue,
                Err(e) => {
                    reasons.push(format!("{}: {e}", entry.descriptor.digest));
                    continue;
                }
            };
            for layer in &manifest.layers {
                let checked = if layer.media_type == SIMPLE_SIGNING
                    && layer.annotations.contains_key(ANN_SIGNATURE)
                {
                    found += 1;
                    self.blob(store, layer).and_then(|payload| {
                        self.simple_signing(rule, kind, subject, layer, &payload)
                    })
                } else if layer.media_type.starts_with(BUNDLE_PREFIX) {
                    found += 1;
                    self.blob(store, layer)
                        .and_then(|bundle| self.bundle(rule, kind, store, subject, &bundle))
                } else {
                    continue;
                };
                match checked {
                    Ok(verified) => return Ok(verified),
                    Err(reason) => reasons.push(reason),
                }
            }
        }
        if found == 0 {
            return Err(refused(
                name,
                format!(
                    "it has no signature, and the rule for {} requires one",
                    rule.pattern
                ),
            ));
        }
        reasons.sort();
        reasons.dedup();
        Err(refused(
            name,
            format!(
                "no signature satisfies the rule for {}: {}",
                rule.pattern,
                reasons.join("; ")
            ),
        ))
    }

    fn blob(&self, store: &Store, layer: &Descriptor) -> std::result::Result<Vec<u8>, String> {
        store
            .read_small_blob(&layer.digest)
            .map_err(|e| e.to_string())
    }

    fn root(&self) -> std::result::Result<&TrustedRoot, String> {
        self.root
            .as_ref()
            .ok_or_else(|| "no trusted root for keyless signatures".to_string())
    }

    // The older cosign format: a payload naming the subject, its signature in an annotation,
    // and for keyless signing the certificate and the transparency log entry next to it.
    fn simple_signing(
        &self,
        rule: &Rule,
        kind: Subject,
        subject: &Digest,
        layer: &Descriptor,
        payload: &[u8],
    ) -> std::result::Result<Verified, String> {
        let signature = decode(&layer.annotations[ANN_SIGNATURE])?;
        let doc: Value = serde_json::from_slice(payload)
            .map_err(|e| format!("unreadable signature payload: {e}"))?;
        let critical = &doc["critical"];
        if critical["type"] != "cosign container image signature"
            || critical["image"]["docker-manifest-digest"] != subject.as_str()
        {
            return Err(format!("a signature payload for another {}", kind.noun()));
        }
        for (name, key) in &rule.keys {
            if key.verifies(payload, &signature) {
                return Ok(Verified(format!("signed with the key {name}")));
            }
        }
        let Some(certificate) = layer.annotations.get(ANN_CERTIFICATE) else {
            return Err(if rule.keys.is_empty() {
                "a signature made with a key, and the rule lists no keys".to_string()
            } else {
                "a signature that none of the rule's keys verifies".to_string()
            });
        };
        if rule.identities.is_empty() {
            return Err("a keyless signature, and the rule lists no identities".to_string());
        }
        let root = self.root()?;
        let certificate = pem_block(certificate, "CERTIFICATE")?
            .ok_or("the certificate annotation holds no certificate")?;
        let bundle: Value = serde_json::from_str(
            layer
                .annotations
                .get(ANN_BUNDLE)
                .ok_or("a keyless signature without a transparency log entry")?,
        )
        .map_err(|e| format!("unreadable transparency log entry: {e}"))?;
        let body = &bundle["Payload"];
        let entry = LogEntry {
            body: text(&body["body"])?,
            integrated_time: Some(number(&body["integratedTime"])?),
            log_index: number(&body["logIndex"])?,
            log_id: unhex(&text(&body["logID"])?)?,
            signed_entry_timestamp: Some(decode(&text(&bundle["SignedEntryTimestamp"])?)?),
            proof: None,
        };
        let time =
            check_log_entry(root, &entry, &[])?.ok_or("a transparency log entry without a time")?;
        check_hashed_rekord(&entry.body_json()?, payload, &signature, &certificate)?;
        let (identity, key) = check_certificate(root, &certificate, time)?;
        if !key.verifies(payload, &signature) {
            return Err("the signature does not verify with its certificate".to_string());
        }
        matching_identity(rule, &identity).map(|found| Verified(format!("signed by {found}")))
    }

    // A Sigstore bundle: a DSSE envelope with an in-toto statement, which is what cosign 3
    // writes, or a signature over the manifest itself.
    fn bundle(
        &self,
        rule: &Rule,
        kind: Subject,
        store: &Store,
        subject: &Digest,
        bytes: &[u8],
    ) -> std::result::Result<Verified, String> {
        let bundle: Value =
            serde_json::from_slice(bytes).map_err(|e| format!("unreadable bundle: {e}"))?;
        let material = &bundle["verificationMaterial"];
        let (message, signature, what, content) = if let Some(envelope) = bundle.get("dsseEnvelope")
        {
            if envelope["payloadType"] != IN_TOTO {
                return Err("an envelope that is not an in-toto statement".to_string());
            }
            let payload = decode(&text(&envelope["payload"])?)?;
            let signatures = envelope["signatures"]
                .as_array()
                .filter(|s| s.len() == 1)
                .ok_or("an envelope without exactly one signature")?;
            let signature = decode(&text(&signatures[0]["sig"])?)?;
            let statement: Value = serde_json::from_slice(&payload)
                .map_err(|e| format!("unreadable in-toto statement: {e}"))?;
            if !STATEMENTS.iter().any(|t| statement["_type"] == *t) {
                return Err("an envelope that is not an in-toto statement".to_string());
            }
            let names_subject = statement["subject"].as_array().is_some_and(|subjects| {
                subjects
                    .iter()
                    .any(|s| s["digest"]["sha256"] == subject.hex())
            });
            if !names_subject {
                return Err(format!("a statement about another {}", kind.noun()));
            }
            let predicate = text(&statement["predicateType"])?;
            let what = if predicate == COSIGN_SIGN_PREDICATE {
                "signed".to_string()
            } else if rule.attestations.contains(&predicate) {
                format!("attested ({predicate})")
            } else {
                return Err(format!(
                    "an attestation of type {predicate}, which the rule does not accept"
                ));
            };
            let message = pae(IN_TOTO, &payload);
            (message, signature, what, Content::Dsse(payload))
        } else if let Some(message_signature) = bundle.get("messageSignature") {
            let expected = unhex(subject.hex())?;
            if message_signature["messageDigest"]["algorithm"] != "SHA2_256"
                || decode(&text(&message_signature["messageDigest"]["digest"])?)? != expected
            {
                return Err(format!(
                    "a message signature over something other than the {}",
                    kind.noun()
                ));
            }
            let manifest = store.read_small_blob(subject).map_err(|e| e.to_string())?;
            let signature = decode(&text(&message_signature["signature"])?)?;
            (manifest, signature, "signed".to_string(), Content::Message)
        } else {
            return Err("a bundle with neither an envelope nor a message signature".to_string());
        };

        for (name, key) in &rule.keys {
            if key.verifies(&message, &signature) {
                return Ok(Verified(format!("{what} with the key {name}")));
            }
        }
        let certificate = if let Some(raw) = material["certificate"]["rawBytes"].as_str() {
            decode(raw)?
        } else if let Some(raw) =
            material["x509CertificateChain"]["certificates"][0]["rawBytes"].as_str()
        {
            decode(raw)?
        } else {
            return Err(if rule.keys.is_empty() {
                "a signature made with a key, and the rule lists no keys".to_string()
            } else {
                "a signature that none of the rule's keys verifies".to_string()
            });
        };
        if rule.identities.is_empty() {
            return Err("a keyless signature, and the rule lists no identities".to_string());
        }
        let root = self.root()?;
        let tlog = material["tlogEntries"]
            .as_array()
            .and_then(|entries| entries.first())
            .ok_or("a keyless signature without a transparency log entry")?;
        let proof = match tlog.get("inclusionProof") {
            Some(proof) => Some(sigstore::InclusionProof {
                log_index: number(&proof["logIndex"])? as u64,
                tree_size: number(&proof["treeSize"])? as u64,
                root_hash: decode(&text(&proof["rootHash"])?)?,
                hashes: proof["hashes"]
                    .as_array()
                    .ok_or("an inclusion proof without hashes")?
                    .iter()
                    .map(|h| text(h).and_then(|h| decode(&h)))
                    .collect::<std::result::Result<_, _>>()?,
                checkpoint: text(&proof["checkpoint"]["envelope"])?,
            }),
            None => None,
        };
        // Timestamps from a timestamp authority, over the signature; each must verify.
        let mut times = Vec::new();
        for timestamp in material["timestampVerificationData"]["rfc3161Timestamps"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let der = decode(&text(&timestamp["signedTimestamp"])?)?;
            times.push(timestamp::check_timestamp(root, &der, &signature)?);
        }
        // A log that relies on timestamps (Rekor v2) records no time, so the field is absent or 0.
        let integrated_time = match tlog.get("integratedTime") {
            Some(value) => Some(number(value)?).filter(|time| *time > 0),
            None => None,
        };
        let entry = LogEntry {
            body: text(&tlog["canonicalizedBody"])?,
            integrated_time,
            log_index: number(&tlog["logIndex"])?,
            log_id: decode(&text(&tlog["logId"]["keyId"])?)?,
            signed_entry_timestamp: tlog["inclusionPromise"]["signedEntryTimestamp"]
                .as_str()
                .map(decode)
                .transpose()?,
            proof,
        };
        times.extend(check_log_entry(root, &entry, &times)?);
        let body = entry.body_json()?;
        match content {
            Content::Message => check_hashed_rekord(&body, &message, &signature, &certificate)?,
            // Rekor v2 logs an envelope as a signature over its pre-authentication encoding;
            // its own kind for envelopes is deprecated, and not accepted here.
            Content::Dsse(_) if body["kind"] == "hashedrekord" && body["apiVersion"] == "0.0.2" => {
                check_hashed_rekord(&body, &message, &signature, &certificate)?
            }
            Content::Dsse(payload) => check_dsse_entry(&body, &payload, &signature, &certificate)?,
        }
        // The certificate must have been valid at every time something vouched for.
        let (&first, rest) = times
            .split_first()
            .ok_or("nothing says when the signature was made")?;
        let (identity, key) = check_certificate(root, &certificate, first)?;
        for time in rest {
            check_certificate(root, &certificate, *time)?;
        }
        if !key.verifies(&message, &signature) {
            return Err("the signature does not verify with its certificate".to_string());
        }
        matching_identity(rule, &identity).map(|found| Verified(format!("{what} by {found}")))
    }
}

fn refused(name: &str, reason: String) -> Error {
    Error::NotVerified {
        name: name.to_string(),
        reason,
    }
}

fn allowed() -> Verified {
    Verified("no rule matches; the policy allows it".to_string())
}

fn invalid(reason: String) -> Error {
    Error::Other(format!("invalid verification policy: {reason}"))
}

fn rule(spec: RuleSpec, read: &dyn Fn(&str) -> Result<String>) -> Result<Rule> {
    if spec.pattern.is_empty() {
        return Err(invalid("a rule needs match".to_string()));
    }
    if spec.keys.is_empty() && spec.identities.is_empty() {
        return Err(invalid(format!(
            "the rule for {} needs keys or identities",
            spec.pattern
        )));
    }
    let mut keys = Vec::new();
    for name in &spec.keys {
        let key = PublicKey::from_pem(&read(name)?).map_err(|e| invalid(format!("{name}: {e}")))?;
        keys.push((name.clone(), key));
    }
    for identity in &spec.identities {
        if identity.issuer.is_empty() || identity.subject.is_empty() {
            return Err(invalid(format!(
                "an identity in the rule for {} needs issuer and subject",
                spec.pattern
            )));
        }
    }
    Ok(Rule {
        pattern: spec.pattern,
        keys,
        identities: spec.identities,
        attestations: spec.attestations,
    })
}

enum Content {
    Message,
    Dsse(Vec<u8>),
}

/// The signatures and referrers among `entries` that are about `subject`.
pub fn about<'a>(entries: &'a [Entry], subject: &'a Digest) -> impl Iterator<Item = &'a Entry> {
    entries.iter().filter(move |e| {
        matches!(e.kind, Kind::Signature | Kind::Referrer) && e.subject() == Some(subject.as_str())
    })
}

fn matching_identity(
    rule: &Rule,
    identity: &sigstore::Identity,
) -> std::result::Result<String, String> {
    for wanted in &rule.identities {
        if wanted.issuer == identity.issuer {
            if let Some(subject) = identity.subjects.iter().find(|s| glob(&wanted.subject, s)) {
                return Ok(format!("{subject} ({})", identity.issuer));
            }
        }
    }
    Err(format!(
        "a signature by {} ({}), which is not an identity the rule accepts",
        identity.subjects.join(", "),
        identity.issuer
    ))
}

// The log entry must be about this very signature: the same digest, signature and
// certificate, so that a valid entry for something else cannot be reused.
fn check_hashed_rekord(
    body: &Value,
    message: &[u8],
    signature: &[u8],
    certificate: &[u8],
) -> std::result::Result<(), String> {
    let mismatch = || Err("the transparency log entry is about another signature".to_string());
    if body["kind"] != "hashedrekord" {
        return Err(format!(
            "a transparency log entry of kind {}, where hashedrekord was expected",
            body["kind"]
        ));
    }
    let spec = &body["spec"];
    if body["apiVersion"] == "0.0.2" {
        // Rekor v2: binary fields as base64, and the certificate as DER.
        let spec = &spec["hashedRekordV002"];
        if spec["data"]["algorithm"] != "SHA2_256"
            || decode(&text(&spec["data"]["digest"])?)? != digest(&SHA256, message).as_ref()
            || decode(&text(&spec["signature"]["content"])?)? != signature
            || !same_der_certificate(&spec["signature"]["verifier"], certificate)?
        {
            return mismatch();
        }
        return Ok(());
    }
    if spec["data"]["hash"]["algorithm"] != "sha256"
        || spec["data"]["hash"]["value"] != hex(digest(&SHA256, message).as_ref())
        || decode(&text(&spec["signature"]["content"])?)? != signature
        || !same_certificate(&spec["signature"]["publicKey"]["content"], certificate)?
    {
        return mismatch();
    }
    Ok(())
}

// A Rekor v2 verifier: the certificate's DER, base64.
fn same_der_certificate(verifier: &Value, certificate: &[u8]) -> std::result::Result<bool, String> {
    Ok(match verifier["x509Certificate"]["rawBytes"].as_str() {
        Some(raw) => decode(raw)? == certificate,
        None => false,
    })
}

fn check_dsse_entry(
    body: &Value,
    payload: &[u8],
    signature: &[u8],
    certificate: &[u8],
) -> std::result::Result<(), String> {
    if body["kind"] != "dsse" {
        return Err(format!(
            "a transparency log entry of kind {}, where dsse was expected",
            body["kind"]
        ));
    }
    let spec = &body["spec"];
    let payload_hash = &spec["payloadHash"];
    if payload_hash["algorithm"] != "sha256"
        || payload_hash["value"] != hex(digest(&SHA256, payload).as_ref())
    {
        return Err("the transparency log entry is about another statement".to_string());
    }
    for entry in spec["signatures"].as_array().into_iter().flatten() {
        if decode(&text(&entry["signature"])?)? == signature
            && same_certificate(&entry["verifier"], certificate)?
        {
            return Ok(());
        }
    }
    Err("the transparency log entry is about another signature".to_string())
}

// Log entries hold the certificate as base64 of its PEM text.
fn same_certificate(value: &Value, certificate: &[u8]) -> std::result::Result<bool, String> {
    let pem = decode(&text(value)?)?;
    let pem = String::from_utf8(pem).map_err(|_| "a certificate that is not PEM text")?;
    Ok(pem_block(&pem, "CERTIFICATE")?.as_deref() == Some(certificate))
}

// The DSSE pre-authentication encoding, which is what an envelope's signature covers.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

fn text(value: &Value) -> std::result::Result<String, String> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "a field is missing or not text".to_string())
}

// Numbers appear as JSON numbers in some formats and as strings in others.
fn number(value: &Value) -> std::result::Result<i64, String> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .ok_or_else(|| "a number is missing".to_string())
}

fn unhex(text: &str) -> std::result::Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("invalid hex".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}

/// True when `text` matches `pattern`, where `*` stands for any run of characters.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests;

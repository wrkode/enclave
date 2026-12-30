//! RFC 3161 timestamps from a timestamp authority, which say when a signature existed. A
//! transparency log that does not sign the time it records an entry (Rekor v2) relies on them.

use super::der::{self, Reader, Tlv};
use super::keys::{Hash, PublicKey};
use super::sigstore::TrustedRoot;

// Object identifiers, as the bytes inside their DER encoding.
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const EKU_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

const INTEGER: u8 = 0x02;
const SET: u8 = 0x31;
const GENERALIZED_TIME: u8 = 0x18;
const EXPLICIT_0: u8 = 0xa0;
const IMPLICIT_1: u8 = 0xa1;

/// Checks a timestamp, the DER of a TimeStampResp or of the token alone, over `signature`:
/// that it covers those bytes, that it is signed by a timestamp authority of the trusted root
/// that was valid at the time it gives, and that its signing certificate chains to that
/// authority with the timestamping purpose. Returns that time, in seconds since the epoch.
pub fn check_timestamp(root: &TrustedRoot, der: &[u8], signature: &[u8]) -> Result<i64, String> {
    let token = token(der)?;
    let signed = parse_signed_data(token)?;

    let tst = parse_tst_info(signed.tst_info)?;
    if tst.imprint != tst.imprint_hash.digest(signature) {
        return Err("the timestamp is about something other than the signature".to_string());
    }
    if signed.content_type != TST_INFO
        || signed.message_digest != signed.digest_hash.digest(signed.tst_info)
    {
        return Err("the timestamp's signed attributes do not match its content".to_string());
    }
    // The signature covers the signed attributes encoded as a SET, not with their [0] tag.
    let mut attributes = signed.signed_attributes.to_vec();
    attributes[0] = SET;

    let mut failures = Vec::new();
    for authority in root
        .timestamp_authorities
        .iter()
        .filter(|a| a.valid.contains(tst.time))
    {
        let candidates = signed
            .certificates
            .iter()
            .copied()
            .chain(authority.chain.first().map(Vec::as_slice));
        for candidate in candidates {
            let Ok(key) = signer_key(candidate) else {
                continue;
            };
            if !key.verifies_with(signed.signature_hash, &attributes, signed.signature) {
                continue;
            }
            match authority.verifies(candidate, tst.time, EKU_TIME_STAMPING) {
                Ok(()) => return Ok(tst.time),
                Err(e) => failures.push(e),
            }
        }
    }
    Err(if failures.is_empty() {
        "the timestamp is not signed by a timestamp authority of the trusted root valid at its time"
            .to_string()
    } else {
        format!(
            "the timestamp's certificate does not chain to a timestamp authority of the trusted root ({})",
            failures.join("; ")
        )
    })
}

// The ContentInfo holding the token, from a TimeStampResp or as it is.
fn token(der: &[u8]) -> Result<Tlv<'_>, String> {
    let outer = der::single(der, der::SEQUENCE)?;
    let mut fields = Reader::new(outer.value);
    let first = fields.read()?;
    if first.tag == der::OID {
        return Ok(outer);
    }
    // PKIStatusInfo: granted (0) or granted with modifications (1).
    let status = Reader::new(first.value).expect(INTEGER)?;
    if status.value != [0] && status.value != [1] {
        return Err("the timestamp authority did not grant the timestamp".to_string());
    }
    fields
        .expect(der::SEQUENCE)
        .map_err(|_| "a timestamp response without a token".to_string())
}

struct SignedData<'a> {
    tst_info: &'a [u8],
    certificates: Vec<&'a [u8]>,
    digest_hash: Hash,
    signed_attributes: &'a [u8],
    content_type: &'a [u8],
    message_digest: &'a [u8],
    signature_hash: Hash,
    signature: &'a [u8],
}

fn parse_signed_data(content_info: Tlv<'_>) -> Result<SignedData<'_>, String> {
    let mut info = Reader::new(content_info.value);
    if info.expect(der::OID)?.value != SIGNED_DATA {
        return Err("a timestamp that is not signed data".to_string());
    }
    let signed = der::single(info.expect(EXPLICIT_0)?.value, der::SEQUENCE)?;
    let mut fields = Reader::new(signed.value);
    fields.expect(INTEGER)?;
    fields.expect(SET)?;
    let mut encapsulated = Reader::new(fields.expect(der::SEQUENCE)?.value);
    if encapsulated.expect(der::OID)?.value != TST_INFO {
        return Err("a timestamp whose content is not timestamp information".to_string());
    }
    let tst_info = der::single(encapsulated.expect(EXPLICIT_0)?.value, der::OCTET_STRING)?.value;
    let mut certificates = Vec::new();
    if let Some(list) = fields.optional(EXPLICIT_0)? {
        let mut list = Reader::new(list.value);
        while !list.is_empty() {
            certificates.push(list.read()?.raw);
        }
    }
    fields.optional(IMPLICIT_1)?;
    let mut signers = Reader::new(fields.expect(SET)?.value);
    let signer = signers.expect(der::SEQUENCE)?;
    if !signers.is_empty() {
        return Err("a timestamp with more than one signer".to_string());
    }

    let mut signer = Reader::new(signer.value);
    signer.expect(INTEGER)?;
    signer.read()?; // which certificate signed, which the signature itself settles
    let digest_hash = hash(algorithm(signer.expect(der::SEQUENCE)?)?)?;
    let signed_attributes = signer
        .optional(EXPLICIT_0)?
        .ok_or("a timestamp without signed attributes")?
        .raw;
    let signature_algorithm = algorithm(signer.expect(der::SEQUENCE)?)?;
    let signature = signer.expect(der::OCTET_STRING)?.value;
    let signature_hash = match signature_algorithm {
        ECDSA_SHA256 | RSA_SHA256 => Hash::Sha256,
        ECDSA_SHA384 | RSA_SHA384 => Hash::Sha384,
        ECDSA_SHA512 | RSA_SHA512 => Hash::Sha512,
        _ => digest_hash,
    };

    let (mut content_type, mut message_digest) = (None, None);
    let mut attributes = Reader::new(der::single(signed_attributes, EXPLICIT_0)?.value);
    while !attributes.is_empty() {
        let mut attribute = Reader::new(attributes.expect(der::SEQUENCE)?.value);
        let oid = attribute.expect(der::OID)?.value;
        let mut values = Reader::new(attribute.expect(SET)?.value);
        match oid {
            CONTENT_TYPE => content_type = Some(values.expect(der::OID)?.value),
            MESSAGE_DIGEST => message_digest = Some(values.expect(der::OCTET_STRING)?.value),
            _ => {}
        }
    }
    Ok(SignedData {
        tst_info,
        certificates,
        digest_hash,
        signed_attributes,
        content_type: content_type.ok_or("a timestamp without a content type attribute")?,
        message_digest: message_digest.ok_or("a timestamp without a message digest attribute")?,
        signature_hash,
        signature,
    })
}

struct TstInfo {
    imprint_hash: Hash,
    imprint: Vec<u8>,
    time: i64,
}

fn parse_tst_info(der: &[u8]) -> Result<TstInfo, String> {
    let info = der::single(der, der::SEQUENCE)?;
    let mut fields = Reader::new(info.value);
    fields.expect(INTEGER)?;
    fields.expect(der::OID)?;
    let mut imprint = Reader::new(fields.expect(der::SEQUENCE)?.value);
    let imprint_hash = hash(algorithm(imprint.expect(der::SEQUENCE)?)?)?;
    let imprint = imprint.expect(der::OCTET_STRING)?.value.to_vec();
    fields.expect(INTEGER)?;
    let time = generalized_time(fields.expect(GENERALIZED_TIME)?.value)?;
    Ok(TstInfo {
        imprint_hash,
        imprint,
        time,
    })
}

// The OID of an AlgorithmIdentifier.
fn algorithm<'a>(identifier: Tlv<'a>) -> Result<&'a [u8], String> {
    Ok(Reader::new(identifier.value).expect(der::OID)?.value)
}

fn hash(oid: &[u8]) -> Result<Hash, String> {
    match oid {
        SHA256 => Ok(Hash::Sha256),
        SHA384 => Ok(Hash::Sha384),
        SHA512 => Ok(Hash::Sha512),
        _ => Err("a timestamp made with an unsupported hash".to_string()),
    }
}

fn signer_key(certificate: &[u8]) -> Result<PublicKey, String> {
    // Certificate: tbsCertificate, whose sixth field after the optional version is the key.
    let cert = der::single(certificate, der::SEQUENCE)?;
    let tbs = Reader::new(cert.value).expect(der::SEQUENCE)?;
    let mut fields = Reader::new(tbs.value);
    fields.optional(EXPLICIT_0)?;
    for _ in 0..5 {
        fields.read()?;
    }
    PublicKey::from_spki(fields.expect(der::SEQUENCE)?.raw)
}

// GeneralizedTime in UTC, `YYYYMMDDHHMMSS` with optional fractions and a final `Z`.
fn generalized_time(value: &[u8]) -> Result<i64, String> {
    let text = std::str::from_utf8(value).map_err(|_| "an unreadable timestamp time")?;
    let bad = || format!("an unreadable timestamp time {text:?}");
    let digits = text.strip_suffix('Z').ok_or_else(bad)?;
    let digits = digits.split('.').next().ok_or_else(bad)?;
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    super::sigstore::rfc3339(&format!(
        "{}-{}-{}T{}:{}:{}Z",
        &digits[0..4],
        &digits[4..6],
        &digits[6..8],
        &digits[8..10],
        &digits[10..12],
        &digits[12..14]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::sigstore::decode;

    fn dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/signatures/sigstore-python")
    }

    // The staging trusted root, changed by `change` first.
    fn staging_root(change: impl FnOnce(&mut serde_json::Value)) -> TrustedRoot {
        let mut root: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir().join("staging_trusted_root.json")).unwrap(),
        )
        .unwrap();
        change(&mut root);
        TrustedRoot::parse(&root.to_string()).unwrap()
    }

    fn staging() -> (TrustedRoot, Vec<u8>, Vec<u8>) {
        let dir = dir();
        let root = staging_root(|_| {});
        let bundle: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("staging-rekor-v2.txt.sigstore.json")).unwrap(),
        )
        .unwrap();
        let response = decode(
            bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"][0]
                ["signedTimestamp"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let signature = decode(bundle["messageSignature"]["signature"].as_str().unwrap()).unwrap();
        (root, response, signature)
    }

    #[test]
    fn a_response_and_its_token_alone_give_the_same_time() {
        let (root, response, signature) = staging();
        let time = check_timestamp(&root, &response, &signature).unwrap();
        // 2025-06-09, within the signing certificate's ten minutes.
        assert_eq!(time / 86_400, 20_248);
        let token = token(&response).unwrap().raw.to_vec();
        assert_eq!(check_timestamp(&root, &token, &signature), Ok(time));
        assert!(check_timestamp(&root, &response, b"another signature")
            .unwrap_err()
            .contains("something other than the signature"));
        let public = TrustedRoot::public_good();
        assert!(check_timestamp(&public, &response, &signature).is_err());
    }

    #[test]
    fn the_authority_must_be_valid_at_the_time_and_its_chain_must_hold() {
        let (_, response, signature) = staging();
        let ended = staging_root(|root| {
            for authority in root["timestampAuthorities"].as_array_mut().unwrap() {
                authority["validFor"]["end"] = "2025-06-01T00:00:00Z".into();
            }
        });
        assert!(check_timestamp(&ended, &response, &signature)
            .unwrap_err()
            .contains("valid at its time"));

        // The certificate the token carries does not chain to another authority's root.
        let elsewhere = staging_root(|root| {
            let fulcio = root["certificateAuthorities"][0]["certChain"].clone();
            for authority in root["timestampAuthorities"].as_array_mut().unwrap() {
                authority["certChain"] = fulcio.clone();
            }
        });
        assert!(check_timestamp(&elsewhere, &response, &signature)
            .unwrap_err()
            .contains("does not chain"));
    }

    #[test]
    fn a_changed_time_breaks_the_signed_digest() {
        let (root, mut response, signature) = staging();
        let at = response
            .windows(10)
            .position(|w| w == b"2025060911")
            .expect("the time is in the token");
        response[at + 3] = b'4';
        assert!(check_timestamp(&root, &response, &signature)
            .unwrap_err()
            .contains("signed attributes do not match"));
    }

    #[test]
    fn a_refused_request_is_not_a_timestamp() {
        // PKIStatusInfo { status: rejection (2) }, and no token.
        let refused = der::encode(
            der::SEQUENCE,
            &der::encode(der::SEQUENCE, &der::encode(INTEGER, &[2])),
        );
        let (root, _, signature) = staging();
        assert!(check_timestamp(&root, &refused, &signature)
            .unwrap_err()
            .contains("did not grant"));
    }

    #[test]
    fn generalized_times_are_read_in_utc() {
        assert_eq!(generalized_time(b"19700101000001Z"), Ok(1));
        assert_eq!(generalized_time(b"20250609115736.123Z"), Ok(1_749_470_256));
        for bad in [
            &b"20250609115736"[..],
            b"2025060911573Z",
            b"2025-06-09T11:57:36Z",
        ] {
            assert!(generalized_time(bad).is_err());
        }
    }
}

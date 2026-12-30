//! Public keys as signing tools write them, and checking a signature with one.

use base64::Engine;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

use super::der;

// Object identifiers, as the bytes inside their DER encoding.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// A hash function a signature can be made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            Hash::Sha256 => &ring::digest::SHA256,
            Hash::Sha384 => &ring::digest::SHA384,
            Hash::Sha512 => &ring::digest::SHA512,
        };
        ring::digest::digest(algorithm, data).as_ref().to_vec()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Algorithm {
    EcdsaP256,
    EcdsaP384,
    Ed25519,
    Rsa,
}

/// A public key: ECDSA on P-256 or P-384, Ed25519, or RSA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    algorithm: Algorithm,
    // The key as the signature library takes it: the point, or the RSA public key structure.
    key: Vec<u8>,
    /// The key's SubjectPublicKeyInfo, as hashed for key identifiers.
    pub spki: Vec<u8>,
}

impl PublicKey {
    /// Reads a `PUBLIC KEY` PEM block, as `cosign generate-key-pair` and OpenSSL write it.
    pub fn from_pem(text: &str) -> Result<Self, String> {
        let der = pem_block(text, "PUBLIC KEY")?.ok_or("no PUBLIC KEY block found")?;
        PublicKey::from_spki(&der)
    }

    /// Reads a DER SubjectPublicKeyInfo.
    pub fn from_spki(spki: &[u8]) -> Result<Self, String> {
        let outer = der::single(spki, der::SEQUENCE)?;
        let mut fields = der::Reader::new(outer.value);
        let algorithm = fields.expect(der::SEQUENCE)?;
        let key = fields.expect(der::BIT_STRING)?;
        if !fields.is_empty() {
            return Err("trailing data in the public key".to_string());
        }
        let mut alg = der::Reader::new(algorithm.value);
        let oid = alg.expect(der::OID)?;
        let algorithm = match oid.value {
            EC_PUBLIC_KEY => match alg.expect(der::OID)?.value {
                P256 => Algorithm::EcdsaP256,
                P384 => Algorithm::EcdsaP384,
                _ => return Err("unsupported elliptic curve".to_string()),
            },
            ED25519 => Algorithm::Ed25519,
            RSA => Algorithm::Rsa,
            _ => return Err("unsupported public key algorithm".to_string()),
        };
        Ok(PublicKey {
            algorithm,
            key: der::bit_string_bytes(&key)?.to_vec(),
            spki: spki.to_vec(),
        })
    }

    /// True when `signature` is this key's signature over `message`, made with the hash
    /// `hash`. Ed25519 has its own hash and ignores it.
    pub fn verifies_with(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let algorithm: &'static dyn VerificationAlgorithm = match (&self.algorithm, hash) {
            (Algorithm::EcdsaP256, Hash::Sha256) => &signature::ECDSA_P256_SHA256_ASN1,
            (Algorithm::EcdsaP256, Hash::Sha384) => &signature::ECDSA_P256_SHA384_ASN1,
            (Algorithm::EcdsaP384, Hash::Sha256) => &signature::ECDSA_P384_SHA256_ASN1,
            (Algorithm::EcdsaP384, Hash::Sha384) => &signature::ECDSA_P384_SHA384_ASN1,
            (Algorithm::EcdsaP256 | Algorithm::EcdsaP384, Hash::Sha512) => return false,
            (Algorithm::Ed25519, _) => &signature::ED25519,
            (Algorithm::Rsa, Hash::Sha256) => &signature::RSA_PKCS1_2048_8192_SHA256,
            (Algorithm::Rsa, Hash::Sha384) => &signature::RSA_PKCS1_2048_8192_SHA384,
            (Algorithm::Rsa, Hash::Sha512) => &signature::RSA_PKCS1_2048_8192_SHA512,
        };
        UnparsedPublicKey::new(algorithm, &self.key)
            .verify(message, signature)
            .is_ok()
    }

    /// True when `signature` is this key's signature over `message`.
    pub fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        let algorithms: &[&'static dyn VerificationAlgorithm] = match self.algorithm {
            Algorithm::EcdsaP256 => &[&signature::ECDSA_P256_SHA256_ASN1],
            Algorithm::EcdsaP384 => &[&signature::ECDSA_P384_SHA384_ASN1],
            Algorithm::Ed25519 => &[&signature::ED25519],
            Algorithm::Rsa => &[
                &signature::RSA_PKCS1_2048_8192_SHA256,
                &signature::RSA_PSS_2048_8192_SHA256,
            ],
        };
        algorithms.iter().any(|algorithm| {
            UnparsedPublicKey::new(*algorithm, &self.key)
                .verify(message, signature)
                .is_ok()
        })
    }
}

/// The contents of the first PEM block labelled `label`, if there is one.
pub fn pem_block(text: &str, label: &str) -> Result<Option<Vec<u8>>, String> {
    Ok(pem_blocks(text, label)?.into_iter().next())
}

/// The contents of every PEM block labelled `label`, in order.
pub fn pem_blocks(text: &str, label: &str) -> Result<Vec<Vec<u8>>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let stop = after
            .find(&end)
            .ok_or_else(|| format!("unterminated {label} block"))?;
        let body: String = after[..stop].split_whitespace().collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|e| format!("invalid base64 in a {label} block: {e}"))?;
        blocks.push(bytes);
        rest = &after[stop + end.len()..];
    }
    Ok(blocks)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// A P-256 key pair for tests, with its public key as SubjectPublicKeyInfo.
    pub fn p256() -> (EcdsaKeyPair, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let mut algorithm = der::encode(der::OID, EC_PUBLIC_KEY);
        algorithm.extend(der::encode(der::OID, P256));
        let mut spki = der::encode(der::SEQUENCE, &algorithm);
        let mut point = vec![0u8];
        point.extend_from_slice(pair.public_key().as_ref());
        spki.extend(der::encode(der::BIT_STRING, &point));
        (pair, der::encode(der::SEQUENCE, &spki))
    }

    pub fn sign(pair: &EcdsaKeyPair, message: &[u8]) -> Vec<u8> {
        pair.sign(&SystemRandom::new(), message)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    pub fn pem(label: &str, der: &[u8]) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn a_signature_verifies_only_with_its_key_and_message() {
        let (pair, spki) = p256();
        let (_, other) = p256();
        let key = PublicKey::from_pem(&pem("PUBLIC KEY", &spki)).unwrap();
        let signature = sign(&pair, b"message");
        assert!(key.verifies(b"message", &signature));
        assert!(!key.verifies(b"messagf", &signature));
        assert!(!PublicKey::from_spki(&other)
            .unwrap()
            .verifies(b"message", &signature));
    }

    #[test]
    fn a_cosign_public_key_is_read() {
        let text = include_str!("../../tests/fixtures/signatures/cosign.pub");
        let key = PublicKey::from_pem(text).unwrap();
        assert_eq!(key.algorithm, Algorithm::EcdsaP256);
        assert_eq!(key.key.len(), 65);
    }

    #[test]
    fn other_pem_blocks_and_garbage_are_refused() {
        assert!(PublicKey::from_pem(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        )
        .is_err());
        assert!(PublicKey::from_pem(
            "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n"
        )
        .is_err());
        assert!(PublicKey::from_spki(b"\x30\x00").is_err());
    }
}

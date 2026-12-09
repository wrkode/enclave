//! SHA-256 content digests in the `sha256:<hex>` form OCI uses.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};

const PREFIX: &str = "sha256:";
const HEX_LEN: usize = 64;

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl Digest {
    pub fn parse(input: &str) -> Result<Self> {
        match input.strip_prefix(PREFIX) {
            Some(hex) if is_lower_hex(hex) => Ok(Digest(input.to_string())),
            _ => Err(Error::InvalidDigest(input.to_string())),
        }
    }

    pub fn from_hex(hex: &str) -> Result<Self> {
        if is_lower_hex(hex) {
            Ok(Digest(format!("{PREFIX}{hex}")))
        } else {
            Err(Error::InvalidDigest(hex.to_string()))
        }
    }

    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(bytes);
        hasher.finish().0
    }

    pub fn hex(&self) -> &str {
        &self.0[PREFIX.len()..]
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// Uppercase is rejected because the hex doubles as a file name and must have one spelling.
fn is_lower_hex(hex: &str) -> bool {
    hex.len() == HEX_LEN && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Digest {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Digest::parse(&value)
    }
}

impl From<Digest> for String {
    fn from(digest: Digest) -> String {
        digest.0
    }
}

/// Incremental SHA-256 that also counts the bytes it has seen.
pub struct Hasher {
    inner: Sha256,
    len: u64,
}

impl Hasher {
    pub fn new() -> Self {
        Hasher {
            inner: Sha256::new(),
            len: 0,
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
        self.len += bytes.len() as u64;
    }

    pub fn finish(self) -> (Digest, u64) {
        let hash = self.inner.finalize();
        let mut hex = String::with_capacity(HEX_LEN);
        for byte in hash {
            hex.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
            hex.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
        }
        (Digest(format!("{PREFIX}{hex}")), self.len)
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Hasher::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn digest_of_empty_input_is_the_known_value() {
        assert_eq!(Digest::of(b"").as_str(), EMPTY);
    }

    #[test]
    fn digest_of_abc_is_the_known_value() {
        assert_eq!(
            Digest::of(b"abc").hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hasher_counts_bytes_across_updates() {
        let mut hasher = Hasher::new();
        hasher.update(b"a");
        hasher.update(b"bc");
        let (digest, len) = hasher.finish();
        assert_eq!(len, 3);
        assert_eq!(digest, Digest::of(b"abc"));
    }

    #[test]
    fn parse_accepts_a_valid_digest() {
        let digest = Digest::parse(EMPTY).unwrap();
        assert_eq!(digest.hex().len(), 64);
        assert_eq!(digest.to_string(), EMPTY);
    }

    #[test]
    fn parse_rejects_malformed_digests() {
        let upper = EMPTY.to_uppercase().replace("SHA256", "sha256");
        let traversal = format!("sha256:../../{}", &EMPTY[13..]);
        for bad in [
            "",
            "sha256:",
            "sha256:abc",
            "sha512:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            upper.as_str(),
            traversal.as_str(),
        ] {
            assert!(Digest::parse(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn serde_round_trip_validates() {
        let json = format!("\"{EMPTY}\"");
        let digest: Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&digest).unwrap(), json);
        assert!(serde_json::from_str::<Digest>("\"sha256:zz\"").is_err());
    }
}

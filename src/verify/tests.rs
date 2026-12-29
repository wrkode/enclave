//! Real signatures, saved from public registries and from cosign itself, checked offline.

use std::path::{Path, PathBuf};

use base64::Engine;

use super::*;
use crate::oci::ANN_SUBJECT;
use crate::store::make_entry;

const K8S_IDENTITY: &str = "krel-trust@k8s-releng-prod.iam.gserviceaccount.com";
const GOOGLE: &str = "https://accounts.google.com";
const GITHUB: &str = "https://token.actions.githubusercontent.com";
const SLSA: &str = "https://slsa.dev/provenance/v1";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signatures")
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    subject: Digest,
    entries: Vec<Entry>,
}

// A saved signature put into a fresh store: its manifest, its layer blobs, and an entry that
// names the image it is about.
fn load(name: &str) -> Fixture {
    load_with(name, |manifest| manifest)
}

fn load_with(name: &str, change: impl FnOnce(Value) -> Value) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("store")).unwrap();
    let source = fixtures().join(name);
    let subject = Digest::parse(
        std::fs::read_to_string(source.join("subject"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    for file in std::fs::read_dir(&source).unwrap() {
        let path = file.unwrap().path();
        let file_name = path.file_name().unwrap().to_str().unwrap().to_string();
        if file_name.len() == 64 {
            store
                .put_bytes(&std::fs::read(&path).unwrap(), None)
                .unwrap();
        }
    }
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(source.join("manifest.json")).unwrap()).unwrap();
    let bytes = serde_json::to_vec(&change(manifest)).unwrap();
    let (digest, size) = store.put_bytes(&bytes, None).unwrap();
    let mut descriptor = Descriptor::new(crate::oci::MEDIA_OCI_MANIFEST, digest.clone(), size);
    descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), subject.to_string());
    let entry = if name.contains("legacy") || name.contains("keyless") {
        make_entry(
            &format!("registry.example.test/demo:sha256-{}.sig", subject.hex()),
            Kind::Signature,
            descriptor,
        )
    } else {
        make_entry(
            &format!("registry.example.test/demo@{digest}"),
            Kind::Referrer,
            descriptor,
        )
    }
    .unwrap();
    Fixture {
        _dir: dir,
        store,
        subject,
        entries: vec![entry],
    }
}

fn policy(rules: &str) -> Policy {
    Policy::parse(
        &format!(
            "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n{rules}"
        ),
        &fixtures(),
    )
    .unwrap()
}

fn identity_rule(pattern: &str, issuer: &str, subject: &str, extra: &str) -> String {
    format!(
        "  images:\n    - match: \"{pattern}\"\n      identities:\n        - issuer: {issuer}\n          subject: \"{subject}\"\n{extra}"
    )
}

fn check(policy: &Policy, fixture: &Fixture, name: &str) -> std::result::Result<String, String> {
    policy
        .check(&fixture.store, name, &fixture.subject, &fixture.entries)
        .map(|v| v.0)
        .map_err(|e| e.to_string())
}

#[test]
fn a_keyless_signature_from_registry_k8s_io_verifies() {
    let fixture = load("k8s-pause-keyless");
    let policy = policy(&identity_rule(
        "registry.k8s.io/*",
        GOOGLE,
        K8S_IDENTITY,
        "",
    ));
    let verified = check(&policy, &fixture, "registry.k8s.io/pause:3.10").unwrap();
    assert_eq!(verified, format!("signed by {K8S_IDENTITY} ({GOOGLE})"));
}

#[test]
fn a_keyless_signature_by_another_identity_is_refused() {
    let fixture = load("k8s-pause-keyless");
    for (issuer, subject) in [(GOOGLE, "someone@example.test"), (GITHUB, K8S_IDENTITY)] {
        let policy = policy(&identity_rule("registry.k8s.io/*", issuer, subject, ""));
        let error = check(&policy, &fixture, "registry.k8s.io/pause:3.10").unwrap_err();
        assert!(
            error.contains("not an identity the rule accepts"),
            "{error}"
        );
    }
}

#[test]
fn a_github_provenance_attestation_verifies_when_the_rule_accepts_it() {
    let fixture = load("github-provenance");
    let subject = "https://github.com/wrkode/enclave/.github/workflows/image.yml@refs/tags/v*";
    let accepting = policy(&identity_rule(
        "ghcr.io/wrkode/enclave",
        GITHUB,
        subject,
        &format!("      attestations: [\"{SLSA}\"]\n"),
    ));
    let verified = check(&accepting, &fixture, "ghcr.io/wrkode/enclave:0.7.0").unwrap();
    assert!(
        verified.starts_with(&format!(
            "attested ({SLSA}) by https://github.com/wrkode/enclave/"
        )),
        "{verified}"
    );

    let plain = policy(&identity_rule(
        "ghcr.io/wrkode/enclave",
        GITHUB,
        subject,
        "",
    ));
    let error = check(&plain, &fixture, "ghcr.io/wrkode/enclave:0.7.0").unwrap_err();
    assert!(error.contains("which the rule does not accept"), "{error}");
}

#[test]
fn cosign_key_signatures_verify_in_both_formats() {
    let policy =
        policy("  images:\n    - match: \"registry.example.test/*\"\n      keys: [cosign.pub]\n");
    for name in ["cosign-key-bundle", "cosign-key-legacy"] {
        let fixture = load(name);
        let verified = check(&policy, &fixture, "registry.example.test/demo:1").unwrap();
        assert_eq!(verified, "signed with the key cosign.pub", "{name}");
    }
}

#[test]
fn a_key_signature_with_another_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, spki) = keys::tests::p256();
    std::fs::write(
        dir.path().join("other.pub"),
        keys::tests::pem("PUBLIC KEY", &spki),
    )
    .unwrap();
    let policy = Policy::parse(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n  images:\n    - match: \"*\"\n      keys: [other.pub]\n",
        dir.path(),
    )
    .unwrap();
    for name in ["cosign-key-bundle", "cosign-key-legacy"] {
        let error = check(&policy, &load(name), "registry.example.test/demo:1").unwrap_err();
        assert!(
            error.contains("none of the rule's keys verifies"),
            "{name}: {error}"
        );
    }
}

#[test]
fn a_signature_for_another_image_is_refused() {
    let mut fixture = load("cosign-key-legacy");
    let other = Digest::of(b"another image");
    fixture.entries[0]
        .descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), other.to_string());
    fixture.subject = other;
    let policy = policy("  images:\n    - match: \"*\"\n      keys: [cosign.pub]\n");
    let error = check(&policy, &fixture, "registry.example.test/demo:1").unwrap_err();
    assert!(error.contains("for another image"), "{error}");
}

// Each change below breaks one link: the log's signature over the entry, the entry's link to
// the signature, the inclusion proof, the checkpoint.
#[test]
fn tampering_with_a_keyless_signature_is_caught() {
    let rule = identity_rule("*", GOOGLE, K8S_IDENTITY, "");
    let bundle_field = |manifest: &mut Value| -> Value {
        serde_json::from_str(
            manifest["layers"][0]["annotations"][ANN_BUNDLE]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    };
    let later = load_with("k8s-pause-keyless", |mut m| {
        let mut bundle = bundle_field(&mut m);
        bundle["Payload"]["integratedTime"] =
            (bundle["Payload"]["integratedTime"].as_i64().unwrap() + 1).into();
        m["layers"][0]["annotations"][ANN_BUNDLE] = bundle.to_string().into();
        m
    });
    let error = check(&policy(&rule), &later, "registry.k8s.io/pause:3.10").unwrap_err();
    assert!(
        error.contains("signed entry timestamp does not verify"),
        "{error}"
    );

    let swapped = load_with("k8s-pause-keyless", |mut m| {
        let github = std::fs::read(fixtures().join(
            "github-provenance/f18ce3106e65e7c37cdc31628e56c940ed250bf2aa442eb5850b969644ec5a8a",
        ))
        .unwrap();
        let bundle: Value = serde_json::from_slice(&github).unwrap();
        let der = decode(
            bundle["verificationMaterial"]["certificate"]["rawBytes"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        m["layers"][0]["annotations"][ANN_CERTIFICATE] =
            keys::tests::pem("CERTIFICATE", &der).into();
        m
    });
    let error = check(&policy(&rule), &swapped, "registry.k8s.io/pause:3.10").unwrap_err();
    assert!(error.contains("about another signature"), "{error}");

    let github_rule = identity_rule(
        "*",
        GITHUB,
        "https://github.com/wrkode/*",
        &format!("      attestations: [\"{SLSA}\"]\n"),
    );
    let blob = "f18ce3106e65e7c37cdc31628e56c940ed250bf2aa442eb5850b969644ec5a8a";
    for (what, change) in [
        ("the inclusion proof does not lead", "hash"),
        ("not signed by the transparency log", "checkpoint"),
    ] {
        let fixture = load("github-provenance");
        let path = fixture
            .store
            .blob_path(&Digest::parse(&format!("sha256:{blob}")).unwrap());
        let mut bundle: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let proof = &mut bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"];
        if change == "hash" {
            proof["hashes"][0] = base64::engine::general_purpose::STANDARD
                .encode([0u8; 32])
                .into();
        } else {
            let envelope = proof["checkpoint"]["envelope"]
                .as_str()
                .unwrap()
                .to_string();
            let mut lines: Vec<&str> = envelope.lines().collect();
            let signature = lines
                .iter()
                .position(|l| l.starts_with('\u{2014}'))
                .unwrap();
            let forged = format!("{}AAAA", &lines[signature][..lines[signature].len() - 4]);
            lines[signature] = &forged;
            proof["checkpoint"]["envelope"] = format!("{}\n", lines.join("\n")).into();
        }
        std::fs::write(&path, serde_json::to_vec(&bundle).unwrap()).unwrap();
        let error = check(
            &policy(&github_rule),
            &fixture,
            "ghcr.io/wrkode/enclave:0.7.0",
        )
        .unwrap_err();
        assert!(error.contains(what), "{what}: {error}");
    }
}

// With a log key of the test's own in the trusted root, a signed entry timestamp can claim
// any time; the certificate must still have been valid then.
#[test]
fn a_certificate_is_checked_at_the_time_the_log_recorded() {
    let (pair, spki) = keys::tests::p256();
    let log_id = digest(&SHA256, &spki).as_ref().to_vec();
    let mut root: Value = serde_json::from_str(sigstore::PUBLIC_GOOD_ROOT).unwrap();
    root["tlogs"] = serde_json::json!([{
        "baseUrl": "https://log.example.test",
        "hashAlgorithm": "SHA2_256",
        "publicKey": {
            "rawBytes": base64::engine::general_purpose::STANDARD.encode(&spki),
            "keyDetails": "PKIX_ECDSA_P256_SHA_256",
            "validFor": {"start": "2020-01-01T00:00:00Z"}
        },
        "logId": {"keyId": base64::engine::general_purpose::STANDARD.encode(&log_id)}
    }]);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("root.json"), root.to_string()).unwrap();
    let policy = Policy::parse(
        &format!(
            "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n  trustedRoot: root.json\n{}",
            identity_rule("*", GOOGLE, K8S_IDENTITY, "")
        ),
        dir.path(),
    )
    .unwrap();

    // The certificate was valid from 2024-05-23 21:35:28 for ten minutes.
    for (time, valid) in [(1_716_500_200i64, true), (1_716_600_000, false)] {
        let fixture = load_with("k8s-pause-keyless", |mut m| {
            let annotations = &mut m["layers"][0]["annotations"];
            let mut bundle: Value =
                serde_json::from_str(annotations[ANN_BUNDLE].as_str().unwrap()).unwrap();
            let body = bundle["Payload"]["body"].as_str().unwrap().to_string();
            let index = bundle["Payload"]["logIndex"].as_i64().unwrap();
            let canonical = format!(
                "{{\"body\":\"{body}\",\"integratedTime\":{time},\"logID\":\"{}\",\"logIndex\":{index}}}",
                hex(&log_id)
            );
            bundle["Payload"]["integratedTime"] = time.into();
            bundle["Payload"]["logID"] = hex(&log_id).into();
            bundle["SignedEntryTimestamp"] = base64::engine::general_purpose::STANDARD
                .encode(keys::tests::sign(&pair, canonical.as_bytes()))
                .into();
            annotations[ANN_BUNDLE] = bundle.to_string().into();
            m
        });
        let result = check(&policy, &fixture, "registry.k8s.io/pause:3.10");
        if valid {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(
                error.contains("does not chain to the trusted root"),
                "{error}"
            );
        }
    }
}

#[test]
fn rules_decide_by_repository_and_unmatched_images_are_refused_unless_allowed() {
    let fixture = load("cosign-key-legacy");
    let refusing = policy("  images:\n    - match: \"ghcr.io/*\"\n      keys: [cosign.pub]\n");
    let error = check(&refusing, &fixture, "registry.example.test/demo:1").unwrap_err();
    assert!(error.contains("no rule of the policy matches"), "{error}");

    let allowing = policy(
        "  unmatched: allow\n  images:\n    - match: \"ghcr.io/*\"\n      keys: [cosign.pub]\n",
    );
    assert!(check(&allowing, &fixture, "registry.example.test/demo:1").is_ok());

    let unsigned = Fixture {
        entries: Vec::new(),
        ..load("cosign-key-legacy")
    };
    let rule = policy("  images:\n    - match: \"*\"\n      keys: [cosign.pub]\n");
    let error = check(&rule, &unsigned, "registry.example.test/demo:1").unwrap_err();
    assert!(error.contains("has no signature"), "{error}");
}

#[test]
fn a_policy_is_checked_when_it_is_read() {
    let parse = |spec: &str| {
        Policy::parse(
            &format!(
                "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n{spec}"
            ),
            &fixtures(),
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    assert!(parse("  images:\n    - match: \"*\"\n")
        .unwrap_err()
        .contains("needs keys or identities"));
    assert!(parse("  images:\n    - match: \"*\"\n      keys: [missing.pub]\n").is_err());
    assert!(
        parse("  images:\n    - match: \"*\"\n      keys: [cosign.pub]\n      extra: 1\n").is_err()
    );
    assert!(parse("  unmatched: maybe\n").is_err());
    assert!(parse("  charts:\n    - match: demo\n")
        .unwrap_err()
        .contains("needs keys or identities"));
    assert!(Policy::parse(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec: {}\n",
        &fixtures()
    )
    .is_err());
}

fn check_chart(
    policy: &Policy,
    fixture: &Fixture,
    name: &str,
) -> std::result::Result<Option<String>, String> {
    policy
        .check_chart(&fixture.store, name, &fixture.subject, &fixture.entries)
        .map(|v| v.map(|v| v.0))
        .map_err(|e| e.to_string())
}

#[test]
fn charts_are_checked_against_the_rules_for_charts_by_name() {
    let keys = "      keys: [cosign.pub]\n";
    let charts = policy(&format!("  charts:\n    - match: \"de*\"\n{keys}"));
    assert!(charts.covers_charts());
    for name in ["cosign-key-bundle", "cosign-key-legacy"] {
        let fixture = load(name);
        let verified = check_chart(&charts, &fixture, "demo:1.0.0").unwrap();
        assert_eq!(
            verified.as_deref(),
            Some("signed with the key cosign.pub"),
            "{name}"
        );
    }

    // The rules for images are matched against repositories and leave charts unchecked.
    let fixture = load("cosign-key-legacy");
    let images = policy(&format!("  images:\n    - match: \"*\"\n{keys}"));
    assert!(!images.covers_charts());
    assert_eq!(check_chart(&images, &fixture, "demo:1.0.0").unwrap(), None);
    assert_eq!(images.check_unsigned_chart("demo").unwrap(), None);
    let error = check(&charts, &fixture, "registry.example.test/demo:1").unwrap_err();
    assert!(
        error.contains("no rule of the policy matches it"),
        "{error}"
    );

    // A chart no rule matches follows unmatched.
    let error = check_chart(&charts, &fixture, "other:1.0.0").unwrap_err();
    assert!(error.contains("other:1.0.0"), "{error}");
    assert!(
        error.contains("no rule of the policy matches it"),
        "{error}"
    );
    let allowing = policy(&format!(
        "  charts:\n    - match: demo\n{keys}  unmatched: allow\n"
    ));
    assert_eq!(
        check_chart(&allowing, &fixture, "other:1.0.0").unwrap(),
        Some("no rule matches; the policy allows it".to_string())
    );

    // A chart from a classic repository has no signatures to satisfy a rule.
    let error = charts.check_unsigned_chart("demo").unwrap_err().to_string();
    assert!(error.contains("carries no signatures"), "{error}");
    assert!(error.contains("rule for de*"), "{error}");
    assert!(allowing.check_unsigned_chart("other").unwrap().is_some());

    // The payload names the chart a signature is for.
    let other = Digest::of(b"another chart");
    let mut moved = load("cosign-key-legacy");
    moved.entries[0]
        .descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), other.to_string());
    moved.subject = other;
    let error = check_chart(&charts, &moved, "demo:1.0.0").unwrap_err();
    assert!(error.contains("for another chart"), "{error}");
}

#[test]
fn keyless_rules_for_charts_load_the_trusted_root() {
    let fixture = load("k8s-pause-keyless");
    let rule = identity_rule("registry.k8s.io/*", GOOGLE, K8S_IDENTITY, "")
        .replace("  images:", "  charts:")
        .replace("registry.k8s.io/*", "pause");
    let verified = check_chart(&policy(&rule), &fixture, "pause:3.10").unwrap();
    assert_eq!(
        verified,
        Some(format!("signed by {K8S_IDENTITY} ({GOOGLE})"))
    );
}

#[test]
fn glob_patterns_match_any_run_of_characters() {
    assert!(glob("ghcr.io/org/*", "ghcr.io/org/app"));
    assert!(glob("ghcr.io/org/*", "ghcr.io/org/team/app"));
    assert!(!glob("ghcr.io/org/*", "ghcr.io/other/app"));
    assert!(glob("*", "anything"));
    assert!(glob(
        "https://github.com/o/r/.github/workflows/*.yml@refs/tags/v*",
        "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1.2.3"
    ));
    assert!(!glob("exact", "exactly"));
    assert!(glob("a*b*c", "aXXbYYc"));
    assert!(!glob("a*b*c", "aXXbYY"));
}

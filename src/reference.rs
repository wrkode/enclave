//! Parsing and normalising image references such as `busybox:1.36` or `ghcr.io/org/app@sha256:...`.

use std::fmt;

use crate::digest::Digest;
use crate::error::{Error, Result};

pub const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_API_HOST: &str = "registry-1.docker.io";
const DEFAULT_TAG: &str = "latest";
const MAX_REPOSITORY_LEN: usize = 255;
const MAX_TAG_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// Registry host with optional port, lowercased; Docker Hub is always `docker.io`.
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<Digest>,
}

impl Reference {
    pub fn parse(input: &str) -> Result<Self> {
        let invalid = |reason: &str| Error::InvalidReference {
            input: input.to_string(),
            reason: reason.to_string(),
        };

        let (rest, digest) = match input.split_once('@') {
            Some((rest, digest)) => {
                let digest = Digest::parse(digest).map_err(|_| invalid("malformed digest"))?;
                (rest, Some(digest))
            }
            None => (input, None),
        };

        // A colon is a tag separator only after the last slash; earlier ones belong to host:port.
        let (name, tag) = match rest.rfind(':') {
            Some(i) if !rest[i + 1..].contains('/') => (&rest[..i], Some(&rest[i + 1..])),
            _ => (rest, None),
        };
        if name.is_empty() {
            return Err(invalid("missing repository name"));
        }

        let (registry, path) = match name.split_once('/') {
            Some((first, remainder)) if looks_like_host(first) => (first, remainder),
            _ => (DOCKER_HUB, name),
        };
        let registry = normalize_registry(registry);
        if !is_valid_host(&registry) {
            return Err(invalid("malformed registry host"));
        }

        let repository = if registry == DOCKER_HUB && !path.contains('/') {
            format!("library/{path}")
        } else {
            path.to_string()
        };
        if !is_valid_repository(&repository) {
            return Err(invalid(
                "repository must be lowercase path components of letters, digits, '.', '_' and '-'",
            ));
        }

        if let Some(tag) = tag {
            if !is_valid_tag(tag) {
                return Err(invalid("malformed tag"));
            }
        }
        let tag = match (tag, &digest) {
            (Some(tag), _) => Some(tag.to_string()),
            (None, Some(_)) => None,
            (None, None) => Some(DEFAULT_TAG.to_string()),
        };

        Ok(Reference {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// The host the distribution API is served from.
    pub fn api_host(&self) -> &str {
        api_host(&self.registry)
    }

    /// What goes in a manifest URL: the digest when there is one, otherwise the tag.
    pub fn identifier(&self) -> String {
        match (&self.digest, &self.tag) {
            (Some(digest), _) => digest.to_string(),
            (None, Some(tag)) => tag.clone(),
            (None, None) => DEFAULT_TAG.to_string(),
        }
    }

    /// The fully qualified form, which is also the name the store files the image under.
    pub fn canonical(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

pub fn api_host(registry: &str) -> &str {
    if registry == DOCKER_HUB {
        DOCKER_HUB_API_HOST
    } else {
        registry
    }
}

/// Lowercases a registry host and folds Docker Hub's aliases into `docker.io`.
pub fn normalize_registry(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    match host.as_str() {
        "index.docker.io" | "registry-1.docker.io" | "registry.hub.docker.com" => {
            DOCKER_HUB.to_string()
        }
        _ => host,
    }
}

// Docker's rule: the first path component is a host if it has a dot or a port, or is localhost.
fn looks_like_host(component: &str) -> bool {
    component.contains('.') || component.contains(':') || component == "localhost"
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

pub fn is_valid_repository(repository: &str) -> bool {
    !repository.is_empty()
        && repository.len() <= MAX_REPOSITORY_LEN
        && repository.split('/').all(is_valid_component)
}

/// One path component: lowercase alphanumeric runs joined by `.`, `_`, `__` or dashes.
pub fn is_valid_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if bytes.is_empty() || !alnum(bytes[0]) || !alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if alnum(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !alnum(bytes[i]) {
            i += 1;
        }
        let separator = &component[start..i];
        let valid = matches!(separator, "." | "_" | "__") || separator.bytes().all(|b| b == b'-');
        if !valid {
            return false;
        }
    }
    true
}

pub fn is_valid_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_TAG_LEN
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn canonical(input: &str) -> String {
        Reference::parse(input).unwrap().canonical()
    }

    #[test]
    fn bare_names_resolve_to_docker_hub_library() {
        assert_eq!(canonical("busybox"), "docker.io/library/busybox:latest");
        assert_eq!(canonical("busybox:1.36"), "docker.io/library/busybox:1.36");
        assert_eq!(
            canonical("docker.io/busybox:1.36"),
            "docker.io/library/busybox:1.36"
        );
    }

    #[test]
    fn docker_hub_user_repositories_keep_their_namespace() {
        assert_eq!(
            canonical("grafana/loki:3.0.0"),
            "docker.io/grafana/loki:3.0.0"
        );
    }

    #[test]
    fn docker_hub_aliases_fold_into_one_registry() {
        let r = Reference::parse("index.docker.io/library/nginx:1").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(
            canonical("registry-1.docker.io/bitnamicharts/nginx:1"),
            "docker.io/bitnamicharts/nginx:1"
        );
    }

    #[test]
    fn other_registries_are_kept_verbatim() {
        let r = Reference::parse("registry.k8s.io/pause:3.10").unwrap();
        assert_eq!(r.registry, "registry.k8s.io");
        assert_eq!(r.repository, "pause");
        assert_eq!(r.tag.as_deref(), Some("3.10"));
        assert_eq!(r.api_host(), "registry.k8s.io");
        assert_eq!(canonical("GHCR.io/org/app:v1"), "ghcr.io/org/app:v1");
    }

    #[test]
    fn host_with_port_is_not_mistaken_for_a_tag() {
        let r = Reference::parse("localhost:5000/team/app").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.repository, "team/app");
        assert_eq!(r.tag.as_deref(), Some("latest"));

        let r = Reference::parse("127.0.0.1:5000/app:v2").unwrap();
        assert_eq!(r.registry, "127.0.0.1:5000");
        assert_eq!(r.tag.as_deref(), Some("v2"));
    }

    #[test]
    fn localhost_without_port_is_a_registry() {
        let r = Reference::parse("localhost/app").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("localhost", "app")
        );
    }

    #[test]
    fn digest_references_have_no_default_tag() {
        let r = Reference::parse(&format!("quay.io/org/app@{DIGEST}")).unwrap();
        assert_eq!(r.tag, None);
        assert_eq!(r.identifier(), DIGEST);
        assert_eq!(r.canonical(), format!("quay.io/org/app@{DIGEST}"));
    }

    #[test]
    fn tag_and_digest_together_pull_by_digest() {
        let r = Reference::parse(&format!("quay.io/org/app:v1@{DIGEST}")).unwrap();
        assert_eq!(r.tag.as_deref(), Some("v1"));
        assert_eq!(r.identifier(), DIGEST);
        assert_eq!(r.canonical(), format!("quay.io/org/app:v1@{DIGEST}"));
    }

    #[test]
    fn canonical_form_parses_back_to_itself() {
        for input in [
            "busybox",
            "registry.k8s.io/pause:3.10",
            "localhost:5000/a/b/c:tag_1.2-x",
            &format!("ghcr.io/org/app:v1@{DIGEST}"),
        ] {
            let first = Reference::parse(input).unwrap();
            let second = Reference::parse(&first.canonical()).unwrap();
            assert_eq!(first, second);
        }
    }

    #[test]
    fn malformed_references_are_rejected() {
        for bad in [
            "",
            ":tag",
            "Busybox",
            "ghcr.io/Org/app",
            "ghcr.io/org//app",
            "ghcr.io/org/app:",
            "ghcr.io/org/app:-bad",
            "ghcr.io/org/app:has space",
            "ghcr.io/../etc/passwd",
            "ghcr.io/org/app@sha256:abc",
            "ghcr.io/org/-app",
            "ghcr.io/org/app_.x",
            "exa mple.com/app",
        ] {
            assert!(Reference::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn component_separators_follow_the_distribution_grammar() {
        for good in ["a", "a.b", "a_b", "a__b", "a-b", "a---b", "0a1"] {
            assert!(is_valid_component(good), "{good}");
        }
        for bad in ["", "a..b", "a___b", "a._b", ".a", "a-", "A"] {
            assert!(!is_valid_component(bad), "{bad}");
        }
    }
}

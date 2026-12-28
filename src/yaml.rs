//! Reading and writing YAML: `Chart.yaml`, chart repository indexes and content manifests.
//!
//! Parsing follows the YAML 1.2 core schema the way the rest of the Helm and Kubernetes
//! tooling reads these files: `yes`, `on` and `off` are strings, `0755` and `1_000` are
//! strings, `<<` is an ordinary key, a duplicate key replaces the earlier one in a map and is
//! an error in a fixed set of fields, and a file holds one document. Tags other than the core
//! ones are ignored and the value is read as if untagged.

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_saphyr::{Budget, DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy, Options};

/// Why a document could not be read or written.
#[derive(Debug)]
pub struct YamlError(String);

impl std::fmt::Display for YamlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for YamlError {}

/// Parses one YAML document.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, YamlError> {
    serde_saphyr::from_slice_with_options(bytes, options(bytes.len())).map_err(describe)
}

/// Parses one YAML document.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, YamlError> {
    from_slice(text.as_bytes())
}

/// Writes a value as one YAML document.
pub fn to_string<T: Serialize>(value: &T) -> Result<String, YamlError> {
    serde_saphyr::to_string(value).map_err(|e| YamlError(e.to_string()))
}

/// The parser's message, except for a second document, whose message names library functions
/// that mean nothing to someone writing the file.
fn describe(error: serde_saphyr::Error) -> YamlError {
    match &error {
        serde_saphyr::Error::MultipleDocuments { .. } => {
            let mut message =
                String::from("more than one YAML document; the file must hold exactly one");
            if let Some(location) = error.location() {
                message.push_str(&format!(
                    " (the second is at line {}, column {})",
                    location.line(),
                    location.column()
                ));
            }
            YamlError(message)
        }
        _ => YamlError(error.to_string()),
    }
}

fn options(len: usize) -> Options {
    let mut options = Options::default();
    options.budget = Some(budget(len));
    options.strict_booleans = true;
    options.duplicate_keys = DuplicateKeyPolicy::PassThrough;
    options.merge_keys = MergeKeyPolicy::AsOrdinary;
    options.allow_numeric_underscores = false;
    options.leading_zero_numbers_as_strings = true;
    options.null_as_string = true;
    options.ignore_binary_tag_for_string = true;
    // Untyped values (`Chart.yaml` is read as JSON) get `.nan` and `.inf` as null.
    options.non_finite_float_policy = NonFiniteFloatPolicy::PassThrough;
    // The location is part of the message; the source excerpt is left out of errors.
    options.with_snippet = false;
    options
}

/// The parser's default limits (a million events and nodes, 64 MiB of scalar text), raised
/// to the document's length in bytes. A large chart repository index has more than a million
/// events, and every caller already caps how many bytes it reads, while a document of aliases
/// can still expand only in proportion to its own length. Nesting stays at the default limit
/// of 64 levels, which keeps recursion within a 2 MiB thread stack.
fn budget(len: usize) -> Budget {
    let mut budget = Budget::default();
    budget.max_events = budget.max_events.max(len);
    budget.max_nodes = budget.max_nodes.max(len);
    budget.max_total_scalar_bytes = budget.max_total_scalar_bytes.max(len);
    budget
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;

    #[derive(Deserialize, Debug, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Fixed {
        name: String,
        #[serde(default)]
        enabled: Option<bool>,
    }

    fn value(text: &str) -> Value {
        from_str(text).unwrap()
    }

    #[test]
    fn anchors_and_aliases_are_expanded() {
        let v = value("base: &b {x: 1, y: [a, b]}\ncopy: *b\nlist: [*b, *b]\n");
        assert_eq!(v["copy"], json!({"x": 1, "y": ["a", "b"]}));
        assert_eq!(v["list"][1], v["base"]);
    }

    #[test]
    fn merge_keys_are_ordinary_keys() {
        let v = value("base: &b {x: 1}\nm:\n  <<: *b\n  y: 2\n");
        assert_eq!(v["m"], json!({"<<": {"x": 1}, "y": 2}));
    }

    #[test]
    fn one_document_only() {
        let err = from_str::<Value>("a: 1\n---\na: 2\n").unwrap_err();
        let message = err.to_string();
        assert!(message.contains("more than one YAML document"), "{message}");
        assert!(message.contains("line 3, column 1"), "{message}");
        assert!(!message.contains("from_str"), "{message}");
        assert!(from_str::<Value>("a: 1\n---\n").is_err());
        assert_eq!(value("---\na: 1\n...\n"), json!({"a": 1}));
        assert_eq!(value(""), Value::Null);
        assert_eq!(value("# only a comment\n"), Value::Null);
    }

    #[test]
    fn scalars_follow_the_core_schema() {
        let v = value(
            "a: yes\nb: on\nc: off\nd: y\ne: True\nf: FALSE\ng: 0755\nh: 1_000\ni: 007\nj: 0x1F\nk: 0o17\nl: 1.10\nm: 1.2.3\nn: ~\no: .nan\np: -.inf\nq: 2024-01-02T03:04:05Z\nr: !!str 12\ns: !!binary aGVsbG8=\n",
        );
        assert_eq!(
            v,
            json!({
                "a": "yes", "b": "on", "c": "off", "d": "y", "e": true, "f": false,
                "g": "0755", "h": "1_000", "i": "007", "j": 31, "k": 15, "l": 1.1,
                "m": "1.2.3", "n": null, "o": null, "p": null,
                "q": "2024-01-02T03:04:05Z", "r": "12", "s": "aGVsbG8=",
            })
        );
    }

    #[test]
    fn typed_fields_take_scalars_as_text() {
        let fixed: Fixed = from_str("name: 1.10\n").unwrap();
        assert_eq!(fixed.name, "1.10");
        let fixed: Fixed = from_str("name: ~\n").unwrap();
        assert_eq!(fixed.name, "~");
        assert!(from_str::<Fixed>("name: a\nenabled: yes\n").is_err());
    }

    #[test]
    fn duplicate_keys_replace_in_maps_and_fail_in_fixed_fields() {
        assert_eq!(value("a: 1\na: 2\n"), json!({"a": 2}));
        let map: BTreeMap<String, u32> = from_str("a: 1\na: 2\n").unwrap();
        assert_eq!(map["a"], 2);
        let err = from_str::<Fixed>("name: a\nname: b\n").unwrap_err();
        assert!(err.to_string().contains("duplicate field `name`"), "{err}");
    }

    #[test]
    fn unknown_fields_are_errors_with_a_location() {
        let err = from_str::<Fixed>("name: a\nother: 1\n").unwrap_err();
        let message = err.to_string();
        assert!(message.contains("unknown field `other`"), "{message}");
        assert!(message.contains("line 2"), "{message}");
        assert!(
            !message.contains('\n'),
            "the message is one line: {message}"
        );
    }

    #[test]
    fn unknown_tags_are_ignored() {
        assert_eq!(
            value("a: !custom b\nc: !other [1]\n"),
            json!({"a": "b", "c": [1]})
        );
        let fixed: Fixed = from_str("name: !custom b\n").unwrap();
        assert_eq!(fixed.name, "b");
    }

    #[test]
    fn too_deep_or_unterminated_documents_are_errors() {
        let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        assert!(from_str::<Value>(&nested(64)).is_ok());
        assert!(from_str::<Value>(&nested(65)).is_err());
        assert!(from_str::<Value>(&"[".repeat(500)).is_err());
        let deep = format!("{}1{}", "[".repeat(500), "]".repeat(500));
        assert!(from_str::<Value>(&deep).is_err());
    }

    #[test]
    fn an_alias_bomb_is_stopped() {
        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for level in 1..9 {
            let prev = format!("*a{}", level - 1);
            text.push_str(&format!(
                "a{level}: &a{level} [{}]\n",
                vec![prev; 10].join(", ")
            ));
        }
        let err = from_str::<Value>(&text).unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");
    }

    #[test]
    fn a_large_document_is_read_whole() {
        // About 1.2 million events, past the parser's default limit of one million.
        let mut text = String::from("items:\n");
        for i in 0..200_000 {
            text.push_str(&format!("- {{name: item{i}, version: 1.{i}.0}}\n"));
        }
        let v: Value = from_str(&text).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 200_000);
        assert_eq!(v["items"][199_999]["version"], "1.199999.0");
    }

    #[test]
    fn written_documents_read_back_unchanged() {
        let original = json!({
            "apiVersion": "v1",
            "entries": {"demo": [{
                "version": "1.10", "appVersion": "true", "yes": "yes", "on": "off",
                "octal": "0755", "null": null, "empty": "", "n": 3, "f": 1.5,
                "description": "a: colon\nand a second line\n",
                "urls": ["demo-1.10.tgz"], "nested": {"list": [1, "2", false]},
            }]},
        });
        let text = to_string(&original).unwrap();
        assert_eq!(from_str::<Value>(&text).unwrap(), original, "{text}");
    }
}

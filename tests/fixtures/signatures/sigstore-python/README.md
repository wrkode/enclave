These files come from the Sigstore Python client, https://github.com/sigstore/sigstore-python,
at commit af116a22b502e7d03cf1c33c95e90265fa10ba19, and are used here under its license, the
Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0). They are unchanged.

- `staging-rekor-v2.txt` and `staging-rekor-v2.txt.sigstore.json` (from `test/assets/`): a file
  and a bundle signing it, logged by a Rekor v2 instance of Sigstore's staging deployment, with
  an RFC 3161 timestamp.
- `a.dsse.staging-rekor-v2.txt.sigstore.json` (from `test/assets/`): a bundle with a DSSE
  envelope holding an in-toto statement, logged the same way.
- `staging_trusted_root.json` (from
  `sigstore/_store/https%3A%2F%2Ftuf-repo-cdn.sigstage.dev/trusted_root.json`): the trusted root
  of Sigstore's staging deployment, which both bundles are checked against.

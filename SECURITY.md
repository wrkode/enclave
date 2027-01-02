# Security policy

## Supported versions

Security fixes go into the latest release. There are no long-term support branches yet, so
upgrading to the newest version is the way to get a fix.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through
GitHub's vulnerability reporting form:

<https://github.com/wrkode/enclave/security/advisories/new>

It helps to include:

- the enclave version (`enclave --version`) and the platform it runs on
- what an attacker needs (network access to a server, a crafted archive, a hostile registry,
  write access to something)
- steps or a small test case that shows the problem
- what you think the impact is

The report stays private between you and the maintainers while a fix is prepared. When a fix
is released, the advisory is published with credit to you, unless you ask not to be named.

## Scope

enclave's security properties and their limits are described in
[docs/design.md](docs/design.md#security-notes). In short, these are in scope:

- reading or writing outside the store directory, for example through an archive, a stored
  name or a digest
- content that is accepted without matching its digest
- credentials sent to a host they do not belong to, or shown in output or errors
- a server, client or archive reader that can be made to use unbounded memory, or to crash,
  from input it receives
- anything that lets a client of `serve registry` or `serve files` change the store
- a client let in by `--client-ca` without a valid certificate from that authority, or with a
  revoked one listed in `--client-crl`
- an image or chart accepted by a verification policy whose rules should refuse it

These are known limits rather than vulnerabilities:

- without `--client-ca`, the servers do not authenticate clients, and anyone who can reach
  them can read the whole store; with it, every client that is let in can read the whole store
- without a verification policy, signatures and other referrers are stored and served, not
  verified; with one, certificates are not checked for revocation
- someone with write access to the store directory can change what is served

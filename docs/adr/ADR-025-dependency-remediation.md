# ADR-025: Q0 dependency remediation

Status: PROPOSED

Date: 2026-12-21

## Context

[RUSTSEC-2025-0134](https://rustsec.org/advisories/RUSTSEC-2025-0134.html)
marks `rustls-pemfile` unmaintained, with no patched version. The lockfile
also pins yanked `1.0.229` releases of `serde`, `serde_core`, and `serde_derive`.

## Decision

Remove the direct `rustls-pemfile` dependency. Parse optional lab CA bundles
with `CertificateDer::pem_slice_iter` through the existing `rustls::pki_types`
re-export. This supersedes only the PEM parser choice in
[ADR-013](ADR-013-connect-bounded-https-rustls.md) decision 1. Lock all three
Serde packages to `1.0.230` and retain the existing Serde manifest constraint.

## Consequences

`tls_config` keeps public CA roots, appends lab certificates in bundle order,
and requires normal chain and hostname verification. Lab bundle reads still
return `ConnectError::Io` on failure. PEM parse and root insertion failures
retain `HttpError::InvalidUrl` and their `invalid CA cert in {path}: ` and
`unusable CA cert in {path}: ` prefixes. Parser details now use the
`rustls::pki_types::pem::Error` display wording.

The full `cargo audit` and `cargo deny` baseline and whole-graph BASE
equivalence are UNVERIFIED. Q0 evidence covers the targeted lockfile delta
and HTTPS verification behavior.

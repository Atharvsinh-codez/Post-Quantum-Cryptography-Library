# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report privately through GitHub: **Security** tab of this repository, then **Report a vulnerability** (private vulnerability reporting). Include what you found, how to reproduce it, the affected versions or commits, and the impact you expect.

You should get an acknowledgement within 7 days. We will keep you informed while we work on a fix, agree on a disclosure date with you (normally within 90 days), and credit you in the advisory unless you prefer otherwise.

In scope: the pqckit core, all bindings in `packages/`, the formats in `docs/formats.md`, the CLI, and documentation that would lead users to an insecure setup. Vulnerabilities in dependencies (RustCrypto, `hpke`, PyO3, wasm-bindgen) should also be reported upstream; tell us too so we can update.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

Before 1.0, fixes are released for the latest minor version only.

## Status

pqckit has not been independently audited. See [docs/security.md](docs/security.md) for the security model, what is tested, and known limitations.

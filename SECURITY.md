# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.4.x` | Yes |
| `0.3.x` | Security fixes only |
| `< 0.3` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (commitment soundness bugs, proof forgery, canonicalization ambiguity, or redaction/disclosure leaks) in public GitHub issues.

Instead, report them privately via:

1. **GitHub Private Vulnerability Reporting** (preferred): use the **Security → Advisories → Report a vulnerability** button on this repository.
2. **Direct email**: `security@quneiform.com` (or `brian@quneiform.com`).

Please include a minimal reproduction test case or proof-of-concept, the affected crate/version, and any known impact on commitment digests or selective disclosure boundaries. We aim to acknowledge reports within 48 hours and coordinate a fix and advisory before public disclosure.

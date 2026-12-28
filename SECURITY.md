# Security & Coordinated Vulnerability Disclosure Policy

This repository (`Liebreich-dev/cra-ce-evidence-action`) maintains a formal Coordinated Vulnerability Disclosure (CVD) process aligned with Regulation (EU) 2024/2847 (Cyber Resilience Act) Annex I, Part II.

## Supported Versions

| Version | Supported | Security Support Window |
| :--- | :---: | :--- |
| `v1.x` (`main`) | Yes | Active maintenance & security updates |

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue:

- **Security Contact:** `security@liebreichsoftware.com`
- **Publisher:** Liebreich Software (Inhaber: Seyithan Akay), An den Wiesen 64 a, 48607 Ochtrup, Germany
- **Legal Notice:** `https://liebreichsoftware.com/impressum.html`

### What to Include

- Affected version / commit SHA
- Minimal deterministic reproduction steps or malformed input fixture
- Observed impact (e.g., parser DoS, hash verification bypass, workflow injection)

### Response & Disclosure Timeline

1. **Acknowledgement:** Within **24 hours** (aligned with EU CRA Art. 14 early-warning triage workflows).
2. **Triage & Severity Classification:** Within **72 hours**, including CVE / GHSA coordination when applicable.
3. **Remediation & Release:** Critical fixes targeted within **48–72 hours** of reproduction, accompanied by an updated CycloneDX 1.6 SBOM, CSAF 2.0 VEX record, and RFC 3161 TSA timestamped manifest in `cra-technical-file/`.

## Scope Note

`cra-ce-evidence-action` is a deterministic technical software tool for SBOM/VEX serialization, vulnerability cross-checking against official public feeds (`OSV.dev`, `CISA KEV`, `ENISA EUVD`), and RFC 3161 cryptographic timestamping. It does not provide legal advice (`§ 2 RDG`) and is not a Conformity Assessment / Notified Body.

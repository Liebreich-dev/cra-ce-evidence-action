# `cra-ce-evidence-action` — Deterministic EU CRA Technical File & RFC 3161 Evidence Action

> **Canonical EU CRA Action Notice:** For zero-egress EU CRA SBOM (`CycloneDX 1.6` + `SPDX 2.3`), offline CISA KEV / ENISA EUVD matching, Annex VII `90d vs 3,652d` retention-gap checks, and redacted secret scanning, use **[`Liebreich-Software/cra-sbom-guard-action@v1`](https://github.com/Liebreich-Software/cra-sbom-guard-action)** (canonical #1). This repository remains active as the optional Python stdlib companion for **RFC 3161 TSA timestamping** (FreeTSA), live **`OSV.dev`** lookups, and the GitHub Pages repo grader. For Art. 14 clocks & CSAF 2.0 VEX, see [`Liebreich-Software/eu-cra-art14-csaf-action@v1`](https://github.com/Liebreich-Software/eu-cra-art14-csaf-action).

[![License: MIT](https://img.shields.io/badge/License-MIT-0f172a.svg)](LICENSE)

Zero-dependency GitHub Action & Python 3 CLI that extracts a **CycloneDX 1.6 SBOM**, cross-checks dependencies deterministically against official **OSV.dev** and **CISA KEV** feeds (for EU Cyber Resilience Act **Article 14 24h Early Warning** triage), generates an **OASIS CSAF 2.0 VEX** snapshot plus an **Annex V / Annex VII technical file draft**, measures the **90-day GitHub Actions artifact deletion gap vs. EU CRA Art. 13(10) 10-year retention**, and seals every release with an independently verifiable **RFC 3161 TSA cryptographic timestamp**.

- **CRA-Vault Web & 550-CVE EU CRA Art. 14 Knowledge Base:** [https://liebreichsoftware.com/cra-vault/](https://liebreichsoftware.com/cra-vault/)
- **Live Browser GitHub `owner/repo` Grader (GitHub API + OSV.dev + CISA KEV):** [https://liebreich-dev.github.io/cra-ce-evidence-action/](https://liebreich-dev.github.io/cra-ce-evidence-action/)
- **Zero-Egress Local SBOM / Lockfile Grader:** [https://liebreichsoftware.com/tools/cra-vault/](https://liebreichsoftware.com/tools/cra-vault/)

---

## Why GitHub Actions Artifacts Alone Break EU CRA Art. 13(10)

GitHub Actions purges uploaded build artifacts after a maximum of **90 days** (`400` days on Enterprise plans). Regulation (EU) 2024/2847 (Cyber Resilience Act), **Article 13(10)** requires manufacturers to keep the EU Declaration of Conformity and **Annex VII technical documentation** (including SBOMs and vulnerability handling records) available for market surveillance authorities for **at least 10 years** after placing the product on the EU market — leaving a **3,562-day unprotected evidence gap** on standard GitHub repositories.

This MIT-licensed action runs deterministically in your CI pipeline to generate and RFC 3161-timestamp every release snapshot. When you need automated **10-year immutable WORM archival**, continuous CISA KEV / ENISA EUVD alert routing across historical releases, and an OEM Trust Portal, connect it to **[CRA-Vault](https://liebreichsoftware.com/cra-vault/)**.

*(Using Jira Cloud for internal PSIRT 24h/72h/14d countdowns? See our separate zero-egress native Atlassian Forge app [CRA Shield for Jira](https://liebreichsoftware.com/apps/cra-shield.html).)*

---

## Quickstart (GitHub Actions)

```yaml
name: Release CRA Evidence
on:
  push:
    tags: ["v*"]

jobs:
  cra-evidence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Generate EU CRA Technical File & RFC 3161 Proof
        id: cra
        uses: Liebreich-dev/cra-ce-evidence-action@v1
        with:
          project-dir: "."
          output-dir: "cra-technical-file"
          product-name: "edge-controller-fw"
          product-version: "${{ github.ref_name }}"
          manufacturer-name: "Acme Robotics GmbH"
          query-osv: "true"
          check-kev: "true"
          rfc3161-tsa-url: "https://freetsa.org/tsr"
          github-retention-days: "90"
          fail-on-kev: "true"

      - name: Upload CI Evidence Bundle (expires in 90d — archive to WORM for 10y)
        uses: actions/upload-artifact@v4
        with:
          name: cra-evidence-${{ github.ref_name }}
          path: cra-technical-file/
          retention-days: 90
```

## Supported Manifests & Inputs

Pure Python 3 standard library (`0` third-party `pip` dependencies):

- **JavaScript / TypeScript:** `package-lock.json` (preferred), `package.json`
- **Python:** `requirements.txt`, `pyproject.toml`
- **Go:** `go.mod`
- **Rust:** `Cargo.lock`
- **Java / Maven:** `pom.xml`
- **Existing SBOMs:** CycloneDX `1.5` / `1.6` JSON via `sbom-input` (e.g., from `syft` or `cdxgen`)

## Proof #1 — Module-A Dogfooding (Live in `cra-technical-file/`)

Under EU CRA **Recital 18**, commercial open-source distribution can fall in scope of Module-A internal control. Rather than treating that as paperwork, `cra-ce-evidence-action` **dogfoods its own Module-A technical file** directly in [`cra-technical-file/`](cra-technical-file/):

- `cra-technical-file/bom.cdx.json` — CycloneDX 1.6 SBOM (`0` third-party runtime dependencies)
- `cra-technical-file/csaf-vex.json` — OASIS CSAF 2.0 VEX snapshot
- `cra-technical-file/annex-v-self-assessment.json` — Annex V / Annex VII technical file draft
- `cra-technical-file/expiry-audit.json` — Deterministic 90-day vs. 10-year retention gap audit
- `cra-technical-file/cra-manifest.sha256` — Canonical SHA-256 manifest
- `cra-technical-file/cra-manifest.sha256.tsr` — Real RFC 3161 TSA token issued by FreeTSA

### Verify Our Dogfooded RFC 3161 Proof Offline

```bash
python3 src/cra_evidence.py verify \
  --bundle-dir cra-technical-file \
  --tsa-ca-file cra-technical-file/freetsa-cacert.pem \
  --tsa-cert-file cra-technical-file/freetsa-tsa.crt
```

Or verify directly with standard OpenSSL:

```bash
sha256sum -c cra-technical-file/cra-manifest.sha256
openssl ts -verify \
  -in cra-technical-file/cra-manifest.sha256.tsr \
  -data cra-technical-file/cra-manifest.sha256 \
  -CAfile cra-technical-file/freetsa-cacert.pem \
  -untrusted cra-technical-file/freetsa-tsa.crt
```

---

## Legal & Technical Scope Notice

`cra-ce-evidence-action` and **CRA-Vault** are strictly deterministic technical software tools for SBOM/VEX extraction, cryptographic RFC 3161 timestamping, 10-year WORM archival, and technical pre-structuring according to EU CRA schemas. **No legal advice (`§ 2 RDG`), not a Conformity Assessment / Notified Body, and independent of ENISA.** The manufacturer remains solely responsible for legal assessment, filing in the ENISA Single Reporting Platform (SRP), and signing the EU Declaration of Conformity (Annex V).

Published by **Liebreich Software** (Inhaber: Seyithan Akay, An den Wiesen 64 a, 48607 Ochtrup, Germany) — [Impressum](https://liebreichsoftware.com/impressum.html) · [Terms](https://liebreichsoftware.com/cra-vault/terms/) · [Privacy](https://liebreichsoftware.com/cra-vault/privacy/).

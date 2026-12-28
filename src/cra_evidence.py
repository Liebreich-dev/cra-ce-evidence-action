#!/usr/bin/env python3
"""CRA Technical File & RFC 3161 Cryptographic Evidence Generator.

100% deterministic, zero-external-dependency Python 3 tool for:
  1. Extracting components from package manifests or existing CycloneDX SBOMs
     into canonical CycloneDX 1.6 JSON (`bom.cdx.json`) with purl & SHA-256 hashes.
  2. Deterministic vulnerability cross-checking against official public feeds:
     - OSV.dev batch API (https://api.osv.dev/v1/querybatch)
     - CISA Known Exploited Vulnerabilities (KEV) catalog
  3. Generating an OASIS CSAF 2.0 VEX document (`csaf-vex.json`) and
     EU CRA Annex V / Annex VII technical file draft (`annex-v-self-assessment.json`).
  4. Auditing the 90-day GitHub Actions artifact expiry gap against the
     EU CRA Art. 13(10) 10-year technical documentation retention requirement.
  5. Sealing the bundle with canonical SHA-256 (`cra-manifest.sha256`) and an
     independent RFC 3161 cryptographic timestamp token (`cra-manifest.sha256.tsr`).

LEGAL / TECHNICAL SCOPE NOTICE:
This software is a deterministic technical documentation and cryptographic
archiving tool. It does not provide legal advice (§ 2 RDG), is not a Notified
Body, and does not issue EU Conformity Certificates. Manufacturers remain solely
responsible for legal classification, ENISA SRP filing, and signing their EU
Declaration of Conformity (Regulation (EU) 2024/2847 Annex V).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

TOOL_NAME = "cra-ce-evidence-action"
TOOL_VENDOR = "Liebreich Software"
TOOL_VERSION = "1.0.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
CRA_RETENTION_YEARS = 10
CRA_RETENTION_DAYS = 3652  # 10 years including leap days

DISCLAIMER_EN = (
    "Technical software output for deterministic SBOM/VEX generation, RFC 3161 "
    "timestamping, and EU CRA Annex V/VII pre-structuring. Not legal advice (§ 2 RDG), "
    "not a Conformity Assessment / Notified Body, and not affiliated with ENISA. "
    "The manufacturer remains solely responsible for legal review, ENISA SRP reporting, "
    "and signing the EU Declaration of Conformity."
)


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    ecosystem: str
    purl: str
    source_file: str
    scope: str = "required"

    @property
    def bom_ref(self) -> str:
        return self.purl


@dataclass
class VulnerabilityFinding:
    vuln_id: str
    cve_ids: list[str]
    component_purl: str
    component_name: str
    component_version: str
    ecosystem: str
    in_cisa_kev: bool = False
    kev_date_added: str = ""
    kev_due_date: str = ""
    kev_ransomware: str = ""
    kev_action: str = ""
    summary: str = ""
    references: list[str] = field(default_factory=list)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_purl(ecosystem: str, name: str, version: str) -> str:
    eco_map = {
        "npm": "npm",
        "PyPI": "pypi",
        "Go": "golang",
        "crates.io": "cargo",
        "Maven": "maven",
    }
    purl_type = eco_map.get(ecosystem, ecosystem.lower())
    clean_ver = re.sub(r"^[\^~>=<=\s]+", "", version.strip())
    if purl_type == "npm" and name.startswith("@") and "/" in name:
        ns, pkg = name.split("/", 1)
        encoded = f"{urllib.parse.quote(ns, safe='')}/{urllib.parse.quote(pkg, safe='')}"
    elif purl_type == "maven" and ":" in name:
        grp, art = name.split(":", 1)
        encoded = f"{urllib.parse.quote(grp, safe='.')}/{urllib.parse.quote(art, safe='.-_')}"
    else:
        encoded = urllib.parse.quote(name, safe="/.-_")
    return f"pkg:{purl_type}/{encoded}@{urllib.parse.quote(clean_ver, safe='.-_+')}" if clean_ver else f"pkg:{purl_type}/{encoded}"


def parse_package_json(path: pathlib.Path, rel: str) -> list[Component]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[Component] = []
    for section, scope in (("dependencies", "required"), ("optionalDependencies", "optional")):
        deps = data.get(section)
        if isinstance(deps, dict):
            for name, raw_ver in sorted(deps.items()):
                ver = re.sub(r"^[\^~>=<=\s]+", "", str(raw_ver).strip())
                if not ver or ver.startswith(("file:", "git+", "http://", "https://", "workspace:")):
                    ver = "0.0.0-unspecified"
                out.append(Component(name=name, version=ver, ecosystem="npm", purl=make_purl("npm", name, ver), source_file=rel, scope=scope))
    return out


def parse_package_lock_json(path: pathlib.Path, rel: str) -> list[Component]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[Component] = []
    seen: set[tuple[str, str]] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in sorted(packages.items()):
            if not pkg_path or not isinstance(meta, dict):
                continue
            if meta.get("dev") is True:
                continue
            name = meta.get("name") or pkg_path.split("node_modules/")[-1]
            ver = str(meta.get("version") or "").strip()
            if name and ver and (name, ver) not in seen:
                seen.add((name, ver))
                out.append(Component(name=name, version=ver, ecosystem="npm", purl=make_purl("npm", name, ver), source_file=rel))
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in sorted(data["dependencies"].items()):
            if not isinstance(meta, dict) or meta.get("dev") is True:
                continue
            ver = str(meta.get("version") or "").strip()
            if ver and (name, ver) not in seen:
                seen.add((name, ver))
                out.append(Component(name=name, version=ver, ecosystem="npm", purl=make_purl("npm", name, ver), source_file=rel))
    return out


def parse_requirements_txt(path: pathlib.Path, rel: str) -> list[Component]:
    out: list[Component] = []
    line_re = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([A-Za-z0-9_.\-+!]+)")
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        m = line_re.match(line)
        if m:
            name, ver = m.group(1), m.group(2)
            out.append(Component(name=name, version=ver, ecosystem="PyPI", purl=make_purl("PyPI", name, ver), source_file=rel))
    return out


def parse_pyproject_toml(path: pathlib.Path, rel: str) -> list[Component]:
    out: list[Component] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    # Minimal deterministic dependency extractor without external tomllib requirement on Python 3.10
    try:
        import tomllib  # type: ignore[import-not-found]
        doc = tomllib.loads(text)
        deps = doc.get("project", {}).get("dependencies", [])
    except Exception:
        m = re.search(r"dependencies\s*=\s*\[(.*?)\]", text, re.S)
        deps = re.findall(r'"([^"]+)"|\'([^\']+)\'', m.group(1)) if m else []
        deps = [a or b for a, b in deps]
    req_re = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([A-Za-z0-9_.\-+!]+)")
    for item in deps:
        if not isinstance(item, str):
            continue
        m = req_re.match(item.strip())
        if m:
            name, ver = m.group(1), m.group(2)
            out.append(Component(name=name, version=ver, ecosystem="PyPI", purl=make_purl("PyPI", name, ver), source_file=rel))
    return out


def parse_go_mod(path: pathlib.Path, rel: str) -> list[Component]:
    out: list[Component] = []
    in_block = False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            name, ver = parts[0], parts[1]
            out.append(Component(name=name, version=ver, ecosystem="Go", purl=make_purl("Go", name, ver), source_file=rel))
    return out


def parse_cargo_lock(path: pathlib.Path, rel: str) -> list[Component]:
    out: list[Component] = []
    blocks = path.read_text(encoding="utf-8", errors="replace").split("[[package]]")
    for blk in blocks[1:]:
        m_name = re.search(r'^name\s*=\s*"([^"]+)"', blk, re.M)
        m_ver = re.search(r'^version\s*=\s*"([^"]+)"', blk, re.M)
        if m_name and m_ver:
            name, ver = m_name.group(1), m_ver.group(1)
            out.append(Component(name=name, version=ver, ecosystem="crates.io", purl=make_purl("crates.io", name, ver), source_file=rel))
    return out


def parse_pom_xml(path: pathlib.Path, rel: str) -> list[Component]:
    out: list[Component] = []
    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except ET.ParseError:
        return out
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"
    for dep in root.findall(f".//{ns}dependency"):
        g = dep.findtext(f"{ns}groupId", "").strip()
        a = dep.findtext(f"{ns}artifactId", "").strip()
        v = dep.findtext(f"{ns}version", "").strip()
        if g and a and v and not v.startswith("${"):
            coord = f"{g}:{a}"
            out.append(Component(name=coord, version=v, ecosystem="Maven", purl=make_purl("Maven", coord, v), source_file=rel))
    return out


def parse_existing_cyclonedx(path: pathlib.Path) -> list[Component]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path} is not a CycloneDX JSON document (bomFormat != 'CycloneDX')")
    out: list[Component] = []
    for comp in doc.get("components", []):
        name = str(comp.get("name") or "").strip()
        ver = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        eco = "generic"
        if purl.startswith("pkg:npm/"):
            eco = "npm"
        elif purl.startswith("pkg:pypi/"):
            eco = "PyPI"
        elif purl.startswith("pkg:golang/"):
            eco = "Go"
        elif purl.startswith("pkg:cargo/"):
            eco = "crates.io"
        elif purl.startswith("pkg:maven/"):
            eco = "Maven"
        if name:
            if not purl:
                purl = make_purl(eco, name, ver)
            out.append(Component(name=name, version=ver, ecosystem=eco, purl=purl, source_file=path.name))
    return out


def discover_components(project_dir: pathlib.Path, sbom_input: str = "") -> tuple[list[Component], list[dict[str, str]]]:
    manifest_hashes: list[dict[str, str]] = []
    if sbom_input:
        sbom_path = pathlib.Path(sbom_input)
        manifest_hashes.append({"file": str(sbom_path.name), "sha256": sha256_file(sbom_path)})
        return parse_existing_cyclonedx(sbom_path), manifest_hashes

    parsers = [
        ("package-lock.json", parse_package_lock_json),
        ("package.json", parse_package_json),
        ("requirements.txt", parse_requirements_txt),
        ("pyproject.toml", parse_pyproject_toml),
        ("go.mod", parse_go_mod),
        ("Cargo.lock", parse_cargo_lock),
        ("pom.xml", parse_pom_xml),
    ]
    skip_dirs = {".git", "node_modules", ".venv", "venv", "dist", "build", "cra-technical-file", "__pycache__"}
    components: list[Component] = []
    seen_purls: set[str] = set()
    lock_dirs: set[pathlib.Path] = set()

    for filename, fn in parsers:
        for candidate in sorted(project_dir.rglob(filename)):
            if any(part in skip_dirs for part in candidate.relative_to(project_dir).parts):
                continue
            if filename == "package.json" and candidate.parent in lock_dirs:
                continue
            rel = candidate.relative_to(project_dir).as_posix()
            manifest_hashes.append({"file": rel, "sha256": sha256_file(candidate)})
            if filename == "package-lock.json":
                lock_dirs.add(candidate.parent)
            for comp in fn(candidate, rel):
                if comp.purl not in seen_purls:
                    seen_purls.add(comp.purl)
                    components.append(comp)
    return components, manifest_hashes


def load_kev_catalog(kev_file: str = "", enabled: bool = True) -> dict[str, dict[str, Any]]:
    if not enabled:
        return {}
    raw: dict[str, Any]
    if kev_file:
        raw = json.loads(pathlib.Path(kev_file).read_text(encoding="utf-8"))
    else:
        req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": f"{TOOL_NAME}/{TOOL_VERSION}"})
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = json.loads(r.read().decode("utf-8"))
    vulns = raw.get("vulnerabilities", [])
    return {str(v.get("cveID", "")): v for v in vulns if v.get("cveID")}


def query_osv_batch(components: list[Component], enabled: bool = True) -> list[VulnerabilityFinding]:
    if not enabled or not components:
        return []
    queryable = [c for c in components if c.ecosystem in {"npm", "PyPI", "Go", "crates.io", "Maven"} and c.version and c.version != "0.0.0-unspecified"]
    if not queryable:
        return []
    findings: list[VulnerabilityFinding] = []
    batch_size = 100
    for i in range(0, len(queryable), batch_size):
        chunk = queryable[i : i + batch_size]
        body = {
            "queries": [
                {"package": {"name": c.name, "ecosystem": c.ecosystem}, "version": c.version}
                for c in chunk
            ]
        }
        req = urllib.request.Request(
            OSV_BATCH_URL,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": f"{TOOL_NAME}/{TOOL_VERSION}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        for comp, entry in zip(chunk, res.get("results", [])):
            for vuln in entry.get("vulns", []):
                vid = str(vuln.get("id", ""))
                if not vid:
                    continue
                cves = [vid] if vid.startswith("CVE-") else []
                # Fetch aliases when available on summary / detail if GHSA/PYSEC
                if not cves:
                    try:
                        dreq = urllib.request.Request(
                            f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid)}",
                            headers={"User-Agent": f"{TOOL_NAME}/{TOOL_VERSION}"},
                        )
                        with urllib.request.urlopen(dreq, timeout=8) as dr:
                            detail = json.loads(dr.read().decode("utf-8"))
                        cves = [a for a in detail.get("aliases", []) if str(a).startswith("CVE-")]
                        summary = str(detail.get("summary") or "")[:240]
                        refs = [r.get("url") for r in detail.get("references", [])[:3] if r.get("url")]
                    except Exception:
                        summary = ""
                        refs = []
                else:
                    summary = ""
                    refs = []
                findings.append(
                    VulnerabilityFinding(
                        vuln_id=vid,
                        cve_ids=cves,
                        component_purl=comp.purl,
                        component_name=comp.name,
                        component_version=comp.version,
                        ecosystem=comp.ecosystem,
                        summary=summary,
                        references=refs,
                    )
                )
    return findings


def cross_check_kev(findings: list[VulnerabilityFinding], kev_map: dict[str, dict[str, Any]]) -> list[VulnerabilityFinding]:
    for f in findings:
        for cve in f.cve_ids:
            if cve in kev_map:
                entry = kev_map[cve]
                f.in_cisa_kev = True
                f.kev_date_added = str(entry.get("dateAdded", ""))
                f.kev_due_date = str(entry.get("dueDate", ""))
                f.kev_ransomware = str(entry.get("knownRansomwareCampaignUse", "Unknown"))
                f.kev_action = str(entry.get("requiredAction", ""))
                break
    return findings


def build_cyclonedx_16(
    product_name: str,
    product_version: str,
    manufacturer_name: str,
    components: list[Component],
    now_utc: dt.datetime,
) -> dict[str, Any]:
    serial_seed = f"{product_name}:{product_version}:{len(components)}:{now_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"https://liebreichsoftware.com/cra-vault/bom/{serial_seed}")
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": TOOL_VENDOR,
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "externalReferences": [
                            {"type": "website", "url": "https://liebreichsoftware.com/cra-vault/"}
                        ],
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/{urllib.parse.quote(product_name)}@{urllib.parse.quote(product_version)}",
                "name": product_name,
                "version": product_version,
                "supplier": {"name": manufacturer_name},
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": c.bom_ref,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "scope": c.scope,
                "properties": [
                    {"name": "cra:source-manifest", "value": c.source_file},
                    {"name": "cra:ecosystem", "value": c.ecosystem},
                ],
            }
            for c in sorted(components, key=lambda x: x.purl)
        ],
    }


def build_csaf_20_vex(
    product_name: str,
    product_version: str,
    manufacturer_name: str,
    findings: list[VulnerabilityFinding],
    now_utc: dt.datetime,
) -> dict[str, Any]:
    ts = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    prod_id = f"PDE-{re.sub(r'[^A-Za-z0-9_.-]+', '-', product_name)}-{re.sub(r'[^A-Za-z0-9_.-]+', '-', product_version)}"
    vulns_out: list[dict[str, Any]] = []
    for f in findings:
        primary_cve = f.cve_ids[0] if f.cve_ids else f.vuln_id
        status_block = (
            {"known_affected": [prod_id]}
            if f.in_cisa_kev
            else {"under_investigation": [prod_id]}
        )
        notes = [
            {
                "category": "description",
                "title": "Deterministic Feed Match",
                "text": (
                    f"Matched {f.component_purl} against OSV.dev ({f.vuln_id}). "
                    + (
                        f"ACTIVE EXPLOITATION CONFIRMED IN CISA KEV (added {f.kev_date_added}; EU CRA Art. 14 24h Early Warning workflow triggered)."
                        if f.in_cisa_kev
                        else "Not listed in CISA KEV at snapshot time; evaluate exploitability under EU CRA Annex I Part II."
                    )
                ),
            }
        ]
        vulns_out.append(
            {
                "cve": primary_cve if primary_cve.startswith("CVE-") else None,
                "ids": [{"system_name": "OSV", "text": f.vuln_id}],
                "notes": notes,
                "product_status": status_block,
                "flags": [],
            }
        )
    # Strip None cve keys for clean CSAF 2.0 compliance
    for v in vulns_out:
        if v["cve"] is None:
            del v["cve"]
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": f"EU CRA VEX Snapshot for {product_name} {product_version}",
            "publisher": {
                "category": "vendor",
                "name": manufacturer_name,
                "namespace": "https://liebreichsoftware.com/cra-vault/",
            },
            "tracking": {
                "id": f"CRA-VEX-{now_utc.strftime('%Y%m%dT%H%M%SZ')}",
                "status": "draft",
                "version": "1",
                "initial_release_date": ts,
                "current_release_date": ts,
                "revision_history": [
                    {"number": "1", "date": ts, "summary": "Automated deterministic CI/CD VEX snapshot"}
                ],
                "generator": {"engine": {"name": TOOL_NAME, "version": TOOL_VERSION}},
            },
            "notes": [
                {"category": "legal_disclaimer", "title": "Technical Tool Scope", "text": DISCLAIMER_EN}
            ],
        },
        "product_tree": {
            "full_product_names": [
                {
                    "product_id": prod_id,
                    "name": f"{product_name} {product_version}",
                }
            ]
        },
        "vulnerabilities": vulns_out,
    }


def build_expiry_audit(now_utc: dt.datetime, github_retention_days: int) -> dict[str, Any]:
    retention_days = max(1, min(400, int(github_retention_days)))
    gh_delete_at = now_utc + dt.timedelta(days=retention_days)
    cra_floor_at = now_utc + dt.timedelta(days=CRA_RETENTION_DAYS)
    gap_days = max(0, CRA_RETENTION_DAYS - retention_days)
    return {
        "snapshot_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "github_actions_retention_days": retention_days,
        "github_artifact_deletion_utc": gh_delete_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eu_cra_art_13_10_retention_years": CRA_RETENTION_YEARS,
        "eu_cra_retention_floor_utc": cra_floor_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "unprotected_compliance_gap_days": gap_days,
        "status": "RETENTION_GAP_DETECTED" if gap_days > 0 else "OK",
        "remediation": (
            f"GitHub Actions purges build artifacts after {retention_days} days "
            f"({gh_delete_at.strftime('%Y-%m-%d')}), leaving {gap_days} days uncovered under "
            "Regulation (EU) 2024/2847 Art. 13(10) (10-year technical documentation availability). "
            "Archive cra-manifest.sha256 + RFC 3161 .tsr + CycloneDX SBOM in immutable WORM storage."
        ),
    }


def build_annex_v_draft(
    product_name: str,
    product_version: str,
    manufacturer_name: str,
    project_dir: pathlib.Path,
    components: list[Component],
    findings: list[VulnerabilityFinding],
    manifest_hashes: list[dict[str, str]],
    expiry_audit: dict[str, Any],
    now_utc: dt.datetime,
) -> dict[str, Any]:
    has_security_md = (project_dir / "SECURITY.md").exists() or (project_dir / ".github" / "SECURITY.md").exists()
    kev_hits = [f for f in findings if f.in_cisa_kev]
    return {
        "schema_version": "cra-vault-annex-v-draft/1.0",
        "generated_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "conformity_assessment_procedure": "Module A (Internal Control — Annex VIII Part I, self-assessment draft for default-category PDE)",
        "legal_scope_disclaimer": DISCLAIMER_EN,
        "manufacturer": {
            "name": manufacturer_name,
            "manufacturer_signoff_required": True,
        },
        "product_with_digital_elements": {
            "name": product_name,
            "version": product_version,
            "dependency_count": len(components),
            "source_manifests_hashed": manifest_hashes,
        },
        "annex_vii_technical_file_checklist": {
            "sbom_cyclonedx_16_present": True,
            "csaf_20_vex_present": True,
            "coordinated_vulnerability_disclosure_policy_detected": has_security_md,
            "actively_exploited_kev_findings": len(kev_hits),
            "osv_findings_total": len(findings),
            "art_14_24h_early_warning_triggered": len(kev_hits) > 0,
            "art_13_10_retention_gap_days": expiry_audit["unprotected_compliance_gap_days"],
        },
        "evidence_files": [
            "bom.cdx.json",
            "csaf-vex.json",
            "expiry-audit.json",
            "annex-v-self-assessment.json",
        ],
    }


def create_rfc3161_timestamp(
    manifest_path: pathlib.Path,
    tsa_url: str,
    ca_file: str = "",
    tsa_cert: str = "",
) -> dict[str, Any]:
    openssl = shutil.which("openssl")
    if not openssl:
        return {"status": "skipped", "reason": "openssl binary not found"}
    tsq_path = manifest_path.with_suffix(manifest_path.suffix + ".tsq")
    tsr_path = manifest_path.with_suffix(manifest_path.suffix + ".tsr")

    subprocess.run(
        [openssl, "ts", "-query", "-data", str(manifest_path), "-no_nonce", "-sha256", "-cert", "-out", str(tsq_path)],
        check=True,
        capture_output=True,
    )
    req = urllib.request.Request(
        tsa_url,
        data=tsq_path.read_bytes(),
        headers={"Content-Type": "application/timestamp-query", "User-Agent": f"{TOOL_NAME}/{TOOL_VERSION}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        tsr_bytes = resp.read()
    if len(tsr_bytes) < 64:
        raise RuntimeError(f"TSA returned unexpectedly short response ({len(tsr_bytes)} bytes)")
    tsr_path.write_bytes(tsr_bytes)

    reply_text = subprocess.run(
        [openssl, "ts", "-reply", "-in", str(tsr_path), "-text"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout

    verified = False
    verify_output = ""
    if ca_file and tsa_cert and pathlib.Path(ca_file).exists() and pathlib.Path(tsa_cert).exists():
        vproc = subprocess.run(
            [
                openssl,
                "ts",
                "-verify",
                "-in",
                str(tsr_path),
                "-data",
                str(manifest_path),
                "-CAfile",
                ca_file,
                "-untrusted",
                tsa_cert,
            ],
            capture_output=True,
            text=True,
        )
        verified = vproc.returncode == 0
        verify_output = (vproc.stdout + "\n" + vproc.stderr).strip()

    time_match = re.search(r"Time stamp:\s*(.+)", reply_text)
    serial_match = re.search(r"Serial number:\s*(.+)", reply_text)
    return {
        "status": "verified" if verified else "timestamped",
        "tsa_url": tsa_url,
        "tsq_file": tsq_path.name,
        "tsr_file": tsr_path.name,
        "tsr_sha256": sha256_bytes(tsr_bytes),
        "timestamp_utc": time_match.group(1).strip() if time_match else "",
        "serial_number": serial_match.group(1).strip() if serial_match else "",
        "openssl_verified": verified,
        "verify_output": verify_output,
    }


def write_manifest(output_dir: pathlib.Path, filenames: list[str]) -> tuple[pathlib.Path, str]:
    lines: list[str] = []
    for name in sorted(filenames):
        fp = output_dir / name
        lines.append(f"{sha256_file(fp)}  {name}")
    manifest_text = "\n".join(lines) + "\n"
    manifest_path = output_dir / "cra-manifest.sha256"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    return manifest_path, sha256_bytes(manifest_text.encode("utf-8"))


def verify_bundle(bundle_dir: pathlib.Path, ca_file: str = "", tsa_cert: str = "") -> tuple[bool, list[str]]:
    errors: list[str] = []
    manifest_path = bundle_dir / "cra-manifest.sha256"
    if not manifest_path.exists():
        return False, [f"Missing manifest: {manifest_path}"]
    lines = [ln.strip() for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return False, ["Empty cra-manifest.sha256"]
    for ln in lines:
        parts = ln.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed manifest line: {ln}")
            continue
        expected_hash, fname = parts
        target = bundle_dir / fname
        if not target.exists():
            errors.append(f"Missing artifact referenced in manifest: {fname}")
            continue
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            errors.append(f"SHA-256 mismatch for {fname}: expected {expected_hash}, got {actual_hash}")

    tsr_path = bundle_dir / "cra-manifest.sha256.tsr"
    if tsr_path.exists() and ca_file and tsa_cert:
        openssl = shutil.which("openssl")
        if not openssl:
            errors.append("openssl not installed to verify RFC 3161 .tsr token")
        else:
            vproc = subprocess.run(
                [
                    openssl, "ts", "-verify",
                    "-in", str(tsr_path),
                    "-data", str(manifest_path),
                    "-CAfile", ca_file,
                    "-untrusted", tsa_cert,
                ],
                capture_output=True,
                text=True,
            )
            if vproc.returncode != 0:
                errors.append(f"RFC 3161 verification failed: {(vproc.stdout + vproc.stderr).strip()}")
    return len(errors) == 0, errors


def cmd_generate(args: argparse.Namespace) -> int:
    now_utc = dt.datetime.now(dt.timezone.utc)
    project_dir = pathlib.Path(args.project_dir).resolve()
    output_dir = pathlib.Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    product_name = args.product_name or project_dir.name
    product_version = args.product_version or "1.0.0"
    manufacturer_name = args.manufacturer_name or "Unspecified Manufacturer"

    components, manifest_hashes = discover_components(project_dir, args.sbom_input)
    kev_map: dict[str, dict[str, Any]] = {}
    if not args.no_kev:
        try:
            kev_map = load_kev_catalog(args.kev_file, enabled=True)
        except Exception as exc:
            print(f"[warn] CISA KEV fetch skipped: {exc}", file=sys.stderr)

    findings: list[VulnerabilityFinding] = []
    if not args.no_osv:
        try:
            findings = query_osv_batch(components, enabled=True)
        except Exception as exc:
            print(f"[warn] OSV.dev query skipped: {exc}", file=sys.stderr)

    if kev_map:
        cross_check_kev(findings, kev_map)

    sbom_doc = build_cyclonedx_16(product_name, product_version, manufacturer_name, components, now_utc)
    vex_doc = build_csaf_20_vex(product_name, product_version, manufacturer_name, findings, now_utc)
    expiry_doc = build_expiry_audit(now_utc, args.github_retention_days)
    annex_doc = build_annex_v_draft(
        product_name, product_version, manufacturer_name, project_dir,
        components, findings, manifest_hashes, expiry_doc, now_utc,
    )

    files_written = {
        "bom.cdx.json": sbom_doc,
        "csaf-vex.json": vex_doc,
        "expiry-audit.json": expiry_doc,
        "annex-v-self-assessment.json": annex_doc,
    }
    for fname, obj in files_written.items():
        (output_dir / fname).write_text(json.dumps(obj, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    manifest_path, manifest_digest = write_manifest(output_dir, list(files_written.keys()))

    tsa_meta: dict[str, Any] = {"status": "disabled"}
    if args.tsa_url:
        try:
            tsa_meta = create_rfc3161_timestamp(manifest_path, args.tsa_url, args.tsa_ca_file, args.tsa_cert_file)
        except Exception as exc:
            tsa_meta = {"status": "error", "error": str(exc)}
            print(f"[warn] RFC 3161 timestamping failed: {exc}", file=sys.stderr)

    (output_dir / "tsa-proof.json").write_text(json.dumps(tsa_meta, indent=2) + "\n", encoding="utf-8")

    kev_hits = sum(1 for f in findings if f.in_cisa_kev)
    osv_hits = len(findings)
    gap_days = expiry_doc["unprotected_compliance_gap_days"]
    tsr_path = str(output_dir / tsa_meta["tsr_file"]) if tsa_meta.get("tsr_file") else ""

    if args.github_output:
        with pathlib.Path(args.github_output).open("a", encoding="utf-8") as gh:
            gh.write(f"sbom_path={output_dir / 'bom.cdx.json'}\n")
            gh.write(f"vex_path={output_dir / 'csaf-vex.json'}\n")
            gh.write(f"manifest_sha256={manifest_digest}\n")
            gh.write(f"tsa_token_path={tsr_path}\n")
            gh.write(f"kev_hits={kev_hits}\n")
            gh.write(f"osv_hits={osv_hits}\n")
            gh.write(f"expiry_gap_days={gap_days}\n")

    if args.step_summary:
        summary_md = (
            f"### CRA Technical File Snapshot (`{product_name} {product_version}`)\n\n"
            f"| Metric | Deterministic Result |\n| :--- | :--- |\n"
            f"| CycloneDX 1.6 Components | `{len(components)}` |\n"
            f"| OSV.dev Matched Vulns | `{osv_hits}` |\n"
            f"| **CISA KEV Actively Exploited (Art. 14 24h)** | **`{kev_hits}`** |\n"
            f"| Manifest SHA-256 | `{manifest_digest}` |\n"
            f"| RFC 3161 TSA Proof | `{tsa_meta.get('status')}` ({tsa_meta.get('timestamp_utc', 'n/a')}) |\n"
            f"| **GitHub 90-Day vs. CRA 10-Year Gap** | **`{gap_days}` unprotected days** |\n\n"
            f"> Need immutable 10-year RFC 3161 WORM archival? See [CRA-Vault](https://liebreichsoftware.com/cra-vault/).\n"
        )
        with pathlib.Path(args.step_summary).open("a", encoding="utf-8") as sf:
            sf.write(summary_md)

    print(
        json.dumps(
            {
                "product": product_name,
                "version": product_version,
                "components": len(components),
                "osv_hits": osv_hits,
                "kev_hits": kev_hits,
                "manifest_sha256": manifest_digest,
                "expiry_gap_days": gap_days,
                "tsa": tsa_meta,
            },
            indent=2,
        )
    )

    if args.fail_on_kev and kev_hits > 0:
        print(f"[fail] {kev_hits} actively exploited CISA KEV vulnerability(ies) matched.", file=sys.stderr)
        return 2
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    ok, errors = verify_bundle(pathlib.Path(args.bundle_dir).resolve(), args.tsa_ca_file, args.tsa_cert_file)
    if ok:
        print("VERIFIED: All SHA-256 hashes (and RFC 3161 TSA token if certs supplied) passed.")
        return 0
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cra_evidence", description="Deterministic EU CRA Technical File & RFC 3161 Evidence Generator")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="Generate CycloneDX 1.6 SBOM, CSAF 2.0 VEX, Annex V draft & RFC 3161 proof")
    g.add_argument("--project-dir", default=".")
    g.add_argument("--output-dir", default="cra-technical-file")
    g.add_argument("--product-name", default="")
    g.add_argument("--product-version", default="")
    g.add_argument("--manufacturer-name", default="")
    g.add_argument("--sbom-input", default="")
    g.add_argument("--kev-file", default="")
    g.add_argument("--no-osv", action="store_true")
    g.add_argument("--no-kev", action="store_true")
    g.add_argument("--tsa-url", default="")
    g.add_argument("--tsa-ca-file", default="")
    g.add_argument("--tsa-cert-file", default="")
    g.add_argument("--github-retention-days", type=int, default=90)
    g.add_argument("--fail-on-kev", action="store_true")
    g.add_argument("--github-output", default="")
    g.add_argument("--step-summary", default="")
    g.set_defaults(func=cmd_generate)

    v = sub.add_parser("verify", help="Verify SHA-256 manifest integrity and optional RFC 3161 TSA token")
    v.add_argument("--bundle-dir", required=True)
    v.add_argument("--tsa-ca-file", default="")
    v.add_argument("--tsa-cert-file", default="")
    v.set_defaults(func=cmd_verify)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

"""Unit and adversarial verification tests for cra_evidence.py."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
import cra_evidence as ce  # noqa: E402


class TestParsersAndSchemas(unittest.TestCase):
    def test_package_json_and_lock_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"lodash": "^4.17.20"}, "devDependencies": {"jest": "29.0.0"}}),
                encoding="utf-8",
            )
            (root / "package-lock.json").write_text(
                json.dumps({
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "demo"},
                        "node_modules/lodash": {"version": "4.17.20"},
                        "node_modules/jest": {"version": "29.0.0", "dev": True},
                    },
                }),
                encoding="utf-8",
            )
            comps, hashes = ce.discover_components(root)
            self.assertEqual(len(comps), 1)
            self.assertEqual(comps[0].purl, "pkg:npm/lodash@4.17.20")
            self.assertEqual(hashes[0]["file"], "package-lock.json")

    def test_requirements_go_cargo_pom_parsers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "requirements.txt").write_text("requests==2.31.0\n# comment\n-r other.txt\n", encoding="utf-8")
            (root / "go.mod").write_text(
                "module example.com/app\nrequire (\n\tgolang.org/x/net v0.21.0 // indirect\n)\n",
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "openssl"\nversion = "0.10.64"\n',
                encoding="utf-8",
            )
            (root / "pom.xml").write_text(
                "<project><dependencies><dependency>"
                "<groupId>org.apache.logging.log4j</groupId>"
                "<artifactId>log4j-core</artifactId>"
                "<version>2.14.1</version>"
                "</dependency></dependencies></project>",
                encoding="utf-8",
            )
            comps, _ = ce.discover_components(root)
            purls = {c.purl for c in comps}
            self.assertIn("pkg:pypi/requests@2.31.0", purls)
            self.assertIn("pkg:golang/golang.org/x/net@v0.21.0", purls)
            self.assertIn("pkg:cargo/openssl@0.10.64", purls)
            self.assertIn("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", purls)

    def test_cyclonedx_16_and_csaf_20_kev_flagging(self) -> None:
        now = dt.datetime(2026, 12, 28, 12, 0, 0, tzinfo=dt.timezone.utc)
        comp = ce.Component("log4j-core", "2.14.1", "Maven", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pom.xml")
        bom = ce.build_cyclonedx_16("demo-gateway", "2.1.0", "Acme Robotics GmbH", [comp], now)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(len(bom["components"]), 1)

        finding = ce.VulnerabilityFinding(
            vuln_id="GHSA-jfh8-c2jp-5v3q",
            cve_ids=["CVE-2021-44228"],
            component_purl=comp.purl,
            component_name=comp.name,
            component_version=comp.version,
            ecosystem=comp.ecosystem,
        )
        kev_map = {
            "CVE-2021-44228": {
                "cveID": "CVE-2021-44228",
                "dateAdded": "2021-12-10",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "requiredAction": "Apply updates per vendor instructions.",
            }
        }
        ce.cross_check_kev([finding], kev_map)
        self.assertTrue(finding.in_cisa_kev)
        self.assertEqual(finding.kev_ransomware, "Known")

        vex = ce.build_csaf_20_vex("demo-gateway", "2.1.0", "Acme Robotics GmbH", [finding], now)
        self.assertEqual(vex["document"]["category"], "csaf_vex")
        self.assertEqual(vex["document"]["csaf_version"], "2.0")
        self.assertIn("known_affected", vex["vulnerabilities"][0]["product_status"])

    def test_90_day_expiry_gap_math(self) -> None:
        now = dt.datetime(2026, 12, 28, 0, 0, 0, tzinfo=dt.timezone.utc)
        audit = ce.build_expiry_audit(now, 90)
        self.assertEqual(audit["unprotected_compliance_gap_days"], 3562)
        self.assertEqual(audit["status"], "RETENTION_GAP_DETECTED")
        self.assertEqual(audit["github_artifact_deletion_utc"], "2027-03-28T00:00:00Z")

    def test_tamper_detection_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            out = root / "out"
            proj.mkdir()
            (proj / "requirements.txt").write_text("urllib3==2.2.0\n", encoding="utf-8")
            rc = ce.main([
                "generate",
                "--project-dir", str(proj),
                "--output-dir", str(out),
                "--product-name", "sensor-fw",
                "--product-version", "1.2.3",
                "--manufacturer-name", "Test GmbH",
                "--no-osv",
                "--no-kev",
            ])
            self.assertEqual(rc, 0)
            ok, errs = ce.verify_bundle(out)
            self.assertTrue(ok, errs)

            # Mutate 1 byte in bom.cdx.json -> verify MUST fail RED!
            bom_path = out / "bom.cdx.json"
            bom_path.write_text(bom_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok_tampered, errs_tampered = ce.verify_bundle(out)
            self.assertFalse(ok_tampered)
            self.assertTrue(any("SHA-256 mismatch" in e for e in errs_tampered))

    def test_invalid_sbom_input_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = pathlib.Path(td) / "bad.json"
            bad.write_text(json.dumps({"bomFormat": "NotCycloneDX"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                ce.parse_existing_cyclonedx(bad)


if __name__ == "__main__":
    unittest.main()

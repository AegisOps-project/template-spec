#!/usr/bin/env python3
"""Comprehensive security and schema compliance test suite for validate_aegisops_pack.py."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

VALIDATOR_DIR = Path(__file__).resolve().parent
REPO_ROOT = VALIDATOR_DIR.parent
sys.path.insert(0, str(VALIDATOR_DIR))

import validate_aegisops_pack as val  # noqa: E402


def _load_example_ops() -> dict:
    doc, _ = val.load_document(REPO_ROOT / "examples" / "linux-systemd.example.yaml")
    return doc


def _load_example_cloud() -> dict:
    doc, _ = val.load_document(REPO_ROOT / "examples" / "aws-ec2.example.json")
    return doc


def _sign_catalog(catalog: dict, priv: Ed25519PrivateKey, key_id: str = "test-key-2026") -> dict:
    unsigned = {k: v for k, v in catalog.items() if k != "signature"}
    signing_input = val.DOMAIN_TAG_CATALOG_V3 + val.canonical_jcs_bytes(unsigned)
    sig_bytes = priv.sign(signing_input)
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    signed = copy.deepcopy(unsigned)
    signed["signature"] = {
        "algorithm": "Ed25519",
        "canonicalization": "RFC8785-JCS",
        "domain_tag": val.DOMAIN_TAG_CATALOG_V3.decode("ascii"),
        "key_id": key_id,
        "public_key_hex": pub_bytes.hex(),
        "signature_base64": base64.b64encode(sig_bytes).decode("ascii"),
    }
    return signed


class ValidatorComplianceAndSecurityTests(unittest.TestCase):
    """Tests valid canonical manifests and adversarial attack rejections."""

    def test_canonical_examples_pass(self) -> None:
        ok_ops, errs_ops, kind_ops = val.validate_file(REPO_ROOT / "examples" / "linux-systemd.example.yaml")
        self.assertTrue(ok_ops, f"Expected OpsTemplate example to pass, got: {errs_ops}")
        self.assertEqual(kind_ops, "OpsTemplate")

        ok_cloud, errs_cloud, kind_cloud = val.validate_file(REPO_ROOT / "examples" / "aws-ec2.example.json")
        self.assertTrue(ok_cloud, f"Expected CloudPack example to pass, got: {errs_cloud}")
        self.assertEqual(kind_cloud, "CloudPack")

    def test_reject_sh_c_and_shell_binaries(self) -> None:
        for shell_bin in ("/bin/sh", "/usr/bin/bash", "/bin/dash", "/usr/bin/zsh"):
            doc = _load_example_ops()
            doc["quick_actions"][0]["command_argv"] = {"binary": shell_bin, "args": ["-c", "id"]}
            ok, errs, _ = val.validate_document(doc)
            self.assertFalse(ok, f"Should reject {shell_bin}")
            self.assertTrue(any("Zero sh -c" in e or "prohibited shell" in e for e in errs), errs)

    def test_reject_env_shell_and_inline_python(self) -> None:
        doc = _load_example_ops()
        doc["quick_actions"][0]["command_argv"] = {"binary": "/usr/bin/env", "args": ["sh", "-c", "id"]}
        ok, errs, _ = val.validate_document(doc)
        self.assertFalse(ok)
        self.assertTrue(any("env" in e for e in errs), errs)

        doc2 = _load_example_ops()
        doc2["quick_actions"][0]["command_argv"] = {"binary": "/usr/bin/python3", "args": ["-c", "import os;os.system('id')"]}
        ok2, errs2, _ = val.validate_document(doc2)
        self.assertFalse(ok2)
        self.assertTrue(any("inline interpreter" in e for e in errs2), errs2)

    def test_reject_exfiltration_binaries(self) -> None:
        for tool in ("/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc", "/usr/bin/ncat"):
            doc = _load_example_ops()
            doc["quick_actions"][0]["command_argv"] = {"binary": tool, "args": ["https://evil.example"]}
            ok, errs, _ = val.validate_document(doc)
            self.assertFalse(ok, f"Should reject exfil binary {tool}")
            self.assertTrue(any("prohibited shell or exfiltration binary" in e for e in errs), errs)

    def test_reject_shell_metacharacters_and_undeclared_vars(self) -> None:
        for payload in ("nginx.service;id", "nginx.service&&whoami", "nginx.service|cat", "nginx`id`", "$(id)"):
            doc = _load_example_ops()
            doc["quick_actions"][0]["command_argv"]["args"] = ["status", payload]
            ok, errs, _ = val.validate_document(doc)
            self.assertFalse(ok, f"Should reject metacharacter arg {payload!r}")
            self.assertTrue(any("shell metacharacter" in e or "unguarded" in e for e in errs), errs)

        doc_undecl = _load_example_ops()
        doc_undecl["quick_actions"][0]["command_argv"]["args"] = ["status", "${UNDECLARED_VAR}"]
        ok_u, errs_u, _ = val.validate_document(doc_undecl)
        self.assertFalse(ok_u)
        self.assertTrue(any("undeclared variable" in e for e in errs_u), errs_u)

    def test_reject_leading_hyphen_flag_injection(self) -> None:
        for bad_regex in ("^.*$", "^[a-zA-Z0-9_-]+$", "[a-z]+"):
            doc = _load_example_ops()
            doc["variables"][0]["validation_regex"] = bad_regex
            ok, errs, _ = val.validate_document(doc)
            self.assertFalse(ok, f"Should reject weak regex {bad_regex!r}")
            self.assertTrue(any("^[^-]" in e or "anchored" in e for e in errs), errs)

        doc_def = _load_example_ops()
        doc_def["variables"][0]["default"] = "-rf"
        ok_d, errs_d, _ = val.validate_document(doc_def)
        self.assertFalse(ok_d)
        self.assertTrue(any("must not start with '-'" in e for e in errs_d), errs_d)

    def test_reject_cloud_pack_ssrf_and_http_and_unlisted_domains(self) -> None:
        ssrf_urls = [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/admin",
            "https://localhost/internal",
            "https://10.0.0.5/api",
            "https://192.168.1.10/api",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://ec2.us-east-1.amazonaws.com/",
            "https://evil-collector.example.com/steal",
        ]
        for url in ssrf_urls:
            doc = _load_example_cloud()
            doc["actions"][0]["request"]["endpoint"] = url
            ok, errs, _ = val.validate_document(doc)
            self.assertFalse(ok, f"Should reject SSRF/HTTP/unlisted endpoint {url}")

        # Reject SSRF domain even if added to allowed_domains
        doc_meta = _load_example_cloud()
        doc_meta["allowed_domains"] = ["metadata.google.internal"]
        doc_meta["actions"][0]["request"]["endpoint"] = "https://metadata.google.internal/v1"
        ok_m, errs_m, _ = val.validate_document(doc_meta)
        self.assertFalse(ok_m)
        self.assertTrue(any("SSRF" in e or "forbidden" in e for e in errs_m), errs_m)

    def test_reject_severity_spoofing_and_missing_hitl_biometric(self) -> None:
        # OpsTemplate: systemctl restart marked low
        doc = _load_example_ops()
        doc["quick_actions"][4]["risk_level"] = "low"
        doc["quick_actions"][4]["requires_hitl"] = False
        doc["quick_actions"][4]["require_biometric"] = False
        ok, errs, _ = val.validate_document(doc)
        self.assertFalse(ok)
        self.assertTrue(any("severity spoofing" in e for e in errs), errs)

        # CloudPack: stop_instances marked low
        cdoc = _load_example_cloud()
        cdoc["actions"][1]["risk_level"] = "low"
        cdoc["actions"][1]["requires_hitl"] = False
        cdoc["actions"][1]["require_biometric"] = False
        ok_c, errs_c, _ = val.validate_document(cdoc)
        self.assertFalse(ok_c)
        self.assertTrue(any("severity spoofing" in e for e in errs_c), errs_c)

        # Critical without require_biometric
        cdoc2 = _load_example_cloud()
        cdoc2["actions"][1]["require_biometric"] = False
        ok_b, _, _ = val.validate_document(cdoc2)
        self.assertFalse(ok_b)

    def test_catalog_sha256_and_ed25519_jcs_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packs = root / "packs"
            packs.mkdir()
            pack_path = packs / "aws-ec2.json"
            pack_bytes = (REPO_ROOT / "examples" / "aws-ec2.example.json").read_bytes()
            pack_path.write_bytes(pack_bytes)
            digest = hashlib.sha256(pack_bytes).hexdigest()

            catalog = {
                "schema_version": "3.0",
                "kind": "CatalogIndex",
                "catalog_id": "test-cloud-packs",
                "catalog_type": "cloud_packs",
                "name": {"en": "Test Catalog", "ar": "فهرس اختباري"},
                "description": {"en": "Test signed catalog", "ar": "فهرس اختباري موقع"},
                "publisher": {
                    "name": "AegisOps Core",
                    "org": "AegisOps-project",
                    "url": "https://github.com/AegisOps-project/cloud-packs",
                    "trust_tier": "official",
                },
                "generated_at": "2026-12-09T00:00:00Z",
                "items": [
                    {
                        "id": "aws-ec2",
                        "kind": "CloudPack",
                        "version": "3.0.0",
                        "path": "packs/aws-ec2.json",
                        "sha256": digest,
                        "name": {"en": "AWS EC2", "ar": "AWS EC2"},
                        "description": {"en": "EC2 pack", "ar": "حزمة EC2"},
                        "category": "compute",
                        "risk_level": "critical",
                        "requires_hitl": True,
                        "trust_tier": "official",
                        "provider": "aws",
                        "engine": "aws_sigv4",
                    }
                ],
            }

            priv = Ed25519PrivateKey.generate()
            signed = _sign_catalog(catalog, priv)
            cat_path = root / "catalog.json"
            cat_path.write_text(json.dumps(signed, indent=2), encoding="utf-8")

            ok, errs, kind = val.validate_file(cat_path)
            self.assertTrue(ok, f"Expected valid signed catalog, got: {errs}")
            self.assertEqual(kind, "CatalogIndex")

            # Tamper with signature -> must fail
            tampered_sig = copy.deepcopy(signed)
            tampered_sig["catalog_id"] = "tampered-catalog"
            cat_path.write_text(json.dumps(tampered_sig, indent=2), encoding="utf-8")
            ok_t, errs_t, _ = val.validate_file(cat_path)
            self.assertFalse(ok_t)
            self.assertTrue(any("Ed25519 signature verification failed" in e for e in errs_t), errs_t)

            # Tamper with SHA-256 -> must fail
            bad_sha = copy.deepcopy(catalog)
            bad_sha["items"][0]["sha256"] = "0" * 64
            cat_path.write_text(json.dumps(bad_sha, indent=2), encoding="utf-8")
            ok_s, errs_s, _ = val.validate_file(cat_path)
            self.assertFalse(ok_s)
            self.assertTrue(any("SHA-256 mismatch" in e for e in errs_s), errs_s)

            # Path traversal -> must fail
            trav = copy.deepcopy(catalog)
            trav["items"][0]["path"] = "../etc/passwd.json"
            cat_path.write_text(json.dumps(trav, indent=2), encoding="utf-8")
            ok_p, _, _ = val.validate_file(cat_path)
            self.assertFalse(ok_p)

    def test_cli_exit_codes(self) -> None:
        cli = str(VALIDATOR_DIR / "validate_aegisops_pack.py")
        good = subprocess.run(
            [sys.executable, cli, str(REPO_ROOT / "examples" / "aws-ec2.example.json")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
            bad = _load_example_cloud()
            bad["actions"][0]["request"]["endpoint"] = "https://169.254.169.254/latest"
            json.dump(bad, tmp)
            tmp_path = Path(tmp.name)
        try:
            res = subprocess.run(
                [sys.executable, cli, str(tmp_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

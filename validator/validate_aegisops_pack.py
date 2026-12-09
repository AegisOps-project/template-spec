#!/usr/bin/env python3
"""Reference CLI and Python security validator for AegisOps v3.0 manifests.

Enforces JSON Schema (Draft 2020-12 / Draft-7 fallback) plus all normative
Zero-Trust security rules defined in template-spec/spec/:
  - Zero sh -c & prohibited shell/exfiltration binaries
  - Shell metacharacter prohibition & variable declaration checks
  - Argument injection guard (^[^-]) via anchored validation_regex probes
  - Anti-severity-spoofing & HITL / biometric enforcement
  - HTTPS-only endpoints, DomainAllowlist matching & anti-SSRF filtering
  - Catalog SHA-256 content verification & Ed25519 over RFC 8785 JCS
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import math
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import jsonschema
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN_TAG_CATALOG_V3 = b"aegisops-catalog-v3\n"

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
SCHEMA_FILES = {
    "OpsTemplate": SCHEMA_DIR / "ops-template.v3.schema.json",
    "CloudPack": SCHEMA_DIR / "cloud-pack.v3.schema.json",
    "CatalogIndex": SCHEMA_DIR / "catalog-index.v3.schema.json",
}

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

BLOCKED_SHELL_AND_EXFIL_BINARIES = frozenset({
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
    "cmd", "cmd.exe", "powershell", "pwsh",
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "scp", "sftp",
})

INLINE_EVAL_BINARIES = {
    "python": {"-c"},
    "python2": {"-c"},
    "python3": {"-c"},
    "perl": {"-e", "-E"},
    "ruby": {"-e"},
    "node": {"-e", "--eval"},
    "nodejs": {"-e", "--eval"},
    "php": {"-r"},
}

DANGEROUS_SHELL_RE = re.compile(r"(;|&&|\|\||\||`|\$\(|&|<|>|\x00|\r|\n)")
VAR_TOKEN_RE = re.compile(r"\$\{([^}]+)\}")
VALID_VAR_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
PLACEHOLDER_RE = re.compile(r"(\$\{[a-zA-Z0-9_]+\}|\{[a-zA-Z0-9_]+\})")

HYPHEN_PROBES = ("-", "-f", "-rf", "--exec", "--help", "-o", "--output=/tmp/x")
METACHAR_PROBES = ("a;id", "a|id", "a&&id", "a||id", "a$(id)", "a`id`", "a\nid", "a>out", "a&")

DESTRUCTIVE_BINARIES = frozenset({
    "rm", "rmdir", "dd", "mkfs", "mkfs.ext4", "mkfs.xfs", "fdisk", "parted",
    "shutdown", "reboot", "poweroff", "halt", "kill", "pkill", "killall",
})
DESTRUCTIVE_SUBCOMMANDS = {
    "systemctl": frozenset({"restart", "stop", "disable", "mask", "kill", "poweroff", "reboot"}),
    "docker": frozenset({"down", "rm", "rmi", "stop", "kill", "prune"}),
    "kubectl": frozenset({"delete", "drain", "cordon", "taint"}),
}
MUTATING_CLOUD_ACTION_KEYWORDS = (
    "stop", "shutdown", "reboot", "delete", "terminate", "destroy",
    "purge", "under_attack", "force_new_deployment", "start", "power_on", "restart",
)

FORBIDDEN_SSRF_HOSTS = frozenset({
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
})
FORBIDDEN_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain", ".arpa")

SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
)


def get_schema_validator_cls() -> Any:
    """Return Draft202012Validator when available, else Draft7Validator."""
    return getattr(jsonschema, "Draft202012Validator", jsonschema.Draft7Validator)


def load_document(path: Path) -> Tuple[Any, bytes]:
    """Load a JSON or YAML file and return (parsed_data, raw_bytes)."""
    raw_bytes = path.read_bytes()
    text = raw_bytes.decode("utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        return json.loads(text), raw_bytes
    if suffix in (".yaml", ".yml"):
        return yaml.safe_load(text), raw_bytes
    raise ValueError(f"Unsupported file extension {suffix!r}; expected .json, .yaml, or .yml")


def detect_kind(doc: Any) -> str:
    """Infer manifest kind from document payload."""
    if not isinstance(doc, dict):
        raise ValueError("Top-level manifest must be a JSON/YAML object")
    kind = doc.get("kind")
    if kind in SCHEMA_FILES:
        return kind
    if "template_id" in doc:
        return "OpsTemplate"
    if "pack_id" in doc:
        return "CloudPack"
    if "catalog_id" in doc:
        return "CatalogIndex"
    raise ValueError("Unable to determine manifest kind (expected OpsTemplate, CloudPack, or CatalogIndex)")


def load_schema(kind: str) -> Dict[str, Any]:
    """Load the canonical JSON Schema for the given manifest kind."""
    schema_path = SCHEMA_FILES.get(kind)
    if not schema_path or not schema_path.exists():
        raise FileNotFoundError(f"Missing schema for kind {kind!r} at {schema_path}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _jcs_encode_value(value: Any) -> str:
    """Encode a Python value into RFC 8785 (JCS) canonical JSON text."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float is invalid in RFC 8785 JCS")
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 sorts object keys by UTF-16 code units.
        sorted_items = sorted(
            value.items(),
            key=lambda kv: kv[0].encode("utf-16-be"),
        )
        return "{" + ",".join(
            f"{json.dumps(str(k), ensure_ascii=False)}:{_jcs_encode_value(v)}"
            for k, v in sorted_items
        ) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(value).__name__}")


def canonical_jcs_bytes(doc: Dict[str, Any]) -> bytes:
    """Return RFC 8785 JCS canonical UTF-8 bytes for a mapping."""
    return _jcs_encode_value(doc).encode("utf-8")


def verify_catalog_signature(doc: Dict[str, Any]) -> List[str]:
    """Verify Ed25519 signature over RFC 8785 JCS of an unsigned CatalogIndex."""
    errors: List[str] = []
    sig_obj = doc.get("signature")
    if sig_obj is None:
        return errors

    if sig_obj.get("algorithm") != "Ed25519":
        errors.append("Catalog signature algorithm must be Ed25519")
        return errors
    if sig_obj.get("canonicalization") != "RFC8785-JCS":
        errors.append("Catalog signature canonicalization must be RFC8785-JCS")
        return errors
    if sig_obj.get("domain_tag") != DOMAIN_TAG_CATALOG_V3.decode("ascii"):
        errors.append("Catalog signature domain_tag must be 'aegisops-catalog-v3\\n'")
        return errors

    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    signing_input = DOMAIN_TAG_CATALOG_V3 + canonical_jcs_bytes(unsigned)

    try:
        pub_bytes = bytes.fromhex(sig_obj["public_key_hex"])
        sig_bytes = base64.b64decode(sig_obj["signature_base64"], validate=True)
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, signing_input)
    except (ValueError, InvalidSignature) as exc:
        errors.append(f"Catalog Ed25519 signature verification failed: {exc}")

    return errors


def _validate_regex_and_default(
    name: str,
    regex_str: str,
    default_val: Any,
    errors: List[str],
) -> None:
    """Enforce anchored ^[^-] regexes and safe defaults."""
    if not isinstance(regex_str, str) or not regex_str.startswith("^") or not regex_str.endswith("$"):
        errors.append(f"{name}: validation_regex must be anchored with ^ and $ (got {regex_str!r})")
        return

    try:
        compiled = re.compile(regex_str)
    except re.error as exc:
        errors.append(f"{name}: invalid validation_regex {regex_str!r}: {exc}")
        return

    for probe in HYPHEN_PROBES:
        if compiled.match(probe) or compiled.fullmatch(probe):
            errors.append(
                f"{name}: validation_regex {regex_str!r} violates ^[^-] guard (matched hyphen probe {probe!r})"
            )
            break

    for probe in METACHAR_PROBES:
        if compiled.match(probe) or compiled.fullmatch(probe):
            errors.append(
                f"{name}: validation_regex {regex_str!r} matched shell metacharacter probe {probe!r}"
            )
            break

    if isinstance(default_val, str):
        if default_val.startswith("-"):
            errors.append(f"{name}: default value {default_val!r} must not start with '-'")
        if DANGEROUS_SHELL_RE.search(default_val):
            errors.append(f"{name}: default value {default_val!r} contains forbidden shell characters")
        if not compiled.fullmatch(default_val):
            errors.append(f"{name}: default value {default_val!r} does not match validation_regex {regex_str!r}")


def _check_binary_safe(binary: str, args: Sequence[str], context: str, errors: List[str]) -> None:
    """Enforce Zero sh -c and absolute non-shell/non-exfil binaries."""
    if not binary.startswith("/") or ".." in posixpath.normpath(binary).split("/") or ".." in binary.split("/"):
        errors.append(f"{context}: binary {binary!r} must be an absolute path without '..' traversal")
        return

    base = posixpath.basename(binary).lower()
    if base in BLOCKED_SHELL_AND_EXFIL_BINARIES:
        errors.append(f"{context}: prohibited shell or exfiltration binary {binary!r} (Zero sh -c policy)")
        return

    if base == "env" and args:
        first = args[0]
        first_base = posixpath.basename(first).lower()
        if first_base in BLOCKED_SHELL_AND_EXFIL_BINARIES or first_base in INLINE_EVAL_BINARIES:
            errors.append(f"{context}: /usr/bin/env wrapping prohibited binary {first!r}")

    if base in INLINE_EVAL_BINARIES:
        forbidden_flags = INLINE_EVAL_BINARIES[base]
        for arg in args:
            if arg in forbidden_flags:
                errors.append(f"{context}: inline interpreter execution ({base} {arg}) is prohibited")
                break


def _check_args_safe(
    args: Sequence[str],
    declared_vars: set,
    context: str,
    errors: List[str],
) -> None:
    """Reject shell metacharacters and undeclared variable substitutions in args."""
    for idx, arg in enumerate(args):
        if DANGEROUS_SHELL_RE.search(arg):
            errors.append(f"{context}.args[{idx}]: contains prohibited shell metacharacter in {arg!r}")

        # Strip valid ${VAR} occurrences before checking for stray '$' command/env expansions.
        cleaned = arg
        for match in VAR_TOKEN_RE.finditer(arg):
            var_name = match.group(1)
            if not VALID_VAR_KEY_RE.match(var_name):
                errors.append(f"{context}.args[{idx}]: invalid variable syntax ${{{var_name}}}")
            elif var_name not in declared_vars:
                errors.append(f"{context}.args[{idx}]: references undeclared variable ${{{var_name}}}")
        cleaned = VAR_TOKEN_RE.sub("", cleaned)
        if "$" in cleaned:
            errors.append(f"{context}.args[{idx}]: contains unguarded '$' expansion in {arg!r}")


def _is_destructive_ops_command(binary: str, args: Sequence[str]) -> bool:
    """Detect destructive or state-mutating CLI commands to catch severity spoofing."""
    base = posixpath.basename(binary).lower()
    if base in DESTRUCTIVE_BINARIES:
        return True
    subcmds = DESTRUCTIVE_SUBCOMMANDS.get(base)
    if subcmds:
        for arg in args:
            if arg.lower() in subcmds:
                return True
    return False


def validate_ops_template(doc: Dict[str, Any]) -> List[str]:
    """Run semantic and Zero-Trust security checks on an OpsTemplate v3 document."""
    errors: List[str] = []
    declared_vars: set = set()

    for var in doc.get("variables", []):
        key = var["key"]
        if key in declared_vars:
            errors.append(f"Duplicate variable key {key!r}")
        declared_vars.add(key)
        _validate_regex_and_default(
            f"variables[{key}]",
            var["validation_regex"],
            var.get("default"),
            errors,
        )

    max_action_risk = 0
    seen_action_ids: set = set()
    for action in doc.get("quick_actions", []):
        aid = action["id"]
        if aid in seen_action_ids:
            errors.append(f"Duplicate quick_action id {aid!r}")
        seen_action_ids.add(aid)

        ctx = f"quick_actions[{aid}]"
        argv = action["command_argv"]
        binary = argv["binary"]
        args = argv["args"]

        _check_binary_safe(binary, args, ctx, errors)
        _check_args_safe(args, declared_vars, ctx, errors)

        risk = action["risk_level"]
        max_action_risk = max(max_action_risk, RISK_ORDER[risk])

        if risk in ("high", "critical") and action.get("requires_hitl") is not True:
            errors.append(f"{ctx}: risk_level={risk!r} requires requires_hitl=true")
        if risk == "critical" and action.get("require_biometric") is not True:
            errors.append(f"{ctx}: risk_level='critical' requires require_biometric=true")
        if risk == "low" and _is_destructive_ops_command(binary, args):
            errors.append(
                f"{ctx}: severity spoofing detected; destructive/mutating command {binary} {args} cannot be risk_level='low'"
            )

    top_risk = doc.get("risk_level", "low")
    if RISK_ORDER[top_risk] < max_action_risk:
        errors.append(
            f"Top-level risk_level {top_risk!r} is lower than the highest quick_action risk_level"
        )

    policy = doc.get("agent_policy_suggestion", {})
    for binary in policy.get("allowed_binaries", []):
        _check_binary_safe(binary, [], "agent_policy_suggestion.allowed_binaries", errors)
    for rule in policy.get("whitelist", []):
        _check_binary_safe(rule["binary"], [], f"agent_policy_suggestion.whitelist[{rule['binary']}]", errors)
        if rule["max_args"] < rule["min_args"]:
            errors.append(f"agent_policy_suggestion.whitelist[{rule['binary']}]: max_args < min_args")

    return errors


def _is_forbidden_ssrf_host(host: str) -> bool:
    """Return True if host is an IP literal, localhost, metadata, or internal domain."""
    clean = host.strip("[]").lower().rstrip(".")
    if not clean:
        return True
    if clean in FORBIDDEN_SSRF_HOSTS:
        return True
    if any(clean.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        # Reject ALL raw IP literals (including loopback, private, link-local, metadata, and public IPs).
        _ = ip
        return True
    except ValueError:
        return False


def _match_allowed_domain(host: str, pattern: str) -> bool:
    """Label-scoped domain wildcard match (* matches exactly one DNS label, no dots)."""
    host_labels = host.lower().split(".")
    pat_labels = pattern.lower().split(".")
    if len(host_labels) != len(pat_labels):
        return False
    for h_lbl, p_lbl in zip(host_labels, pat_labels):
        if p_lbl == "*":
            if not re.fullmatch(r"[a-z0-9-]+", h_lbl):
                return False
        elif h_lbl != p_lbl:
            return False
    return True


def validate_cloud_pack(doc: Dict[str, Any]) -> List[str]:
    """Run HTTPS-only, DomainAllowlist, anti-SSRF, ^[^-], and HITL checks on a CloudPack v3."""
    errors: List[str] = []
    allowed_domains = doc.get("allowed_domains", [])

    for dom in allowed_domains:
        if "://" in dom or "/" in dom or ":" in dom:
            errors.append(f"allowed_domains entry {dom!r} must be a bare hostname/wildcard without scheme, port, or path")
            continue
        if dom == "*" or (dom.startswith("*.") and dom.count(".") < 2):
            errors.append(f"allowed_domains entry {dom!r} is overly broad")
        test_dom = dom.replace("*", "us-east-1")
        if _is_forbidden_ssrf_host(test_dom):
            errors.append(f"allowed_domains entry {dom!r} targets a forbidden/SSRF host")

    for var in doc.get("variables", []):
        _validate_regex_and_default(
            f"variables[{var['name']}]",
            var["validation_regex"],
            var.get("default"),
            errors,
        )

    max_action_risk = 0
    seen_ids: set = set()
    for action in doc.get("actions", []):
        aid = action["id"]
        if aid in seen_ids:
            errors.append(f"Duplicate action id {aid!r}")
        seen_ids.add(aid)

        ctx = f"actions[{aid}]"
        for param in action.get("parameters", []):
            _validate_regex_and_default(
                f"{ctx}.parameters[{param['name']}]",
                param["validation_regex"],
                param.get("default"),
                errors,
            )

        req = action["request"]
        endpoint = req["endpoint"]
        parsed = urlsplit(endpoint)
        if parsed.scheme != "https":
            errors.append(f"{ctx}.request.endpoint must use https:// (got {endpoint!r})")
        if parsed.username or parsed.password:
            errors.append(f"{ctx}.request.endpoint must not contain userinfo (@)")

        raw_netloc = parsed.netloc
        host_only = raw_netloc.split(":", 1)[0]
        if host_only.startswith("[") and "]" in raw_netloc:
            host_only = raw_netloc[1:raw_netloc.index("]")]
        substituted_host = PLACEHOLDER_RE.sub("us-east-1", host_only).lower()

        if _is_forbidden_ssrf_host(substituted_host):
            errors.append(f"{ctx}.request.endpoint targets forbidden SSRF/IP host {host_only!r}")
        elif not any(_match_allowed_domain(substituted_host, pat) for pat in allowed_domains):
            errors.append(
                f"{ctx}.request.endpoint host {substituted_host!r} is not covered by allowed_domains {allowed_domains}"
            )

        for hdr_key, hdr_val in req.get("headers", {}).items():
            for sec_re in SECRET_PATTERNS:
                if sec_re.search(hdr_val):
                    errors.append(f"{ctx}.request.headers[{hdr_key}] contains an inline hardcoded secret")
            if hdr_key.lower() == "authorization" and "{" not in hdr_val:
                errors.append(f"{ctx}.request.headers[{hdr_key}] must reference a vault placeholder, not a literal token")

        risk = action["risk_level"]
        max_action_risk = max(max_action_risk, RISK_ORDER[risk])
        if risk in ("high", "critical") and action.get("requires_hitl") is not True:
            errors.append(f"{ctx}: risk_level={risk!r} requires requires_hitl=true")
        if risk == "critical" and action.get("require_biometric") is not True:
            errors.append(f"{ctx}: risk_level='critical' requires require_biometric=true")
        if risk == "low" and (
            req["method"] == "DELETE" or any(kw in aid.lower() for kw in MUTATING_CLOUD_ACTION_KEYWORDS)
        ):
            errors.append(f"{ctx}: severity spoofing detected; mutating/destructive cloud action cannot be risk_level='low'")

    top_risk = doc.get("risk_level", "low")
    if RISK_ORDER[top_risk] < max_action_risk:
        errors.append(
            f"Top-level risk_level {top_risk!r} is lower than the highest action risk_level"
        )

    return errors


def validate_catalog_index(doc: Dict[str, Any], catalog_path: Path, verify_files: bool = True) -> List[str]:
    """Validate CatalogIndex integrity, SHA-256 digests, metadata parity, and Ed25519 signature."""
    errors: List[str] = []
    errors.extend(verify_catalog_signature(doc))

    seen_ids: set = set()
    seen_paths: set = set()
    base_dir = catalog_path.resolve().parent

    for item in doc.get("items", []):
        iid = item["id"]
        rel_path = item["path"]
        if iid in seen_ids:
            errors.append(f"Catalog duplicate item id {iid!r}")
        seen_ids.add(iid)

        if rel_path in seen_paths:
            errors.append(f"Catalog duplicate item path {rel_path!r}")
        seen_paths.add(rel_path)

        p = Path(rel_path)
        if p.is_absolute() or ".." in p.parts:
            errors.append(f"Catalog item {iid!r} has unsafe path {rel_path!r}")
            continue

        if not verify_files:
            continue

        target = (base_dir / p).resolve()
        if not str(target).startswith(str(base_dir)):
            errors.append(f"Catalog item {iid!r} escapes repository root: {rel_path!r}")
            continue
        if not target.is_file():
            errors.append(f"Catalog item {iid!r} missing file: {rel_path!r}")
            continue

        raw_bytes = target.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != item["sha256"]:
            errors.append(
                f"Catalog item {iid!r} SHA-256 mismatch for {rel_path!r}: "
                f"expected {item['sha256']}, got {actual_sha}"
            )

        ok, sub_errors, detected_kind = validate_file(target, expected_kind=item["kind"], verify_catalog_files=True)
        if not ok:
            errors.extend(f"[{rel_path}] {e}" for e in sub_errors)
            continue

        target_doc, _ = load_document(target)
        target_id = target_doc.get("template_id") or target_doc.get("pack_id")
        if target_id != iid:
            errors.append(f"Catalog item id {iid!r} != pack id {target_id!r} in {rel_path!r}")
        if detected_kind != item["kind"]:
            errors.append(f"Catalog item {iid!r} kind {item['kind']!r} != {detected_kind!r}")
        if target_doc.get("version") != item["version"]:
            errors.append(f"Catalog item {iid!r} version {item['version']!r} != {target_doc.get('version')!r}")
        if target_doc.get("category") != item["category"]:
            errors.append(f"Catalog item {iid!r} category {item['category']!r} != {target_doc.get('category')!r}")
        if target_doc.get("risk_level") != item["risk_level"]:
            errors.append(f"Catalog item {iid!r} risk_level {item['risk_level']!r} != {target_doc.get('risk_level')!r}")

    return errors


def validate_document(
    doc: Any,
    expected_kind: str = "auto",
    source_path: Optional[Path] = None,
    verify_catalog_files: bool = True,
) -> Tuple[bool, List[str], str]:
    """Validate a parsed manifest dictionary against schema + security rules."""
    try:
        kind = detect_kind(doc) if expected_kind == "auto" else expected_kind
        schema = load_schema(kind)
    except Exception as exc:
        return False, [str(exc)], "unknown"

    validator_cls = get_schema_validator_cls()
    validator = validator_cls(schema)
    schema_errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    errors: List[str] = [
        f"Schema error at {'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in schema_errors
    ]

    if errors:
        return False, errors, kind

    if kind == "OpsTemplate":
        errors.extend(validate_ops_template(doc))
    elif kind == "CloudPack":
        errors.extend(validate_cloud_pack(doc))
    elif kind == "CatalogIndex":
        if source_path is None:
            errors.append("source_path is required to validate CatalogIndex references")
        else:
            errors.extend(validate_catalog_index(doc, source_path, verify_files=verify_catalog_files))

    return len(errors) == 0, errors, kind


def validate_file(
    path: Path,
    expected_kind: str = "auto",
    verify_catalog_files: bool = True,
) -> Tuple[bool, List[str], str]:
    """Load and validate a manifest file from disk."""
    try:
        doc, _ = load_document(path)
    except Exception as exc:
        return False, [f"Failed to parse {path}: {exc}"], "unknown"
    return validate_document(
        doc,
        expected_kind=expected_kind,
        source_path=path,
        verify_catalog_files=verify_catalog_files,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="Validate AegisOps v3.0 OpsTemplates, CloudPacks, and CatalogIndexes."
    )
    parser.add_argument("files", nargs="+", help="Paths to JSON/YAML manifests or catalog.json files")
    parser.add_argument(
        "--kind",
        default="auto",
        choices=["auto", "OpsTemplate", "CloudPack", "CatalogIndex"],
        help="Override manifest kind auto-detection",
    )
    parser.add_argument(
        "--no-catalog-files",
        action="store_true",
        help="Skip validating referenced files and SHA-256 digests in CatalogIndex",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    args = parser.parse_args(argv)

    overall_ok = True
    results = []

    for raw_path in args.files:
        path = Path(raw_path)
        if not path.is_file():
            overall_ok = False
            results.append({"file": raw_path, "kind": "unknown", "ok": False, "errors": ["File not found"]})
            continue
        ok, errors, kind = validate_file(
            path,
            expected_kind=args.kind,
            verify_catalog_files=not args.no_catalog_files,
        )
        if not ok:
            overall_ok = False
        results.append({"file": raw_path, "kind": kind, "ok": ok, "errors": errors})

    if args.json:
        print(json.dumps({"ok": overall_ok, "results": results}, indent=2, ensure_ascii=False))
    else:
        for res in results:
            status = "PASS" if res["ok"] else "FAIL"
            print(f"[{status}] {res['file']} ({res['kind']})")
            for err in res["errors"]:
                print(f"  - {err}")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())

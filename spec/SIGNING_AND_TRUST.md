# AegisOps Cryptographic Signing & Trust Specification (`SIGNING_AND_TRUST`)

- **Document ID**: `AEGIS-SPEC-003`
- **Version**: `3.0.0`
- **Status**: Normative Standard

---

## 1. Cryptographic Primitives Overview

AegisOps v3 catalogs rely on two independent cryptographic integrity layers:

1. **Pack Integrity (`SHA-256`)**: Every individual `OpsTemplate` or `CloudPack` listed in `catalog.json` is pinned to the lowercase hexadecimal `SHA-256` digest of its exact raw file bytes.
2. **Catalog Authenticity (`Ed25519` over `RFC 8785 JCS`)**: Every official or verified-organization `CatalogIndex` carries an `Ed25519` signature computed over the `RFC 8785` JSON Canonicalization Scheme (JCS) representation of the unsigned catalog, prefixed with a strict domain separation tag.

---

## 2. Pack Fingerprint Specification (`SHA-256`)

1. The digest MUST be computed over the **raw UTF-8 file bytes** of the referenced `OpsTemplate` YAML/JSON or `CloudPack` JSON file—not a parsed or re-serialized AST.
2. The digest MUST be encoded as 64 lowercase hexadecimal characters (`^[a-f0-9]{64}$`).
3. **Verify-Before-Parse Rule**: Clients downloading a pack from a remote registry **MUST** download the raw bytes, compute `SHA-256`, and confirm an exact constant-time match against `CatalogItem.sha256` **before** passing bytes to any YAML/JSON parser or validator.
4. Any mismatch MUST immediately abort installation and mark the catalog source tainted.

---

## 3. Catalog Signature Specification (`Ed25519` + `RFC 8785 JCS`)

### 3.1 Domain Separation Tag

To guarantee cross-protocol signature isolation (preventing signature confusion with AegisOps HITL command approvals which use `aegisops-hitl-v1\n`), catalog signatures MUST use the exact 20-byte ASCII domain separation prefix:

```text
aegisops-catalog-v3\n
```

Hexadecimal representation of the prefix:

```text
61656769736f70732d636174616c6f672d76330a
```

### 3.2 Signing Input Construction

Given a `CatalogIndex` JSON object `C`:

1. Construct `C_unsigned` by cloning `C` and removing the top-level `"signature"` key if present.
2. Canonicalize `C_unsigned` according to **RFC 8785 (JSON Canonicalization Scheme - JCS)**:
   - Object keys sorted lexicographically by UTF-16 code units.
   - No insignificant whitespace (`separators=(",", ":")`).
   - UTF-8 encoding without BOM, escaping control characters and preserving standard JSON string escaping.
   - Numbers serialized in shortest deterministic IEEE-754 representation.
3. Prepend the domain tag:

```text
signing_input = b"aegisops-catalog-v3\n" + jcs_bytes(C_unsigned)
```

4. Compute `sig = Ed25519.Sign(private_key, signing_input)` (64 raw bytes).
5. Encode `sig` using standard Base64 (`signature_base64`) and populate `signature`:

```json
"signature": {
  "algorithm": "Ed25519",
  "canonicalization": "RFC8785-JCS",
  "domain_tag": "aegisops-catalog-v3\n",
  "key_id": "aegisops-catalog-2026-01",
  "public_key_hex": "<64 lowercase hex chars (32 bytes)>",
  "signature_base64": "<88-char standard base64 (64 bytes)>"
}
```

### 3.3 Verification Procedure

A verifier MUST:

1. Confirm `signature.algorithm == "Ed25519"`, `signature.canonicalization == "RFC8785-JCS"`, and `signature.domain_tag == "aegisops-catalog-v3\n"`.
2. Verify `signature.public_key_hex` is pinned in the client's trusted keyring for the declared `publisher.trust_tier` (`official` or `verified_org`). Self-asserted public keys NOT present in the client's pinned/verified keyring MUST NOT elevate `trust_tier` above `untrusted_custom`.
3. Recompute `signing_input = b"aegisops-catalog-v3\n" + jcs_bytes(C_unsigned)`.
4. Verify `Ed25519.Verify(pub_key, signing_input, base64_decode(signature_base64))`. Reject immediately on failure.

---

## 4. Trust Tiers & Client Policy

| `trust_tier` | Signature Requirement | Key Pinning | Client UX & Execution Rules |
| :--- | :--- | :--- | :--- |
| `official` | **MUST** carry valid `Ed25519` signature in production store | Shipped inside AegisOps client binary (`AegisOps Root/Release Keyring`) | Trusted badge; AI risk check runs silently; `low` actions may execute directly |
| `verified_org` | **MUST** carry valid `Ed25519` signature | Pinned by organization domain / verified registry manifest | Verified badge; AI risk check runs before import; HITL honored |
| `untrusted_custom` | Optional (may be unsigned) | None | Explicit high-visibility warning; **MUST** pass AI Risk Analyzer (`SAFE` or `REVIEW_REQUIRED`); all mutations default to `requires_hitl: true` |

---

## 5. Key Lifecycle, Rotation & Revocation

1. **Key Separation**: The offline **Root Key** MUST be stored in hardware/cold custody and used solely to endorse/publish Release Signing Keys (`key_id`). Daily CI/CD catalog releases MUST use a dedicated Release Signing Key.
2. **Rotation Cadence**: Release Signing Keys SHOULD rotate every **180 days** (maximum 365 days).
3. **Overlap Window**: During rotation, the client keyring MUST retain both the outgoing `key_id` and incoming `key_id` for a minimum **30-day** overlap window.
4. **Emergency Revocation**: If a Release Signing Key is compromised, the `key_id` is added to the client's revoked key list (`revoked_key_ids`) distributed via expedited app update and signed root metadata, immediately downgrading any catalog signed by the revoked `key_id` to untrusted/rejected.

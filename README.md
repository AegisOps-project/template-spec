# AegisOps Template & CloudPack Specification (`v3.0`)

**Canonical RFC-2119 Standard, JSON Schemas (Draft 2020-12), Cryptographic Trust Model, and Zero-Trust Security Validator for AegisOps Operations Templates and Declarative Cloud Packs.**

---

## Executive Overview

AegisOps separates infrastructure automation from arbitrary code execution through two declarative, cryptographically verifiable manifest formats:

1. **`OpsTemplate v3` (`kind: "OpsTemplate"`)** — Host-level operational runbooks and AI coding-agent policy profiles built on structured `execve`-style `command_argv` (`binary` + `args[]`), strict `^[^-]` parameter guards, alert thresholds, and biometric Human-in-the-Loop (HITL) approvals.
2. **`CloudPack v3` (`kind: "CloudPack"`)** — Declarative HTTP API provider packs (`aws_sigv4` and `bearer_rest`) bound to `HTTPS-only` endpoints, explicit `DomainAllowlist` rules, anti-SSRF protections, and vault-only credential injection.
3. **`CatalogIndex v3` (`kind: "CatalogIndex"`)** — Multi-source store registry index binding every pack to a lowercase `SHA-256` content fingerprint and optional `Ed25519` signature over `RFC 8785 JCS` canonical JSON with the domain separation tag `aegisops-catalog-v3\n`.

## Architecture

```mermaid
flowchart LR
    A["OpsTemplate v3 / CloudPack v3"] --> B["Schema & Security Validator"]
    B --> C["AI Pre-Install Risk Analyzer"]
    C --> D["CatalogIndex v3 (SHA-256)"]
    D --> E["Ed25519 + RFC 8785 JCS Signer"]
    E --> F["AegisOps Client Verification & HITL"]
```

## Repository Layout

| Artifact | Purpose | Normative Status |
| :--- | :--- | :--- |
| [spec/SCHEMA_V3_SPEC.md](spec/SCHEMA_V3_SPEC.md) | RFC-2119 data model & validation contract for v3 manifests | Normative |
| [spec/SECURITY_GUIDELINES.md](spec/SECURITY_GUIDELINES.md) | Threat model, Zero `sh -c`, `^[^-]` guard, anti-SSRF, HITL tiers | Normative |
| [spec/SIGNING_AND_TRUST.md](spec/SIGNING_AND_TRUST.md) | `Ed25519` + `RFC 8785 JCS`, `SHA-256`, trust tiers, key rotation | Normative |
| [spec/AI_RISK_ANALYSIS_CONTRACT.md](spec/AI_RISK_ANALYSIS_CONTRACT.md) | Pre-install AI scanner, `<untrusted_template_payload>` containment | Normative |
| [spec/AUTHORING_GUIDE.md](spec/AUTHORING_GUIDE.md) | Step-by-step authoring guide, SemVer, AR/EN localization, PR checklist | Informative |
| [schemas/ops-template.v3.schema.json](schemas/ops-template.v3.schema.json) | JSON Schema Draft 2020-12 for `OpsTemplate v3` | Normative |
| [schemas/cloud-pack.v3.schema.json](schemas/cloud-pack.v3.schema.json) | JSON Schema Draft 2020-12 for `CloudPack v3` | Normative |
| [schemas/catalog-index.v3.schema.json](schemas/catalog-index.v3.schema.json) | JSON Schema Draft 2020-12 for `CatalogIndex v3` | Normative |
| [validator/validate_aegisops_pack.py](validator/validate_aegisops_pack.py) | Reference CLI & Python security validator | Reference |
| [validator/test_validator.py](validator/test_validator.py) | Comprehensive `unittest` suite (valid + adversarial payloads) | Reference |
| [examples/aws-ec2.example.json](examples/aws-ec2.example.json) | Canonical `CloudPack v3` example | Example |
| [examples/linux-systemd.example.yaml](examples/linux-systemd.example.yaml) | Canonical `OpsTemplate v3` example | Example |

## Quickstart

### Prerequisites

- Python 3.9+
- `pyyaml`, `jsonschema`, `cryptography`

```bash
python3 -m pip install pyyaml jsonschema cryptography
```

### Validate Manifests & Catalogs

```bash
# Validate canonical examples
python3 validator/validate_aegisops_pack.py \
  examples/aws-ec2.example.json \
  examples/linux-systemd.example.yaml

# Run full adversarial & compliance test suite
python3 -m unittest discover -s validator -v
```

### Validate External Registry Repositories

```bash
cd ../templates && python3 ../template-spec/validator/validate_aegisops_pack.py catalog.json packs/*.yaml
cd ../cloud-packs && python3 ../template-spec/validator/validate_aegisops_pack.py catalog.json packs/*.json
```

## Governance & Versioning

- **Specification Versioning**: Follows Semantic Versioning (`MAJOR.MINOR.PATCH`). Breaking schema or cryptographic changes increment `schema_version` (`"3.0"` to `"4.0"`).
- **RFC Process**: Normative changes require a pull request updating the affected `spec/*.md`, corresponding `schemas/*.json`, reference `validator/`, and regression tests in `validator/test_validator.py`.
- **Security Disclosures**: Never open public issues for bypasses in `Zero sh -c`, argument injection, SSRF filters, or signature verification. Coordinate privately with AegisOps Core Security.

---

<div dir="rtl" lang="ar">

## الملخص التنفيذي باللغة العربية

يمثّل مستودع `template-spec` المواصفة القياسية المرجعية (الإصدار `3.0`) لمنظومة **AegisOps** وفق منهجية **Zero-Trust** ومعايير **RFC-2119**، ويغطي ثلاثة عقود أساسية:

| المكوّن | الدور الهندسي والأمني |
| :--- | :--- |
| **قوالب العمليات (`OpsTemplate v3`)** | تعريف إجراءات الخوادم عبر بنية `command_argv` الصارمة (`Zero sh -c`)، وفحوصات `^[^-]` لمنع حقن الأعلام، وسياسات الوكلاء الذكيين، والموافقات البيومترية `HITL`. |
| **حزم السحابة التصريحية (`CloudPack v3`)** | تعريف تكاملات السحابة (`AWS SigV4` و`Bearer REST`) عبر بروتوكول `HTTPS` حصرياً مع قائمة `DomainAllowlist` ومنع هجمات `SSRF` دون كتابة شيفرة برمجية. |
| **فهرس المتاجر الموثّق (`CatalogIndex v3`)** | ربط جميع القوالب والحزم ببصمات `SHA-256` وتوقيعات `Ed25519` فوق JSON قانوني بصيغة `RFC 8785 JCS` مع وسم النطاق `aegisops-catalog-v3\n`. |

- **سير عمل التحقق**: تأليف القالب ← التحقق من المخطط والقواعد الأمنية (`validate_aegisops_pack.py`) ← الفحص الذكي للمخاطر (`AI Risk Analyzer`) ← التوقيع والاعتماد ← التثبيت الآمن على العميل.

</div>

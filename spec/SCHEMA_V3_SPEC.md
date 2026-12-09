# AegisOps Schema v3.0 Normative Specification (`SCHEMA_V3_SPEC`)

- **Document ID**: `AEGIS-SPEC-001`
- **Version**: `3.0.0`
- **Status**: Normative Standard
- **Canonical Schemas**:
  - [`schemas/ops-template.v3.schema.json`](../schemas/ops-template.v3.schema.json)
  - [`schemas/cloud-pack.v3.schema.json`](../schemas/cloud-pack.v3.schema.json)
  - [`schemas/catalog-index.v3.schema.json`](../schemas/catalog-index.v3.schema.json)

---

## 1. Terminology & RFC-2119 Conformance

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in [RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119).

An implementation is conformant only if it satisfies **all** `MUST` / `REQUIRED` / `SHALL` requirements in this specification, [`SECURITY_GUIDELINES.md`](SECURITY_GUIDELINES.md), and [`SIGNING_AND_TRUST.md`](SIGNING_AND_TRUST.md), and rejects any document failing JSON Schema Draft 2020-12 validation or semantic security checks.

---

## 2. Shared Primitive Types

### 2.1 `LocalizedString`

All user-facing titles, labels, and descriptions in v3 manifests MUST use the `LocalizedString` object:

```json
{
  "en": "Linux Systemd Base",
  "ar": "إدارة خدمات Linux الأساسية"
}
```

- `en` (`string`, `minLength: 1`): REQUIRED English string.
- `ar` (`string`, `minLength: 1`): REQUIRED Arabic string.
- Additional properties MUST NOT be present unless explicitly extended in a future minor schema version.

### 2.2 `SemVer`

All `version` fields MUST adhere to Semantic Versioning 2.0.0:

```regex
^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$
```

### 2.3 `RiskLevel`

Every action, template, cloud pack, and catalog entry MUST classify its operational blast radius using one of four normative values:

| `risk_level` | Blast Radius | HITL Requirement | Biometric Requirement |
| :--- | :--- | :--- | :--- |
| `low` | Read-only inspection, telemetry, listing | `requires_hitl` MAY be `false` | Optional |
| `medium` | Reversible state change, graceful reload, power-on | `requires_hitl` SHOULD be `true` | Optional (`true` recommended) |
| `high` | Service disruption, reboot, cache purge, force redeploy | `requires_hitl` **MUST** be `true` | Recommended (`true` for production) |
| `critical` | Stop/shutdown, stack teardown, security posture toggle | `requires_hitl` **MUST** be `true` | `require_biometric` **MUST** be `true` |

> **v2.0 Migration Note**: Legacy v2.0 templates used `risk_level: "safe"`. In v3.0, `"safe"` is deprecated and MUST be migrated to `"low"`.

### 2.4 `TrustTier`

| `trust_tier` | Definition | Verification Rule |
| :--- | :--- | :--- |
| `official` | Published by `AegisOps-project` official repositories | Signed by official root/release `Ed25519` key |
| `verified_org` | Published by an audited partner organization | Signed by a registered organization `Ed25519` key |
| `untrusted_custom` | Community, local, or unsigned third-party manifest | Mandatory AI risk scan + explicit user warning banner |

---

## 3. `OpsTemplate v3` (`kind: "OpsTemplate"`)

An `OpsTemplate` defines host-side diagnostics, remediations, alert rules, and agent execution policy recommendations. Manifests MAY be authored in YAML 1.2 or JSON; YAML MUST deserialize cleanly into JSON-compatible types (no YAML aliases/anchors that introduce cycles, no custom YAML tags).

### 3.1 Top-Level Fields

| Field | Type | Required | Constraints |
| :--- | :--- | :--- | :--- |
| `schema_version` | `string` | MUST | MUST equal `"3.0"` |
| `kind` | `string` | MUST | MUST equal `"OpsTemplate"` |
| `template_id` | `string` | MUST | `^tpl-[a-z0-9][a-z0-9-]{2,60}$` |
| `version` | `SemVer` | MUST | Valid SemVer 2.0.0 |
| `name` | `LocalizedString` | MUST | `{en, ar}` |
| `description` | `LocalizedString` | MUST | `{en, ar}` |
| `author` | `string` | MUST | Non-empty publisher/maintainer name |
| `license` | `string` | SHOULD | SPDX identifier (e.g. `Apache-2.0`) |
| `category` | `string` | MUST | Enum: `linux`, `database`, `containers`, `kubernetes`, `ai_agents`, `networking`, `security`, `observability` |
| `risk_level` | `RiskLevel` | MUST | Overall template risk (`>= max(quick_actions[].risk_level)`) |
| `tags` | `string[]` | OPTIONAL | Lowercase kebab/snake tags |
| `default_read_only` | `boolean` | OPTIONAL | Defaults to `false` |
| `mcp_settings` | `object` | OPTIONAL | MCP Unix socket, timeouts, rate limits, Ed25519 requirement |
| `variables` | `Variable[]` | MUST | Parameter declarations (MAY be `[]` if no variables are used) |
| `quick_actions` | `QuickAction[]` | MUST | `minItems: 1`; ordered list of host commands |
| `agent_policy_suggestion` | `AgentPolicy` | MUST | Whitelist/blacklist execution policy recommendation |
| `alert_rules` | `AlertRule[]` | OPTIONAL | Metric alerting thresholds |
| `compatibility` | `object` | OPTIONAL | Supported OS/agent versions |
| `metadata` | `object` | OPTIONAL | Non-executable metadata (homepage, docs URL) |

### 3.2 `Variable` Object & Interpolation

Each item in `variables` MUST contain:

- `key`: `^[A-Z][A-Z0-9_]{1,63}$`
- `label`: `LocalizedString`
- `placeholder`: `string` (OPTIONAL)
- `default`: `string` (OPTIONAL; if present, MUST match `validation_regex` and MUST NOT begin with `-`)
- `required`: `boolean` (MUST)
- `validation_regex`: `string` (MUST; anchored `^...$`, MUST enforce `^[^-]` and reject shell metacharacters)

Every `${VAR_NAME}` token appearing in any `quick_actions[].command_argv.args` or `agent_policy_suggestion` path/unit MUST reference a declared `key` in `variables`. Undeclared `${...}` references MUST fail validation.

### 3.3 `QuickAction` & `command_argv`

Each `quick_actions[]` entry MUST contain:

- `id`: `^[a-z][a-z0-9_-]{1,63}$`
- `label`: `LocalizedString`
- `description`: `LocalizedString` (OPTIONAL)
- `icon`: `^[a-z][a-z0-9_-]{1,40}$`
- `command_argv`:
  - `binary`: `string`, MUST be an absolute POSIX path `^/[a-zA-Z0-9_./-]+$` and MUST NOT be a shell or banned exfiltration binary.
  - `args`: `string[]`, each element passed directly as an `argv` element via `execve` without shell expansion.
- `risk_level`: `RiskLevel`
- `requires_hitl`: `boolean` (MUST be `true` when `risk_level` is `high` or `critical`)
- `require_biometric`: `boolean` (MUST be `true` when `risk_level` is `critical`)
- `ai_analyzable`: `boolean` (OPTIONAL)
- `timeout_seconds`: `integer` (`1..300`, OPTIONAL)

### 3.4 `agent_policy_suggestion`

- `execution_tier`: `"monitor_only"` or `"controlled"`
- `mode`: `"whitelist"` or `"blacklist"` (`"whitelist"` STRONGLY RECOMMENDED)
- `allowed_binaries`: `string[]` of absolute paths (none may be shells or banned binaries)
- `allowed_systemd_units`: `string[]` (OPTIONAL)
- `allowed_paths`: `string[]` (OPTIONAL)
- `whitelist`: `WhitelistRule[]` (OPTIONAL, aligned with AegisOps Agent `policy.yaml v2.0`):
  - `binary`: absolute path
  - `min_args`: integer `>= 0`
  - `max_args`: integer `>= min_args`
  - `allow_leading_hyphen_args`: literal flags matching `^--?[a-zA-Z0-9][a-zA-Z0-9-]*$`
  - `arg_rules`: `[{ index: int | "N.." | "N..M", regex: string, forbid_unexpected_flags?: boolean }]`

---

## 4. `CloudPack v3` (`kind: "CloudPack"`)

A `CloudPack` is a purely declarative HTTP API definition for interacting with cloud providers without embedding scripts, SDK binaries, or credentials.

### 4.1 Top-Level Fields

| Field | Type | Required | Constraints |
| :--- | :--- | :--- | :--- |
| `schema_version` | `string` | MUST | MUST equal `"3.0"` |
| `kind` | `string` | MUST | MUST equal `"CloudPack"` |
| `pack_id` | `string` | MUST | `^[a-z][a-z0-9-]{2,60}$` (e.g., `aws-ec2`, `hetzner-cloud`) |
| `version` | `SemVer` | MUST | Valid SemVer 2.0.0 |
| `provider` | `string` | MUST | Lowercase provider slug (e.g., `aws`, `hetzner`, `digitalocean`, `cloudflare`) |
| `service` | `string` | MUST | Lowercase service slug (e.g., `ec2`, `s3`, `ecs`, `monitoring`, `cloud`, `droplets`, `zones`) |
| `engine` | `string` | MUST | Enum: `"aws_sigv4"`, `"bearer_rest"` |
| `name` | `LocalizedString` | MUST | `{en, ar}` |
| `description` | `LocalizedString` | MUST | `{en, ar}` |
| `author` | `string` | MUST | Non-empty author/org |
| `license` | `string` | SHOULD | SPDX identifier |
| `category` | `string` | MUST | Enum: `compute`, `storage`, `containers`, `observability`, `networking`, `dns_cdn`, `security`, `cloud` |
| `risk_level` | `RiskLevel` | MUST | Maximum risk across actions |
| `allowed_domains` | `string[]` | MUST | `minItems: 1`; lowercase HTTPS host patterns; no IPs/localhost/metadata |
| `default_region` | `string` | OPTIONAL | Region identifier when applicable (e.g., `us-east-1`) |
| `regions` | `string[]` | OPTIONAL | Supported region identifiers |
| `auth` | `AuthConfig` | MUST | Vault credential binding (`type: "aws_sigv4"` or `"bearer_token"`, `credential_fields[]`) |
| `actions` | `CloudAction[]` | MUST | `minItems: 1` |
| `documentation_url` | `string` | OPTIONAL | `https://...` |
| `tags` | `string[]` | OPTIONAL | Searchable tags |

### 4.2 `CloudAction` Contract

Each item in `actions[]` MUST specify:

- `id`: `^[a-z][a-z0-9_]{1,63}$`
- `name`: `LocalizedString`
- `description`: `LocalizedString`
- `risk_level`: `RiskLevel`
- `requires_hitl`: `boolean` (MUST be `true` for `high` and `critical`)
- `require_biometric`: `boolean` (MUST be `true` for `critical`)
- `idempotent`: `boolean` (OPTIONAL)
- `parameters`: `CloudParameter[]` (each with `name`, `label: LocalizedString`, `type`, `required`, optional `default`, `validation_regex` enforcing `^[^-]`)
- `request`:
  - `method`: `"GET" | "POST" | "PUT" | "PATCH" | "DELETE"`
  - `endpoint`: `^https://...` — MUST resolve to a host matching `allowed_domains` and MUST NOT target private/SSRF addresses.
  - `headers`: `object` (string values; MUST NOT contain inline secrets)
  - `query_params`: `object` (OPTIONAL)
  - `body_template`: `object | string | null` (OPTIONAL)
- `response`:
  - `format`: `"json" | "xml"`
  - `result_path`: `string` (OPTIONAL, e.g., JSONPath/XPath selector)
  - `summary_fields`: `string[]` (OPTIONAL)

---

## 5. `CatalogIndex v3` (`kind: "CatalogIndex"`)

A `CatalogIndex` enumerates all verified packs in a repository (`catalog.json`) for multi-source store discovery.

### 5.1 Top-Level Fields

| Field | Type | Required | Constraints |
| :--- | :--- | :--- | :--- |
| `schema_version` | `string` | MUST | MUST equal `"3.0"` |
| `kind` | `string` | MUST | MUST equal `"CatalogIndex"` |
| `catalog_id` | `string` | MUST | `^[a-z][a-z0-9-]{2,64}$` |
| `catalog_type` | `string` | MUST | `"ops_templates" | "cloud_packs" | "mixed"` |
| `name` | `LocalizedString` | MUST | `{en, ar}` |
| `description` | `LocalizedString` | MUST | `{en, ar}` |
| `publisher` | `object` | MUST | `{ name, org, url (https://), trust_tier }` |
| `generated_at` | `string` | MUST | ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) |
| `items` | `CatalogItem[]` | MUST | `minItems: 1`; unique `id` and `path` |
| `signature` | `CatalogSignature` | OPTIONAL (MUST for `official` / `verified_org` runtime stores) | `{ algorithm: "Ed25519", canonicalization: "RFC8785-JCS", domain_tag: "aegisops-catalog-v3\n", key_id, public_key_hex, signature_base64 }` |

### 5.2 `CatalogItem` Parity Rules

Each `items[]` entry MUST contain `id`, `kind`, `version`, `path`, `sha256` (`^[a-f0-9]{64}$`), `name`, `description`, `category`, `risk_level`, `requires_hitl`, and `trust_tier`. Every field (`id`, `kind`, `version`, `category`, `risk_level`) MUST match the target pack file on disk, and `sha256` MUST equal the lowercase hexadecimal SHA-256 digest of the target file's exact raw bytes.

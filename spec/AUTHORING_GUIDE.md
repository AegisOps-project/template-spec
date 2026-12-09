# AegisOps Authoring Guide (`AUTHORING_GUIDE`)

- **Document ID**: `AEGIS-SPEC-005`
- **Version**: `3.0.0`
- **Status**: Authoritative Guide

---

## 1. Step-by-Step Authoring Workflow

### 1.1 Creating an `OpsTemplate v3`

1. **Choose a unique `template_id`**: Prefix with `tpl-` in lowercase kebab-case (e.g., `tpl-nginx-hardened`).
2. **Set `schema_version: "3.0"` and `kind: "OpsTemplate"`**: Include a valid `SemVer` `"version"` (e.g., `"3.0.0"`).
3. **Provide bilingual metadata**: Fill both `en` and `ar` for `name`, `description`, every variable `label`, and every quick action `label`.
4. **Declare strict `variables`**:
   - Anchor every `validation_regex` with `^` and `$`.
   - Start character class with a non-hyphen (`^[a-zA-Z0-9]...` or `^/[a-zA-Z0-9_./-]+$`).
   - Verify any `default` value matches `validation_regex`.
5. **Define `quick_actions` via `command_argv`**:
   - Specify an absolute binary path (`/usr/bin/systemctl`, `/usr/bin/docker`, `/usr/local/bin/kubectl`).
   - Pass each flag and `${VAR}` as an individual array element in `args`.
   - Classify `risk_level` honestly (`low`, `medium`, `high`, `critical`) and set `requires_hitl: true` (`high`/`critical`) and `require_biometric: true` (`critical`).
6. **Declare `agent_policy_suggestion`**: Match `allowed_binaries`, `allowed_paths`, `allowed_systemd_units`, and optionally detailed `whitelist` `arg_rules`.
7. **Validate locally**:
   ```bash
   python3 ../template-spec/validator/validate_aegisops_pack.py packs/my-template.yaml
   ```

### 1.2 Creating a `CloudPack v3`

1. **Choose `pack_id`, `provider`, `service`, and `engine`** (`aws_sigv4` or `bearer_rest`).
2. **Lock down `allowed_domains`**: List only the exact HTTPS API domains required (e.g., `["ec2.*.amazonaws.com"]` or `["api.hetzner.cloud"]`).
3. **Declare vault `auth.credential_fields`**: Never include example keys or tokens.
4. **Define `actions`**:
   - Use `https://` endpoints matching `allowed_domains`.
   - Enforce `^[^-]` regexes on all `parameters[]`.
   - Set `requires_hitl: true` on state-mutating actions (`start`, `power_on`, `reboot`, `shutdown`, `purge_cache`, `toggle_under_attack_mode`) and `require_biometric: true` on `critical` (and recommended for `high`) actions.
5. **Validate locally** and regenerate `catalog.json` so `sha256` matches exact file bytes.

---

## 2. Do's & Don'ts

| Do (Required / Recommended) | Don't (Forbidden / Anti-Pattern) |
| :--- | :--- |
| Use `command_argv` with absolute path + `args[]` | Never invoke `/bin/sh -c`, `bash`, `curl`, `wget`, or `nc` |
| Anchor variable regexes (`^[a-z0-9][a-z0-9.-]*$`) | Never use `^.*$` or `^[a-zA-Z0-9_-]+$` (allows leading `-`) |
| Use `https://` + explicit `allowed_domains` | Never use `http://`, raw IPs, `localhost`, or `169.254.169.254` |
| Set `risk_level: "critical"` + `require_biometric: true` for stop/shutdown | Never label destructive/restart commands as `low` |
| Use `auth.credential_fields` vault references | Never hardcode `AKIA...` keys or `Bearer` tokens |
| Keep `catalog.json` `sha256` synchronized after every edit | Never edit a pack without recomputing `catalog.json` digests |
| Provide natural, accurate `en` and `ar` copy | Never leave machine-translated placeholders or mixed broken RTL |

---

## 3. Semantic Versioning (`SemVer`) Rules

- **`PATCH` (`3.0.x`)**: Typo fixes in `en`/`ar` copy, tighter `validation_regex`, updated alert cooldowns without breaking existing variables.
- **`MINOR` (`3.x.0`)**: Adding new `quick_actions`, new `actions` in a `CloudPack`, or optional `variables` with safe defaults.
- **`MAJOR` (`x.0.0`)**: Removing/renaming action IDs, removing required variables, or breaking `schema_version` upgrades.

---

## 4. Localization Guidelines (`AR` / `EN`)

- **Clarity & Tone**: Use concise, imperative operational terminology (e.g., EN: `"Restart Service"`, AR: `"إعادة تشغيل الخدمة"`).
- **RTL Integrity**: Write clean Arabic strings without stray LTR control punctuation or ASCII box-drawing art. Keep technical identifiers (`nginx.service`, `journalctl`, `EC2`) in standard Latin casing inside natural Arabic phrasing.
- **Directional Indicators**: When indicating progression or next-step flows in Arabic documentation or UI descriptions, always use left-pointing arrows (`←`), never right-pointing arrows (`→`).
- **Consistency**: Maintain consistent Arabic terms across packs (e.g., `حالة الخدمة`, `فحص`, `إعادة تشغيل`, `إيقاف`, `مساحة القرص`).

---

## 5. Pull Request Checklist

- [ ] `schema_version` is `"3.0"` and `kind` is `"OpsTemplate"` or `"CloudPack"`.
- [ ] All `name`, `description`, and `label` fields have both `en` and `ar`.
- [ ] Zero shells (`sh`/`bash`), zero exfil tools (`curl`/`wget`/`nc`), zero shell metacharacters.
- [ ] Every `validation_regex` rejects leading `-` and shell metacharacters.
- [ ] All `high` / `critical` actions declare `requires_hitl: true`; all `critical` actions declare `require_biometric: true`.
- [ ] All `CloudPack` endpoints use `https://` and match `allowed_domains` with zero SSRF exposure.
- [ ] `catalog.json` updated with exact lowercase `sha256` digests.
- [ ] `python3 ../template-spec/validator/validate_aegisops_pack.py catalog.json packs/*` exits with code `0`.

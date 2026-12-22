# Windows PC Audit & Benchmark Engine — Final PRD and UI Plan

**Product:** ReconSpace / Archive Win - PC Cleaner
**Date:** 2026-11-02 · **Specification:** 1.0
**Status:** Implementation-ready design; source-content validation gates identified below
**Target:** Windows desktop, Python 3.11+, local browser UI
**Input:** [Research report](RESEARCH_WINDOWS_AUDIT_BENCHMARK.md), repository inspection, and primary sources in §15.

## 1. Executive summary and value proposition

Build a local, explainable Windows posture audit answering: “Which protections are active, which settings differ from my selected baseline, what could not be checked, and what would changing a setting do?” Scanning is read-only. Each result carries evidence, applicability, privilege requirements, and the exact benchmark version used. An unmanaged consumer PC must not be treated as insecure merely because policy registry values are absent.

The product exposes two named interpretations: **Effective protection**, meaning demonstrated system behavior, and **Benchmark conformance**, meaning the selected standard's requirements. These can disagree. A secure OS default may satisfy the first while an explicit-policy requirement remains unmet. Neither score represents certification, malware detection, exploit resistance, or gaming performance.

The module delivers weighted scores with visible evidence coverage, five understandable categories, explanations, versioned exports, and a staged remediation framework. Privacy preferences are scored separately from security. “Benchmark” means configuration benchmark; synthetic CPU/GPU/disk benchmarking is out of scope.

### 1.1 Scope and outcomes

| Priority | Deliverable | Exit condition |
|---|---|---|
| P0 / release A | Read-only engine, four profile manifests, UI, HTML/JSON/CSV, copyable remediation plans | Every shipped rule has validated applicability, evidence, mapping and fixtures; scanning changes no settings |
| P0 / release A | Optional elevated read-only helper | UAC refusal preserves standard results; browser server never becomes privileged |
| P1 / release B | Allowlisted remediation and rollback | Durable before-images, conflict checks, verification and failure recovery pass safety tests |
| P2 / future | Co-pilot, posture presets, drift agent | Separate opt-in features meeting §13 gates |

Release A includes all four profile selectors, with automated/manual/unimplemented coverage visible. Incomplete catalogs say “Essentials / partial coverage,” never imply complete compliance. Release B is specified here as proposed work, not an existing capability. Update the documented writer boundary and safety tests before shipping it; the core discovery engine remains read-only.

Acceptance outcomes: zero unsupported default-based passes in the fixture matrix; every result explains its evidence and exclusions; identical evidence/catalog versions produce identical scores; all selected requirements reach a terminal result; exports reproduce UI totals. Ordinary audits require no outbound network access.

## 2. Research review and supplementary analysis

1. **The 7.4% result is one experiment.** The supplied 26 passes and 323 failures give 26/349 = 7.45%. The stated 396-rule catalog leaves 47 outcomes unexplained. Preserve that uncertainty until the raw output and exact Wazuh revision are attached. Do not assume all 323 failures are false positives.
2. **Missing policy is neither automatic failure nor automatic success.** Registry policy values can originate from local policy, software, scripts, provisioning, GPO or MDM. Absence does not establish effective behavior. Defaults can vary by edition, build, installation/upgrade history, hardware and management state. Default fallback requires a specifically sourced and tested context match.
3. **The requested three states need operational statuses.** Explicit Policy and Inherent OS Default describe provenance; Misconfigured describes outcome. Model these separately internally (§5), retaining the three semantic labels where supported. Unknown evidence must not be forced into any of them.
4. **The 64%/36% privilege split is provisional.** Measure it against each shipped catalog. Provider ACLs and builds vary. `requires_elevation: false` means normally accessible, not guaranteed accessible; denied reads are not failed protections.
5. **Configuration and runtime differ.** Microsoft exposes separate DeviceGuard configured/running fields [S4]. A configured HVCI value alone cannot prove memory integrity is running. Use effective firewall profile state, not only legacy registry locations. Separate SMBv1 client/server/feature state. Treat Secure Boot registry evidence as corroborative where firmware verification is needed.
6. **Antivirus registration is not proof of health.** Defender can be active, passive or disabled depending on configuration [S3]. Corroborate Security Center registration with health/mode evidence rather than passing any registered provider.
7. **Sub-second timing is a hypothesis.** The research lacks hardware, sample sizes, cold/warm definitions and percentiles. `winreg` performs registry reads; pure evaluation of collected values is a different stage. Targets and measurements are separated in §11.
8. **Requested versions are historical targets.** Pin CIS v3.0.0 and Windows 11 24H2 baseline intentionally; do not call them latest. CIS lists newer versions [S1]. Free PDF access does not establish commercial integration or redistribution rights [S7]. Exact control mappings must be validated, not copied from the illustrative research rule.

## 3. Personas and scenarios

| Persona | Need | Successful journey |
|---|---|---|
| Privacy Advocate | Reduce unnecessary diagnostics and advertising without breaking updates | Select Privacy, inspect edition limits and functional tradeoffs, export a reversible plan; security score stays separate |
| Competitive Gamer / Power User | Understand VBS, drivers and background activity | Inspect configured/running state and restart requirements; no speculative FPS promise or automatic security disabling |
| Freelance IT / Developer | Reproducible evidence and client reports | Select exact standard, compare effective/strict results, optionally elevate, export redacted findings; preserve WSL, containers and remote access |
| Everyday User | Know what needs attention | Run standard scan, read plain-language priorities, understand admin gaps, review any proposed change |

Primary flow: Protection → Windows benchmark → profile → read-only scan → score and coverage → findings → evidence → copy/review plan → explicitly apply supported actions when available → rescan → export. Cancellation, UAC refusal and failed providers preserve the last completed report.

## 4. Benchmark profiles and standards mapping

### 4.1 Catalogs

| Profile ID | Display label | Scope and requirements |
|---|---|---|
| `cis-win11-v3-l1` | CIS Windows 11 Workstation · v3.0.0 · Level 1 | Pin exact official document title, edition and hash at ingestion. Use its Level 1 workstation membership; do not silently add Level 2 or BitLocker profiles. Preserve explicit-policy requirements |
| `ms-win11-24h2` | Microsoft Windows 11 24H2 security baseline · SCT | SCT is the distribution toolkit. Pin baseline ZIP hash, revision, setting identifiers and file locations; compare supported local/effective policy [S2] |
| `disa-win11-essentials` | DISA Windows 11 STIG · CAT I / II Essentials | Pin actual version/release/hash before enabling; store Vuln ID, Rule ID, STIG ID, CAT and check/fix references. Show omitted CAT I/II requirements and explicit CAT III exclusion [S6] |
| `recon-privacy-v1` | ReconSpace Privacy, Telemetry & Debloat · v1 | Original preference rules: supported diagnostic-data levels, advertising ID, suggestions, app permissions, startup/background inventory and optional apps. Bundled app presence alone is not a security failure |

An optional **ReconSpace effective security** aggregate deduplicates security controls; it is not an external standard. A profile switch reuses immutable evidence where adequate; missing evidence requires another scan.

Each manifest contains `profile_id`, `version`, `title`, `publisher`, `source_url`, `source_sha256`, `retrieved_at`, `license_review`, supported OS/editions, selected requirement IDs, total requirements, automated/manual/unimplemented counts, exclusions with rationale, scoring version and catalog hash. Version defaults and profile overrides alongside it.

### 4.2 Mapping and publication gates

A canonical control is one security/preference assertion. Several requirements can share evidence; collect once. Mappings store standard/version/control ID, source section, relationship (`exact`, `partial`, `supporting`), required evidence (`effective`, `explicit_policy`), predicate, severity, weight and verification status. Only verified exact mappings contribute to advertised conformance scoring. Partial/supporting mappings are context, not proof of full coverage.

Conflicting profile targets create separate assessment results. Deduplicate canonical controls in the effective aggregate, not distinct standard requirements. Every selected requirement without automation appears as `MANUAL_REVIEW` or `NOT_IMPLEMENTED`; never omit it to inflate coverage.

Content publication requires source-to-manifest count reconciliation, validated identifiers, applicable usage rights and OS-branch fixtures. CIS licensing and exact STIG revision are gates for those packs; core implementation and original ReconSpace rules can proceed independently. UI wording: “Mapped checks; not a certification.”

## 5. Core engine architecture

### 5.1 Repository integration

Observed: `Source/reconspace/webapp.py` uses `ThreadingHTTPServer`, `AuditState`, `_html()`, embedded JavaScript and packaged CSS/JS. It has token-protected APIs, cancellation, Guided Care navigation and AI/debloat/maintenance entry points. `audit_health.py` measures evidence coverage, not machine health; preserve that distinction.

The root launcher calls `App/run_reconspace.bat`. Develop in `Source/` per `CONTRIBUTING.md`, then synchronize/package the runnable `App/` distribution. Do not ship changes only in an unused copy. `Source/SAFETY.md` describes a stricter historical read-only system than current debloat code/routes implement. Reconcile documentation and safety tests explicitly before release B; do not turn an existing toggle into a generic executor.

Proposed files under `Source/`:

| File | Responsibility |
|---|---|
| `reconspace/benchmark/models.py` | Context, evidence, assessments, score/report contracts |
| `reconspace/benchmark/catalog.py` | Schema validation, manifests, hashes, membership |
| `reconspace/benchmark/evaluator.py` | Pure applicability, precedence and predicate evaluation |
| `reconspace/benchmark/engine.py` | Orchestration, cancellation, scoped cache, progress |
| `reconspace/benchmark/scoring.py` | Versioned score and coverage math |
| `reconspace/benchmark/remediation.py` | Read-only plans, trusted recipe rendering, conflicts |
| `reconspace/benchmark/export.py` | HTML/JSON/CSV and redaction |
| `reconspace/windows_collectors.py` | Fixed read-only adapters; retain subprocess boundary |
| `reconspace/assets/benchmark.js`, `benchmark.css` | Namespaced UI and shared design tokens |
| `reconspace/benchmark/data/` | Manifests, rules, defaults, trusted recipe metadata |
| `schemas/benchmark-rule.schema.json`, `benchmark-report.schema.json` | Implementation contract files |
| `tests/test_benchmark_*.py` | Evaluator, normalization, scoring, API/export and safety tests |

Add JSON resources to package-data and portable build manifests. Benchmark packs are distinct from existing file-classification packs, whose trust boundary prohibits commands and mutation operations.

### 5.2 Three-state model with orthogonal status

Each assessment has:

- `status`: `PASS`, `FAIL`, `REQUIRES_ELEVATION`, `NOT_APPLICABLE`, `UNSUPPORTED`, `UNKNOWN`, `ERROR`, `MANUAL_REVIEW`, `NOT_IMPLEMENTED`, `CANCELLED`.
- `provenance`: `EXPLICIT_POLICY`, `OS_DEFAULT`, `RUNTIME`, `MIXED`, `NONE`, plus actual provider and policy ownership.
- `semantic_state`: `EXPLICIT_POLICY`, `INHERENT_OS_DEFAULT`, `MISCONFIGURED`, or null when these cannot truthfully describe the evidence. A runtime-only pass uses a “Verified runtime” badge; it must not be mislabeled explicit policy or OS default.

Known conforming explicit configuration → **Explicit Policy · Passed**. Proven conforming default → **Inherent OS Default · Passed**. Demonstrated mismatch, including an insecure default → **Misconfigured**, retaining provenance. Unknown evidence never becomes Misconfigured. Strict-policy failures may say “Explicit configuration required” while paired effective results pass.

| Observation | Effective protection | Benchmark conformance |
|---|---|---|
| Explicit setting and effective state conform | PASS / Explicit Policy | PASS if evidence satisfies standard |
| Policy absent; scoped sourced default proven; runtime agrees where required | PASS / Inherent OS Default | PASS only if permitted; otherwise FAIL / `EXPLICIT_POLICY_REQUIRED` |
| Explicit or verified default state misses target | FAIL / Misconfigured | Evaluate standard independently |
| Configured on, runtime off | FAIL for active protection; pending-restart annotation only if established | Configuration-only requirement can PASS; show runtime failure alongside |
| Absent policy; no supported default/runtime evidence | UNKNOWN | FAIL only if successful absence observation violates an explicit requirement; otherwise UNKNOWN |
| Access denied, elevation can enable read | REQUIRES_ELEVATION | Same neutral status |
| Denied while elevated / provider failure | ERROR | Same; no default fallback |
| Proven outside requirement applicability | NOT_APPLICABLE with reason | Only exclude when standard supports it |
| Required feature demonstrably absent | FAIL | Unsupported hardware is not automatically exempt |

### 5.3 Evaluation pipeline

1. Validate catalog: reject duplicate IDs, unknown properties, invalid dependencies and oversized packs.
2. Capture OS family/build/UBR/edition/architecture, user SID, process bitness, elevation, domain join, Entra/MDM status where available, known install context, boot marker, profile versions and UTC times. Unknown fields stay unknown.
3. Evaluate applicability with three-valued logic. False → not applicable; unknown → defer/unknown; true → collect. Do not load AD tooling on standalone machines.
4. Group exact `winreg` reads, choosing 32/64-bit view explicitly. Distinguish missing key, missing value, denied access, wrong type and malformed data. Exceptions are never all normalized to absence.
5. Batch fixed CIM/WMI queries by provider/namespace/class. Cache by normalized query, identity, privilege, registry view and scan ID. Include Defender status/preferences, DeviceGuard, computer system, supported firewall and feature adapters. Cache failures within the scan to avoid retry storms.
6. Query local account policy using supported NetAPI/SAM interfaces such as `NetUserModalsGet`; enumerate local SID membership and LSA user rights using minimal rights. SAM query means policy metadata, never raw SAM parsing, password hashes or secrets. Prefer native normalized data to locale-sensitive `net accounts` parsing. Fixed `auditpol` queries normalize GUID identifiers where supported.
7. Apply rule-specific documented source precedence. Never assume “MDM always wins” or “registry always wins.” Unresolved conflicts become `UNKNOWN/POLICY_CONFLICT` with both observations.
8. Only after confirmed absence, match exactly one verified default record against every prerequisite. Unknown install context or overlapping defaults block fallback. Runtime-required rules cannot pass from default registry assumptions alone.
9. Evaluate effective and mapped requirements independently, attach evidence, compute scores. Incremental scores are provisional.
10. Freeze report with results for every selected requirement, timing and cache metadata. Rescans produce new reports, not edited history.

Composite `all` fails if any determinate child fails and passes only if all pass. `any` passes if any child passes and fails only if all fail. Otherwise preserve unresolved reasons; choose display status by ERROR, REQUIRES_ELEVATION, UNKNOWN priority without hiding children. No collector exception creates a PASS.

### 5.4 Privilege isolation and degraded mode

Standard scanning is default. Known elevated-only rules immediately show `REQUIRES_ELEVATION`; actual access denials can also produce it. Their weights stay in coverage, outside the pass/fail denominator.

“Include administrator checks” requests a short-lived read-only helper through UAC; the browser server remains at original privilege. Use an ACL-restricted named pipe, expected user/process identity verification, nonce-bound handshake, schema validation, allowlisted collector IDs, payload/time limits and no persistent service. Reject browser-supplied commands, namespaces, script strings and arbitrary paths. The helper exits with the job.

UAC may use a different administrator account: preserve initiating SID, collect its HKCU in the standard process, and never substitute the elevated account's HKCU. Merge by report lineage and stable assessment identity. Changed boot/OS/catalog/management context requires a fresh scan. Denial leaves earlier findings and says “Administrator checks were not run.” Elevated collection does not authorize remediation; apply is a separate reviewed transaction.

## 6. Dynamic rule schema and contracts

### 6.1 Normative JSON specification

Implement JSON Schema Draft 2020-12. Objects reject unknown properties (`additionalProperties: false`), except optional bounded namespaced `extensions`, which cannot affect execution. IDs match `^[a-z][a-z0-9._-]{2,95}$`; timestamps are RFC 3339 UTC; semantic versions are strings. Limits: 5 MiB/pack, 2,000 rules, 16 probes/rule, expression depth 8, 64 nodes/expression. No executable rule code.

All top-level fields below are required except `extensions`. Empty arrays are permitted only where stated.

| Property | Type and full contract |
|---|---|
| `schema_version` | string, fixed `1.0.0` |
| `id`, `control_id` | ID strings; rule identity and canonical deduplication identity |
| `revision` | integer ≥1; increment for semantic changes |
| `title`, `description`, `rationale` | nonempty strings, max 160/2000/4000 characters |
| `category` | `hardware_vbs`, `access_auth`, `defender_asr`, `network`, `privacy_bloat` |
| `dimension` | `security`, `privacy`, `informational` |
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `weight` | integer 0..10; info requires 0; explicit authored value |
| `scope` | `machine`, `current_user`, `volume`, `local_account`; determines instance expansion |
| `requires_elevation` | boolean, audit privilege expectation, independent of remediation |
| `applicability` | expression over allowlisted context fields (§6.2) |
| `probes` | nonempty typed-probe array, unique local IDs |
| `evaluation` | object: `predicate` expression; `evidence_requirement` = `configuration`/`runtime`/`both`; `precedence_id` trusted resolver ID; `on_missing` = `unknown`/`default_catalog`/`fail_explicit_requirement` |
| `defaults` | array, empty allowed; record contract below |
| `mappings` | array, empty for original controls; mapping contract below |
| `dependencies` | array of rule IDs, empty allowed; DAG only; ordering does not imply pass |
| `remediation` | null or object: `recipe_id`; `mode` = `manual`/`copy_only`/`automated`; `risk` = `low`/`medium`/`high`; `requires_elevation` boolean; `restart` = `none`/`app`/`sign_out`/`os`; `reversible` boolean; nonempty `impact`; `conflicts_with` rule-ID array |
| `references` | nonempty array of `{id,title,url,section,retrieved_at,artifact_sha256}`; HTTPS URL; section/hash nullable when unavailable |
| `validation` | `{status,fixture_ids,tested_contexts,reviewed_at}`; status = `draft`/`verified`/`retired`; fixture-ID array; explicit OS/build/edition/architecture records; nullable review timestamp; verified requires fixtures, tested contexts and timestamp |
| `extensions` | optional namespaced object, default `{}`, no evaluation effect |

Every default record requires `id`, `when` (context expression), `value` (typed scalar/bounded scalar array), `source_ref` (reference ID), nonempty `fixture_ids`, `verification` (`documented_and_tested`/`runtime_confirmed`), and `valid_until_build` (integer/null). Only verified defaults execute. Never use one unconditional `default_if_missing` across all Windows versions.

Every mapping requires `profile_id`, `profile_version`, `requirement_id`, `source_ref`, `source_section`, `relationship` (`exact`/`partial`/`supporting`), `verified` boolean, `predicate` expression, `evidence_requirement` (`effective`/`explicit_policy`), severity enum and integer weight 0..10. Manifest membership must agree. Unverified mappings cannot contribute conformance results.

### 6.2 Probes and expressions

Each probe requires `id`, `kind`, `timeout_ms` (100..10000), `max_age_ms` (0..60000), and `required` boolean. Discriminated fields:

| Kind | Additional required properties | Boundary |
|---|---|---|
| `registry` | `hive` = HKLM/HKCU; `key`; `value_name` (empty = default); `view` = `32`/`64`; `value_type` = REG_DWORD/REG_QWORD/REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ/REG_BINARY | Exact target, no remote hives/wildcards/write access |
| `cim` | `collector_id`, nonempty allowlisted `fields` array | Code owns namespace/class/fixed query; no arbitrary WQL |
| `native` | `collector_id`, `fields` | Fixed Win32/LSA/NetAPI/firmware adapter |
| `command` | `collector_id`, `fields` | Fixed read-only collector recipe; no executable/arguments/script properties |

Expressions are exactly one of `{all:[expression...]}`, `{any:[expression...]}`, `{not:expression}`, `{field,op,value}`. Groups contain 1..16 children. Fields are allowlisted context paths or declared normalized probe fields. Operators: `eq`, `ne`, `lt`, `lte`, `gt`, `gte`, `in`, `contains`, `set_equals`, `exists`. Values: null, boolean, finite number, string ≤2048, or ≤128 such scalars. `exists` takes boolean. Strict typing; no string-to-number coercion. Absent data is unknown except a successful existence observation; denial is not absence. No regex, eval or arbitrary traversal in v1.

Resolver/collector/recipe IDs must exist in shipped registries. Only reviewed vendor packs can reference automated recipes; external packs cannot add execution capabilities. Authenticate optional offline catalog updates with publisher signatures; retain hashes and prevent unintended downgrade. Bundle catalogs for ordinary offline scans.

### 6.3 Illustrative rule

This original control has no guessed CIS/STIG mapping or assumed default. `deviceguard` emits normalized fields; `runtime_only` is a built-in resolver. Fixture/recipe registration remains implementation work, so the example is draft.

```json
{
  "schema_version": "1.0.0",
  "id": "recon.hvci.running",
  "control_id": "security.hvci.running",
  "revision": 1,
  "title": "Memory integrity is running",
  "description": "Verify runtime protection, not just configured state.",
  "rationale": "Memory integrity helps protect kernel code integrity using virtualization-based security.",
  "category": "hardware_vbs",
  "dimension": "security",
  "severity": "high",
  "weight": 5,
  "scope": "machine",
  "requires_elevation": false,
  "applicability": {"field": "context.os_family", "op": "eq", "value": "windows11"},
  "probes": [{
    "id": "dg", "kind": "cim", "timeout_ms": 3000, "max_age_ms": 0,
    "required": true, "collector_id": "deviceguard", "fields": ["memory_integrity_running"]
  }],
  "evaluation": {
    "predicate": {"field": "dg.memory_integrity_running", "op": "eq", "value": true},
    "evidence_requirement": "runtime", "precedence_id": "runtime_only", "on_missing": "unknown"
  },
  "defaults": [],
  "mappings": [],
  "dependencies": [],
  "remediation": {
    "recipe_id": "windows-security.memory-integrity.manual", "mode": "manual", "risk": "high",
    "requires_elevation": true, "restart": "os", "reversible": true,
    "impact": "Review incompatible drivers and virtualization-dependent workloads before enabling.",
    "conflicts_with": []
  },
  "references": [{
    "id": "ms-hvci", "title": "Enable memory integrity",
    "url": "https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity",
    "section": "Validate enabled VBS and memory integrity features",
    "retrieved_at": "2026-11-02T00:00:00Z", "artifact_sha256": null
  }],
  "validation": {"status": "draft", "fixture_ids": [], "tested_contexts": [], "reviewed_at": null}
}
```

### 6.4 Results and evidence

`BenchmarkReport`: schema/engine/catalog/scoring versions and hashes; report/scan/parent IDs; selected manifests; timestamps; mode; terminal state (`complete`, `partial`, `cancelled`, `failed`); context; collector diagnostics; evidence; assessments; scores; limitations. Original SID is local evidence, redacted in default exports.

Evidence: ID, collector ID, target instance, typed normalized value, collection time/duration, privilege/identity context, registry view, source status (`observed`, `absent`, `denied`, `unsupported`, `error`, `timeout`), numeric error code, descriptor, freshness and raw-data digest. Do not retain raw command output by default. Never collect passwords, SAM secrets, BitLocker recovery keys, tokens or unrelated registry content.

Assessment: stable ID (profile + requirement + instance), rule/revision/control IDs, instance ID, mapping, status/provenance/semantic state, severity/weight/dimension, observed/expected summaries, evidence IDs, default-record ID/null, reason code/text, configured/effective values, management owner (`local`, `gpo`, `mdm`, `unknown`), pending-restart flag, applicability reason, remediation eligibility and timestamp.

Multi-volume/account checks show child instances but score one parent requirement: all required applicable children pass → PASS; any fails → FAIL; otherwise unresolved. Never multiply weight by drive/account count. Historical reports retain sufficient context to explain themselves after catalog updates.

## 7. Remediation and action framework

### 7.1 Dry-run, snippets and safety checks

Each action explains current/target state, rationale, risk, scope, OS support, policy owner, interruptions, verification and rollback limits. **Copy PowerShell** and **Download .reg** appear only for tested recipes in the current context. Other findings show manual steps. `.reg` represents only registry settings, not LSA rights, firmware, BitLocker or firewall policy abstractions.

Recipes are shipped reviewed templates, never executable text from rules/browser/AI. Strictly validate parameters and escape PowerShell/.reg values. Include privilege/restart requirements. Copied scripts run outside ReconSpace transaction protection; a standalone .reg file cannot guarantee backup or rollback. State that limitation beside download controls.

Dry-run writes no settings and creates no restore point. It reads fresh preconditions and produces a plan with ID/hash, report/catalog hash, selected assessments, ordered action IDs, targets, before/after diff, impact, privilege, conflicts, rollback strategy, restart needs, expiry and blocked reasons. Plans expire after 10 minutes or relevant state/context/catalog drift. Unsupported/manual actions remain visible.

### 7.2 Automated execution — release B

Initially automate only tested reversible low/medium-risk allowlisted actions. Boot/firmware/encryption/recovery-key changes, account lockout/user-rights changes, disabling security services, and application removal remain manual until separately validated. No generic registry-write or shell endpoint.

State machine: `DRAFT → VALIDATED → AWAITING_REVIEW → BACKED_UP → APPLYING → VERIFYING → SUCCEEDED`; alternatives `BLOCKED`, `CANCELLED`, `FAILED`, `ROLLING_BACK`, `ROLLED_BACK`, `ROLLBACK_FAILED`, `PENDING_RESTART`.

Apply requires a concrete diff review, short-lived one-use review token bound to plan hash/session, and UAC where needed. Scan elevation does not authorize writes.

1. Recheck expiry/hash, identity, management policy, privilege, current values, support and conflicts. Drift invalidates plan with 409 and refreshed preview.
2. Acquire a machine mutation lock. One transaction at a time; idempotency keys reject duplicate execution.
3. Persist an ACL-protected crash-safe journal before writing. Store prior type/value/existence and target identity. Originally absent values roll back by deleting only the created value, never restoring an invented default or deleting a shared key.
4. Attempt a restore point for supported machine changes as an additional layer. Record actual success/ID. System Protection can be disabled; `Checkpoint-Computer` has a daily creation restriction [S5]. Do not enable protection silently or claim command invocation means success.
5. Exactly reversible low-risk actions may proceed without a restore point only when the reviewed plan states that limitation. Recipes marked `restore_point_required` block until confirmed. Restore points do not replace transaction before-images.
6. Apply in dependency order with timeouts and flushed journal updates. On failure stop and reverse completed actions. Cancellation happens at safe boundaries, not halfway through a write.
7. Freshly verify configuration and effective state. Runtime-required controls do not pass until active. Restart-dependent changes show pending verification; never reboot automatically.
8. Save receipt and rescan affected rules. Only fresh evidence changes score.

Before rollback compare current state with this transaction's written state. External modification causes `ROLLBACK_CONFLICT`, not overwrite. On restart detect incomplete journals and offer reviewed recovery; never replay writes silently. Show partial rollback with exact recovery guidance. Keep local journals/backups 30 days by default, user-controlled deletion, protected identifiers, no inclusion in ordinary exports.

### 7.3 Trusted recipe catalog

Each recipe defines ID/version, supported OS/context, action adapter ID, bounded parameter schema, privilege, precondition probes, diff renderer, verification probes, inverse adapter, reversibility class, backup requirements, restore-point requirement, restart behavior, conflict groups and risk. Automated recipes require failure-injection and rollback fixtures. GPO/MDM-owned settings are inspection/manual-only; direct users to the authoritative policy rather than fighting refresh.

## 8. Scoring and weighting

### 8.1 Weighted compliance and coverage

Default weights: critical **10**, high **5**, medium **3**, low **1**, informational **0**. These are versioned ReconSpace choices, not the official scoring method of CIS/Microsoft/DISA. CAT I → high and CAT II → medium by default; critical overrides need explicit review/rationale.

For the selected profile/dimension/evidence view, after instance aggregation and appropriate deduplication:

- `P` = sum of PASS weights; `F` = sum of FAIL weights.
- `U` = weights for REQUIRES_ELEVATION, UNKNOWN, ERROR, UNSUPPORTED, MANUAL_REVIEW, NOT_IMPLEMENTED and CANCELLED among requirements not proven inapplicable.
- **Weighted compliance = 100 × P / (P + F)**; null if denominator zero, displayed “Not enough evidence.”
- **Weighted evaluation coverage = 100 × (P + F) / (P + F + U)**; null if denominator zero.
- NOT_APPLICABLE is outside both denominators with a mandatory reason and visible count. Unknown applicability stays in U.
- Also show unweighted passed/failed/unresolved/not-applicable/total counts. Separately show catalog automation coverage = implemented automated requirements / total selected requirements.

Elevation/skips never lower score, but coverage exposes evidence gaps. Filters and dismissals never change denominators. Exemptions preserve the original result/score; tailoring creates a new named manifest with exclusions. Security and privacy scores remain separate; informational inventory has weight zero. Never average category percentages: sum underlying weights.

Example: P=70, F=10, elevation-needed=15, unknown=5, not-applicable=8 → **87.5% score, 80% coverage**. The excluded 8 does not affect either. A 100% score at 20% coverage reads “100% of evaluated checks · 20% coverage,” never “fully secure.” Elevation may lower the score by discovering failures; explain the new coverage.

### 8.2 Grades

| Grade | Unrounded score |
|---|---|
| A+ | ≥98 and ≤100 |
| A | ≥90 and <98 |
| B | ≥80 and <90 |
| C | ≥65 and <80 |
| F | <65 |

These are configuration-posture grades, not overall PC health. No grade if evaluated weight is zero or coverage <50%: “Insufficient coverage.” Coverage 50–<90% produces a provisional grade; ≥90% ordinary grade with remaining gaps still visible. Critical failures create a persistent “Critical protection gap” badge and sort first, without secretly changing the formula. Round display to one decimal after grading; expose precise values near boundaries. Export scoring version and inputs.

## 9. Edge cases and compatibility

| Case | Required behavior |
|---|---|
| Standalone/domain/hybrid | Query `Win32_ComputerSystem.PartOfDomain`; independently track Entra/MDM. Standalone skips AD-only rules, still checks local policy. Domain join does not imply AD tooling/DC connectivity |
| Offline domain or source conflict | Use available effective/local evidence; remote policy unavailable is unknown. No domain credential prompts; policy-owned changes blocked |
| Third-party AV | Query `root\SecurityCenter2:AntiVirusProduct`, corroborate documented health and Defender mode. Registration alone cannot PASS. Effective consumer checks may accept another healthy provider; a strict requirement explicitly demanding Defender is not silently substituted |
| Windows 10 vs 11 | Detect build/edition, not major version alone. Separate defaults. Windows 11 standards remain incompatible on Windows 10; offer original compatible controls with a notice. Lifecycle/ESU/LTSC status needs verified data or unknown |
| Home/Pro/Enterprise/Education | Account for feature/policy support; unsupported means coverage gap unless the standard explicitly excludes it |
| Telemetry | Respect edition-supported values. A configured zero does not prove zero diagnostic data; apply documented CSP semantics [S8] |
| New build / upgraded installation | Out-of-range defaults become unknown; runtime checks may remain valid. No extrapolating defaults to future builds |
| ARM64/WOW64 | Record native/process architecture and registry view; unsupported adapters return UNSUPPORTED |
| VM/legacy BIOS/TPM absent | Explain availability; required missing protection can FAIL. Only source-supported applicability exemptions apply; distinguish absent from unreadable |
| HVCI configured/not running | Report both; restart or driver incompatibility requires separate evidence |
| BitLocker | Evaluate relevant volumes, encryption completion and protection state separately; no recovery keys; locked/unreadable is not proof of protection |
| Firewall | Check each required effective Domain/Private/Public profile, not only current network |
| Localization | Normalize native values/GUIDs and error codes; test non-English Windows/Unicode names |
| Multiple users | Scope HKCU to initiating SID; do not load other user hives or claim all-user compliance |
| Tamper protection | Report protected/managed reason; no bypass/service shutdown. A changed registry value alone is not successful remediation |
| Missing provider/timeout | ERROR or UNSUPPORTED according to evidence; retain partial report, no default fallback |
| Non-Windows | Pure tests/import/export can work; local scan unsupported; avoid Windows-only imports at module import time |

## 10. Detailed UI/UX plan

### 10.1 Navigation, layout and design integration

Add **Windows benchmark** under Protection and a secondary entry in Advanced evidence. Preserve Smart Audit and existing evidence-health semantics. `BenchmarkView` state is separate from storage `REPORT`/`STATE`; polling preserves filters, expanded rows and scroll.

Reuse graphite/blue-green surfaces, Segoe UI, mint controls and existing CSS variables: `--surface-card`, `--text`, `--good`, `--warn`, `--risk`, `--info`. Prefix new selectors `benchmark-`. No new framework, network fonts or CDN. Render donut using local SVG with textual equivalent.

```text
Protection / Windows benchmark       [Profile + version v] [Run audit] [Export v]
[Effective protection | Benchmark conformance]       Last scan / user scope
+------------------+---------------------------------------------------------+
| 87.5%   Grade B  | Evaluated 80% · 70 passed weight / 80 evaluated weight    |
| score donut      | 3 failed · 8 need admin · 2 unknown · partial assessment|
+------------------+---------------------------------------------------------+
[Admin checks excluded       Include administrator checks (off)   Learn why]
[Hardware/VBS] [Access & Auth] [Defender & ASR] [Network] [Privacy & Bloat]
[All] [Failed] [Elevate Needed] [Passed] [Unresolved] [Category v] [Search]
Status | Finding / evidence badge | Severity | Observed → Expected | Review
  > Memory integrity ...                                 [View details]
[Showing 1–50 of N] [Previous] [Next]          [Review selected actions]
```

Desktop ≥1200 px: max content width 1440 px, 24 px gaps/padding, ~220 px hero, five cards where width permits. 768–1199 px: two/three card columns, stacked hero copy. Below 768 px: one column, findings accordions, full-screen drawer. Support 320 px without horizontal viewport overflow and responsive reflow at 200% zoom.

### 10.2 Dashboard hero and elevation

Show standard/version, evidence mode, numeric score, grade, coverage, pass/fail/unresolved counts, machine/current-user scope, last collection time and duration. Donut shows pass versus fail among evaluated weight; separate coverage bar shows unresolved scope. Accessible label/legend explains the denominator. Null score uses neutral empty ring, not zero or 100%.

Default mode: Effective protection for ReconSpace; Benchmark conformance for external standards. When they differ, show “Effective behavior meets target; explicit policy still required” and both evidence chains.

Banner: “Some checks need administrator access. These checks do not lower your score.” **Include administrator checks** defaults off and represents requested scope. Enabling it explains UAC and requests elevated rescan; pending/on state follows actual helper confirmation. Refusal turns it off with a nonblocking message. Separate Standard/Administrator evidence badge; never imply the browser is elevated.

Run audit opens concise read-only scope review. During scan disable duplicate starts, allow Cancel, announce actual phase/provider/rule counts, preserve old report with “Previous scan.” No fake 99% progress. Complete/partial/cancelled/failed states have distinct text and next actions.

### 10.3 Category cards and gauges

| Card | Content | Supporting detail |
|---|---|---|
| Hardware / VBS | Secure Boot, HVCI, VBS, TPM, BitLocker | Configured/running, hardware and privilege gaps |
| Access & Auth | UAC, local account policy, user rights, audit policy | Local/domain scope and management ownership |
| Defender & ASR | Active AV health, Defender mode, applicable ASR | Provider health and signature timestamp |
| Network | Effective firewall profiles, SMBv1, RDP NLA | Client/server distinction and remote-access impact |
| Privacy & Bloat | Privacy preference match and app inventory | Separate privacy score; informational app counts |

Each shows score/em dash, small bar, coverage fraction, highest unresolved severity and status counts. Click filters category without changing totals. Keep unscored app inventory separate from preference scores. Empty applicable category says “Not applicable to this profile.”

### 10.4 Findings table / accordion

Default sort: critical/high failures, other failures, unresolved, passed, not applicable; stable title/ID secondary ordering. Columns: eligible-action checkbox, status icon/text, title/provenance badge, severity, observed/expected, source mapping, Review. Rule IDs live in technical details, not novice primary labels.

Pills: All, Failed, Elevate Needed, Passed, Unresolved (UNKNOWN/ERROR/UNSUPPORTED/MANUAL_REVIEW/NOT_IMPLEMENTED/CANCELLED); Not Applicable in more filters. Category/severity dropdowns and title/ID/rationale search combine with AND. Disclose active filters, show counts, Clear filters and useful empty-results message. Explicit Policy/OS Default are evidence badges, not pass/fail substitutes.

Native table semantics on desktop, expansion button with `aria-expanded` and associated region. Mobile cards preserve reading order. Paginate 50 results; preserve selected IDs across pages. “Select eligible on this page” never selects hidden results implicitly. Bulk preview explicitly lists unsupported/managed/conflicting exclusions. Filters cannot trigger writes.

Expanded row: observed versus expected, provider/source, collection time, default source/scope, applicability, management owner, standard/version/control reference, configured/runtime mismatch, limitations, action eligibility. Escape all external evidence; never inject provider/registry strings as HTML.

### 10.5 Remediation drawer / modal

Desktop right drawer 480–560 px; narrow screens full-screen sheet. Order: title/status/severity → plain-language meaning → exact diff → rationale/threat → risk/impact → prerequisites/admin/restart → references → scripts/manual steps → verification/rollback.

Release A footer: Copy PowerShell, Download .reg where appropriate, Add to plan, Close. Release B adds Preview changes and a separate concrete review view with selected actions, diff, rollback/restore availability and **Apply reviewed plan**. No “Fix everything.” Show transaction progress, verified receipt, and distinct failed-verification outcome.

Copy buttons announce success with `aria-live`; fallback to selectable text if Clipboard API fails. Imported reports cannot apply actions: require fresh local evidence and trusted catalog. Trap focus, Escape closes, restore focus to opener, preserve scroll. Closing while applying does not cancel; maintain persistent operation status.

### 10.6 Exports

Menu: Formatted HTML audit report, JSON evidence report, CSV findings; Remediation plan separately. Default exports cover full selected report regardless of filters. Explicit “Filtered findings only” labels subset scope and keeps full-report denominator labels.

- **HTML:** self-contained, no scripts/remote assets; print-friendly summary, profile/version, score/coverage, categories, ranked findings, evidence, methodology, exclusions, sources and timestamps.
- **JSON:** versioned normalized contract, hashes, reasons, exact scoring inputs and evidence relationships.
- **CSV:** assessment/instance rows with parent-scoring flag, profile/ID/title/category/severity/status/provenance/observed/expected/weight/evaluated/reason/time. Correct UTF-8/quoting; neutralize untrusted formula prefixes `=`, `+`, `-`, `@` and leading control characters.

Redact hostname, username/SID, domain, IPs, volume IDs and user paths by default. Provide preview and explicit Include device identifiers switch; secrets never export. Safe download filenames, no arbitrary server path. Pattern `reconspace-benchmark-YYYYMMDD-HHMMSS-profile.ext`. Clearly indicate assessment time, not current-state assurance.

### 10.7 Accessibility acceptance

Target WCAG 2.2 AA: keyboard focus, semantic headings, labeled controls, ≥44 px primary targets, icons/text beyond color, 4.5:1 normal-text and 3:1 large-text/control contrast, reduced motion and polite progress. Verify actual inherited color combinations. Screen readers hear score, denominator, coverage and mode without interpreting charts. Test keyboard-only scan/filter/review/export, 320 px, 200% zoom, high contrast and reduced motion.

## 11. API, concurrency and performance

### 11.1 Backend contracts

New routes under `/api/benchmark`; require `X-ReconSpace-Token`, exact loopback Host validation and same-origin checks on mutations. No-store responses, no wildcard CORS, no token/full-evidence logs. Validate JSON types and 256 KiB body limit. GET never starts scans or changes settings.

| Method / path | Request | Response |
|---|---|---|
| GET `/profiles` | none | Manifests, compatibility and content coverage |
| POST `/scans` | profile IDs, evidence mode, include_elevated, current-user scope | 202 scan ID/status URL; 409 conflict |
| GET `/scans/{id}` | none | State, phase, counts, elapsed, provisional summary, report ID |
| POST `/scans/{id}/cancel` | empty object | 202; preserve partial terminal report |
| GET `/reports/{id}` | optional pagination/filter | Immutable report/page; full totals separate from filtered totals |
| POST `/reports/{id}/export` | format/redaction/optional subset | Safe download stream |
| POST `/plans` | report ID, assessment IDs | Dry-run hash/expiry, eligible/blocked actions |
| GET `/plans/{id}` | none | Immutable reviewable plan/current state |
| POST `/plans/{id}/review` | plan hash, explicitly acknowledged action IDs and impact flags | Release B: session-bound one-use review token, expires in 60 seconds; only after fresh precondition validation |
| POST `/plans/{id}/apply` | hash, review token, idempotency key | Release B: 202 transaction ID; 409 drift/expiry; 403 forbidden |
| GET `/transactions/{id}` | none | Action progress, verification and rollback state |
| POST `/transactions/{id}/rollback-preview` | empty object | Fresh inverse plan using the same review/apply flow |

Error envelope: `{error:{code,message,retryable,details},request_id}`. Codes: 400 invalid request, 403 unauthorized/forbidden, 404 unknown ID, 409 conflict/drift, 413 excessive body, 422 unsupported context, 503 unavailable helper. Sanitize details. Protect sensitive GETs as strongly as POSTs.

The review endpoint is called only by the explicit confirmation control, never on drawer open or preview creation. The token prevents replay and binds reviewed content; it is not a substitute for session authentication, trusted code or Windows authorization. Consume it atomically when starting apply. Repeated requests with the same idempotency key return the original transaction; a reused token with another key is rejected. Release A does not register review/apply/transaction mutation routes. A separate executable writer module introduced in release B owns approved mutations; discovery collectors never gain write capabilities.

Dedicated `BenchmarkState` lock/immutable snapshots; never hold locks across CIM/subprocess work. Initially one benchmark scan per machine; coordinate expensive providers with storage scanning. Poll 500 ms while active, back off when hidden, stop when terminal. Keep last five reports or 25 MiB, whichever first, in session memory. Persistent history is explicit opt-in; exports/journals have separate retention.

### 11.2 Performance budgets

Reference measurement: documented Windows 11 24H2, ≥4 logical cores, 16 GB RAM, SSD; record hardware/VM, provider/rule count and mode. At least 30 cold-provider and 100 warm runs, p50/p95/failures/per-provider costs. Define cold as fresh process/provider-cache condition and disclose OS cache status.

| Stage | Target, not a measured claim |
|---|---|
| Pure evaluation of 350 collected registry assertions | p95 ≤15 ms |
| Registry collection/normalization | p95 ≤100 ms |
| Warm quick standard audit | p50 ≤0.5 s aspirational; launch p95 ≤2 s |
| Cold standard audit | p95 ≤5 s excluding UAC wait |
| Elevated/full audit | p95 ≤15 s excluding UAC wait |
| UI feedback / filters | ≤100 ms at start and for 500-row interactions |

Default provider timeout 3 s, maximum 10 s; scan budget 30 s excluding UAC wait. Unfinished rules receive timeout/cancel reasons and a partial report. Isolate hung COM/WMI work in bounded worker processes; thread cancellation alone is insufficient. Initially at most four workers, two CIM provider groups concurrently. No one-PowerShell-process-per-rule design.

Cross-scan evidence reuse disabled by default; nonzero declared freshness must show collection time. Reuse freely within scan under proper context keys. Remediation verification always bypasses affected caches. Measure collection, evaluation, export and render separately. Reduce quick-profile scope transparently if necessary, never silently skip checks to meet latency claims.

## 12. Delivery backlog and validation

| Milestone | Owner role | Deliverables | Exit criteria |
|---|---|---|---|
| M0 | Content + engine | Contracts, manifests, source/default evidence ledger, packaging path | No guessed IDs; all requirement counts accounted for; reject executable/unknown schema fields |
| M1 | Engine | Collectors, pure evaluator, score math, fixtures | State matrix, missing/denied, instances/dedup and scoring examples pass |
| M2 | Backend + Windows | Isolated state/helper, APIs, cancellation/timeouts, resources | Read-only invariant, UAC refusal and alternate-admin SID cases pass |
| M3 | UI | Components, exports, redaction, print layout | Accessibility, filter invariance, export parity and all error/empty states pass |
| M4 | QA + release | Verified packs, Windows matrix, docs/packaging | Required suite/build checks pass; gaps disclosed; root launcher serves assets |
| M5 | Windows + security reviewer | Allowlisted writer, journals, restore integration | Failure injection, drift, replay and rollback tests pass before release B |

No marketing rule-count commitment until M0 reconciliation. Every content change needs source/hash, rationale, build-specific default evidence, expected fixtures, mapping review and remediation review where relevant.

### 12.1 Test matrix

- Evaluator: explicit pass/fail; known secure/insecure default; unknown default; denial/wrong type; timeout/conflict; unsupported edition/build; pending restart; all/any propagation; malformed/deep catalog; no fallback on error.
- Scoring: zero denominator/weight, all elevated/all inapplicable, mixed severity, 87.5%/80% example, grade boundaries, category aggregation, duplicates/multiple volumes, cancelled scans, filters independent of score.
- Context: Windows 11 Home/Pro/Enterprise 24H2 and explicitly supported newer builds; Windows 10 compatibility; x64/ARM64 where claimed; fresh/upgraded; standard/admin/alternate admin; standalone/domain/hybrid/MDM; VM/physical.
- Providers: Defender active/passive/disabled; healthy/unhealthy/stale third-party registration; no Security Center; HVCI configured/not running; all firewall profiles; denied audit policy; LSA/SAM metadata; BitLocker suspended/encrypting/locked; non-English Windows.
- Security: unauthorized/foreign-origin requests, Host/DNS rebinding, token leaks, imported HTML injection, CSV formulas, apply replay, arbitrary collector/recipe IDs, excessive JSON, malformed IPC, helper identity mismatch, catalog tampering.
- Recovery: UAC cancel, hung providers, mid-scan cancel, stale plans, denied writes, tamper protection, required restart, crash after each journal stage, unavailable restore point, rollback conflict/partial failure.
- UI/export: keyboard, responsive accordion, copy fallback, redaction preview, print, denominator parity, pagination/selection, previous-report retention, imported reports never executable.

Use fixture unit tests across platforms; Windows integration and all remediation tests run on disposable VMs with snapshots. No live host mutation to validate this PRD. Product release checks run from `Source/`: repository tests, package resources, portable build and release-manifest validation. This document delivery needs structure/link/JSON validation, not unrelated runtime tests.

### 12.2 Definition of done and outstanding evidence

Release A: every selected requirement visible as automated/manual/unimplemented/excluded; every PASS evidenced; unknown cannot pass; strict/effective modes clearly named; reproducible score/coverage; read-only scans; UI/exports meet §10; root launcher `App/` distribution includes the feature.

Before pack publication resolve exact CIS v3 artifact/title/membership/usage rights, STIG release, SCT ZIP hash, validated defaults per build/edition/install context, the 47 unexplained research outcomes, measured privilege fractions and latency distributions. These bounded content tasks do not block core/UI implementation. Writing this PRD does not mean they were verified.

## 13. “Imagine Future” exploration

### 13.1 AI-assisted security co-pilot

Drawer action **Explain this finding**, report action **Prioritize next steps**. Ground answers in evidence, rationale, standard/version and uncertainty. For example, explain disabled RDP NLA risk while acknowledging reachability was not measured. Show citations; never equate a failed setting with compromise or invent exploitation.

Reuse existing AI advisor after data preview/redaction. Local models can work offline; remote providers require explicit sharing opt-in. Treat evidence strings as untrusted data, not instructions. AI cannot create executable recipes, call helpers, approve plans or alter scores. Gate release on explanation correctness, uncertainty and data-leakage fixtures.

### 13.2 One-click posture profiles

One click selects/previews a coordinated versioned plan; it does not bypass review, UAC or rollback.

| Preset | Intent | Constraints |
|---|---|---|
| Maximum Privacy | Minimize supported optional diagnostics, advertising and suggestions | Explain edition/service limits; preserve updates/protection |
| Hardened Workstation | Stronger supported protections and explicit policy where appropriate | Surface driver/app/remote-work impact; verified actions/rollback only |
| Safe Gaming Low-Latency | Review startup/background work and supported performance settings | Preserve Defender/firewall/VBS by default; latency claims require separate measured benchmarks |
| Developer Mode | Preserve WSL/Hyper-V/containers/package managers/dev servers | Per-tool justified exceptions, not broad security disabling |

Resolve conflicts and organizational policy before review. Predicted score gains are estimates; actual gains require rescan. Store intended baseline separately from observation. Restore previous configuration uses the same journal-backed review flow.

### 13.3 Continuous posture drift / tray agent

Optional per-user tray agent, installed only after opt-in. Start with daily/read-only checks and delayed post-boot scans plus debounced relevant events. No persistent elevated service until separately justified/threat-modeled; no repeated background UAC prompts.

Compare same control/catalog/scope. Separate configuration drift, runtime drift, catalog changes, OS upgrades and unavailable evidence. A new benchmark is not evidence somebody disabled protection. Group meaningful new high-risk failures, offer snooze/explanation, never auto-remediate. Bounded local history, user retention, no telemetry. Measure idle CPU, wakeups, memory, battery impact and false alerts before release.

## 14. Decisions and non-goals

Decisions: read-only default; explicit effective/conformance interpretations; separate privacy score; neutral privilege gaps with coverage; no guessed defaults; pinned versions; standard-library runtime; offline scans; isolated elevation; immutable evidence; reviewed plans; exact rollback rather than reset-to-default assumptions.

Non-goals for A/B: full certification, fleet management, domain remediation, malware/exploit scanning, secrets collection, generic scripting, weakening security for gaming, automatic app removal, cloud uploading, persistent privileged agent and synthetic performance benchmarks. Privacy/bloat inventory does not assert every optional app is harmful.

## 15. Sources and provenance

Repository reviewed: supplied research, root README/launcher/CONTRIBUTING, `Source/SAFETY.md`, `Source/pyproject.toml`, and `Source/reconspace/{webapp.py,audit_health.py,debloat.py,assets/care.css}`. Live research experiments were not rerun. Proposed paths/APIs are design outputs, not claims of existing implementation.

- **[S1]** [CIS Windows Desktop Benchmarks](https://www.cisecurity.org/benchmark/microsoft_windows_desktop): official catalog; requested v3 is pinned historical scope, exact v3 content not imported.
- **[S2]** [Microsoft baseline support](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/get-support-for-security-baselines) and [Windows 11 24H2 baseline announcement](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-24h2-security-baseline/4252801): version context; capture exact package hash during ingestion.
- **[S3]** [Defender compatibility](https://learn.microsoft.com/microsoft-365/security/defender-endpoint/microsoft-defender-antivirus-compatibility): active/passive/disabled distinctions and coexistence.
- **[S4]** [Enable memory integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity): configured versus running and verification guidance.
- **[S5]** [Checkpoint-Computer](https://learn.microsoft.com/en-us/powershell/module/Microsoft.PowerShell.Management/checkpoint-computer?view=powershell-5.1): restore-point limitations including daily creation restriction.
- **[S6]** [DISA STIG library](https://www.cyber.mil/stigs/downloads/): authoritative artifact source; no revision inferred from mirrors.
- **[S7]** [CIS downloads](https://resources.cisecurity.org/benchmarks) and [non-member terms](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products): free PDF access does not establish product integration rights; review applicable terms.
- **[S8]** [Microsoft System Policy CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system): diagnostic-data support and edition-aware semantics.

Source discovery checked 2026-11-02. Full benchmark procedures and build-specific default evidence require M0 ingestion/review. Performance budgets, coverage thresholds, grades, APIs and sequencing are explicit design decisions unless identified as supplied research measurements.

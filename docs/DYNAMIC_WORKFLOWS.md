# ADK Runbooks Dynamic Workflows

Run three zero-cloud Antigravity Dynamic Workflows against ADK Runbooks to audit `SKILL.md` hygiene at high fan-out, attribute evaluation regressions through a verified quality loop, and draft structurally validated Chronicle SIEM YARA-L 2.0 detection rules while keeping parent context compact.

---

## Quick start: copy-paste invocations

All three workflows operate on local repository files with zero cloud credentials and zero MCP server setup.

### Antigravity App (saved `/<name>` commands vs. ad-hoc `/run-workflow`)

Antigravity discovers saved workspace workflows from `.agents/workflows/` once you trust the workspace. Invoke saved workflows directly by slash command name with a JSON arguments object (`/<workflow_name> {...}`), which is distinct from ad-hoc `/run-workflow <task description>` runs that generate a one-off script on the fly.

1. **Audit 12 `SKILL.md` files in parallel (`adk_skill_hygiene_audit`)**:

   ```text
   /adk_skill_hygiene_audit {"skills_root": "skills", "categories": ["detection", "irps", "triage"], "max_skills": 12, "max_in_flight": 4, "worker_model": "flash", "report_path": "/tmp/adk_skill_hygiene_report.md"}
   ```

2. **Triage evaluation regressions (`adk_eval_trajectory_triage`)**:

   ```text
   /adk_eval_trajectory_triage {"dataset_path": "evals/datasets/production_regressions.json", "max_scenarios": 4, "max_in_flight": 4, "worker_model": "flash", "report_path": "/tmp/adk_eval_flywheel_brief.md"}
   ```

3. **Draft and validate Chronicle SIEM YARA-L 2.0 rules (`adk_yaral2_detection_pipeline`)**:

   ```text
   /adk_yaral2_detection_pipeline {"threat_report_path": "/tmp/threat_brief.md", "max_tdos": 2, "candidates": 2, "max_repair_rounds": 2, "report_path": "/tmp/adk_yaral2_rulebook.md"}
   ```

### Headless Antigravity CLI

Define every shell variable before expanding it in commands.

> [!CAUTION]
> `--dangerously-skip-permissions` disables interactive tool approval prompts. Use it only inside an isolated sandbox, container, or dedicated non-production test workspace, and never against untrusted repositories or production hosts.

```bash
WORKTREE_DIR="/path/to/adk_runbooks"
REPORT_DIR="/tmp/adk_workflow_reports"
THREAT_REPORT_FILE="$REPORT_DIR/sample_threat_brief.md"
ANTIGRAVITY_CLI="${ANTIGRAVITY_CLI:-agy}"
mkdir -p "$REPORT_DIR"

cat > "$THREAT_REPORT_FILE" << 'EOF'
Adversary launches encoded PowerShell from winword.exe and beacons externally over TCP/443 within 5 minutes, then runs rundll32.exe comsvcs.dll MiniDump against LSASS. Dropped loader contains static PE .rdata bytes 4D 5A 90 00 ?? ?? 53 45 43 4F 50 53.
EOF

# 1. High-fan-out 12-skill hygiene audit
"$ANTIGRAVITY_CLI" \
  -p "Call run_workflow with ScriptPath=\"$WORKTREE_DIR/workflows/adk_skill_hygiene_audit/workflow.py\", Cwd=\"$WORKTREE_DIR\", Args={\"skills_root\":\"skills\",\"categories\":[\"detection\",\"irps\",\"triage\"],\"max_skills\":12,\"max_in_flight\":4,\"worker_model\":\"flash\",\"report_path\":\"$REPORT_DIR/skill_hygiene.md\"}." \
  --dangerously-skip-permissions \
  --output-format stream-json \
  --add-dir "$WORKTREE_DIR" \
  --add-dir "$REPORT_DIR"

# 2. Eval trajectory failure attribution
"$ANTIGRAVITY_CLI" \
  -p "Call run_workflow with ScriptPath=\"$WORKTREE_DIR/workflows/adk_eval_trajectory_triage/workflow.py\", Cwd=\"$WORKTREE_DIR\", Args={\"dataset_path\":\"evals/datasets/production_regressions.json\",\"max_scenarios\":4,\"max_in_flight\":4,\"worker_model\":\"flash\",\"report_path\":\"$REPORT_DIR/eval_triage.md\"}." \
  --dangerously-skip-permissions \
  --output-format stream-json \
  --add-dir "$WORKTREE_DIR" \
  --add-dir "$REPORT_DIR"

# 3. Chronicle SIEM YARA-L 2.0 detection pipeline
"$ANTIGRAVITY_CLI" \
  -p "Call run_workflow with ScriptPath=\"$WORKTREE_DIR/workflows/adk_yaral2_detection_pipeline/workflow.py\", Cwd=\"$WORKTREE_DIR\", Args={\"threat_report_path\":\"$THREAT_REPORT_FILE\",\"max_tdos\":2,\"candidates\":2,\"max_repair_rounds\":2,\"report_path\":\"$REPORT_DIR/yaral2_rulebook.md\"}." \
  --dangerously-skip-permissions \
  --output-format stream-json \
  --add-dir "$WORKTREE_DIR" \
  --add-dir "$REPORT_DIR"
```

---

## Chronicle SIEM YARA-L 2.0 vs. standard YARA

All ADK Runbooks workflows and Python validators keep two distinct detection technologies strictly separate:

- **Chronicle SIEM YARA-L 2.0** detects behavioral activity across structured Unified Data Model (UDM) event streams (`PROCESS_LAUNCH`, `NETWORK_CONNECTION`, `NETWORK_DNS`, `FILE_CREATION`, `REGISTRY_MODIFICATION`, `USER_LOGIN`, `USER_RESOURCE_ACCESS`, `RESOURCE_CREATION`). Valid YARA-L 2.0 rules use `rule <identifier>`, `meta:`, `events:`, optional `match:` and `outcome:`, `condition:`, and optional `options:` sections over qualified `$var.<udm.path>` fields. Note that values such as `GCP_CLOUDAUDIT` and `KUBERNETES_AUDIT` are `metadata.log_type` identifiers, not `metadata.event_type` enums.
- **Standard YARA** scans static binary files, dropped payloads, or memory images for hex byte sequences and ASCII/wide strings using `strings:` sections (for example `$sig = { 4D 5A 90 00 }`).

Standard YARA file signatures are out of scope for Chronicle SIEM rules. `adk_yaral2_detection_pipeline` separates static binary signatures into `out_of_scope_yara_signatures` during Turn 1 extraction, and `adk_runbooks_flow.validate_yaral2_structure` rejects any draft containing standard YARA `strings:` sections or file-matching hex/modifier syntax while preserving valid YARA-L `nocase` modifiers.

---

## Architecture and workflow suite

Each workflow orchestrates isolated child agents from a Python script and places deterministic Python checks at the input and output boundaries. The shared `"library": true` module `workflows/adk_runbooks_flow/adk_runbooks_flow.py` has zero dependency on internal `advanced` modules; it builds directly on Python stdlib `asyncio` (`asyncio.Semaphore`, `asyncio.gather`, `asyncio.wait_for`) and the core public `run_workflow` runtime functions (`agent`, `parallel`, `pipeline`, `call_tool`, `log`, `phase`, `ToolError`, `WORKSPACES`). Single-caller JSON schemas are co-located inside each workflow script.

| Component | Path | Core pattern | Deterministic Python boundary gate |
| :--- | :--- | :--- | :--- |
| `adk_runbooks_flow` | `workflows/adk_runbooks_flow/` | Shared library (`"library": true`, stdlib `asyncio` + public `run_workflow` API) imported by all three workflows and offline pytest | `with_timeout`, `capped_map`, `fault_tolerant_candidates`, `verify_artifact`, safe workspace I/O (`read_file_text` with 800-line and 46,080-byte pagination, `write_report`, `resolve_workspace_path`, `make_nonce_fence`), `audit_skill_static`, `compute_frontmatter_overlaps`, `validate_yaral2_structure`, `filter_containment_targets` |
| `adk_skill_hygiene_audit` | `workflows/adk_skill_hygiene_audit/` | Python static pre-scan -> capped parallel `flash` worker map -> persistent 2-turn `Lead Runbook Auditor` sign-off (with explicit `report_changed` boolean) | `audit_skill_static` separates blocking repo-contract `issues` (`skills/registry.py` contract, `network.ip`, SQL `IN (`, IDE pseudo-tools, ambiguous bare `YARA`) from non-blocking compression/style `advisories` (> 350 words, > 50 lines, Mermaid `sequenceDiagram`, `${VAR}`, IMDS strings); `compute_frontmatter_overlaps` strips boundary cues before TF-IDF scoring |
| `adk_eval_trajectory_triage` | `workflows/adk_eval_trajectory_triage/` | Local dataset load (list, wrapper object, or dict-of-dicts) + in-repo skill index check -> fault-tolerant parallel `flash` investigators -> `adk_runbooks_flow.verify_artifact` rubric gate (with 1 corrective revision) | Rejects symlink and traversal paths outside the repo; `filter_containment_targets` enforces block-wins filtering over RFC-1918/loopback/link-local/multicast/reserved IPs, CIDR supernets, `localhost`, and signed OS LOLBins without blocking clean hostnames or URLs; refuses to write `report_path` if containment safety verification fails |
| `adk_yaral2_detection_pipeline` | `workflows/adk_yaral2_detection_pipeline/` | Persistent 2-turn `YARA-L 2.0 Architect` -> TDO-isolated `capped_map(..., return_exceptions=True)` with per-TDO `fault_tolerant_candidates` -> bounded `pipeline()` repair loop -> Turn 2 Architect sign-off | `validate_yaral2_structure` masks `/.../` regex literals, enforces section ordering and balanced `{}` braces, rejects duplicate sections, any `network.ip`, SQL `IN (`, bare aliases, unqualified UDM paths in `events:`, and standard YARA `strings:` or hex/file modifiers |

### Fault tolerance and safety invariants

1. **No sibling cancellation on worker or TDO faults.** `adk_runbooks_flow.capped_map(..., return_exceptions=True)` runs each item under an `asyncio.Semaphore(max_in_flight)` and `with_timeout` via `asyncio.gather(..., return_exceptions=True)`. All three workflows use `return_exceptions=True` across their parallel fan-outs (per-skill, per-scenario, and per-TDO), degrading any timed-out or crashing item into an explicit `INCOMPLETE_NEEDS_REVIEW` record while every healthy sibling completes.
2. **Fault-tolerant candidate pooling with preference ranking and shuffle.** `adk_runbooks_flow.fault_tolerant_candidates` runs candidate authors concurrently with exception capture and timeout guards on candidates, judge, and fallback. When `prefer_fn` is provided (as in `adk_yaral2_detection_pipeline`), zero-structural-error drafts automatically outrank broken drafts. If only one top survivor remains, the judge call is skipped. If two or more tied top survivors remain, they are shuffled before invoking the Judge to eliminate position bias, falling back cleanly if the judge errors. When zero survive, an explicit fallback runs once before raising `AdkWorkflowError`.
3. **Public-API artifact verification and safety write gating.** `adk_runbooks_flow.verify_artifact` replaces internal verification helpers using a standard schema-constrained `agent(...)` call wrapped in `with_timeout`. In `adk_eval_trajectory_triage`, if containment safety verification fails after revision (or errors while blocked targets exist), the workflow refuses to write `report_path` (`report_written: false`); if only non-safety rubric criteria fail, it writes the file with an explicit `> WARNING: UNVERIFIED DRAFT` header.
4. **Repo-contract errors vs. compression advisories.** `audit_skill_static` aligns blocking `issues` (`passed_static: false`) with `skills/registry.py` and `tests/test_all_skills_validity.py` (valid YAML frontmatter, `Use when` description prefix, `<= 250` chars, OKF `type: Skill` / `title: "Skill: ..."` / `generated.{by, at}`, matching directory name/category, headings, plus hard defects such as `network.ip`, SQL `IN (`, IDE pseudo-tools, and ambiguous bare `YARA`). Style and length checks (> 350 words, > 50 non-empty lines, Mermaid `sequenceDiagram`, `${VAR}` placeholders, IMDS/ADC references) emit non-blocking `advisories`. Workers cannot downgrade a skill with `passed_static: false` to `PASS`.
5. **Entity-kind-aware, block-wins containment filtering.** `filter_containment_targets` blocks RFC-1918, loopback, link-local, multicast, unspecified, and reserved IPv4/IPv6 ranges (including IPv4-mapped, 6to4, Teredo, IPv4 supernets broader than `/8`, `ip:port`, `[ipv6]:port`, URLs targeting blocked hosts, and `localhost`), plus signed OS LOLBins (`SIGNED_OS_LOLBINS`, normalized across quotes, NTFS ADS streams, and extensionless/versioned names) only for binary/file/process/path/hash/unknown kinds. Clean hostnames, domains, and non-local URLs remain allowed, and any blocking match wins if a target appears multiple times.
6. **Compact stdout across all three workflows.** When `report_path` is written (`report_written: true`), all three workflows write the full Markdown report via `write_report` and print a compact JSON summary via `emit_compact_summary` (clearing `report_markdown`, `brief`, or `rulebook_markdown` to `""`, emitting `report_path` and `report_bytes`, and omitting duplicate full rule or review bodies), keeping parent tool results small. Untrusted skill text, dataset records, and threat briefs are wrapped in randomized per-run nonce fences (`make_nonce_fence`).

---

## Live benchmark highlights

Measured end-to-end in isolated headless Antigravity CLI sessions (`n = 1` per arm; full methodology, Trial 1 vs. Trial 2 profiling, threats to validity, and token breakdowns live in [Dynamic Workflows vs. Single-Agent Benchmark Report](benchmarks/dynamic_workflows_vs_single_agent.md)):

- **12-skill audit (`adk_skill_hygiene_audit` Trial 2 vs. single agent, `n = 1`)**: **267.31s** wall-clock (**223.15s** workflow) vs. **329.75s** single agent (**-18.9% faster** on this single run), cutting parent tool-result bytes by **87.7%** (**168,857 B -> 20,741 B**) and parent transcript bytes by **82.9%** (**235,870 B -> 40,298 B**) with exact Python static counts (`0` incomplete workers). This wall-clock delta is confounded by five simultaneous differences (`flash` worker tier, 9 of 12 files truncated at the 8,192-byte inline worker slice covering 57.7% of raw bytes while Python scanned 100%, Python static pre-checks, a 10 KB report cap vs. 30.8 KB baseline, and post-hoc tuning on the same slice) and consumed **3.34x** more uncached input tokens (**+233.9%**) across cold child contexts.
- **Eval regression triage (`adk_eval_trajectory_triage`, single-arm telemetry, no single-agent baseline)**: **333.01s** wall-clock (**276.48s** workflow) over 4 scenarios from `evals/datasets/production_regressions.json`; all 4 parallel `flash` investigators stayed within the 8-read tool budget (`33s-52s` each), isolated **313,747 B** of child tool reads against **46,907 B** in the parent, and passed verification on Attempt 1.
- **YARA-L 2.0 detection pipeline (`adk_yaral2_detection_pipeline`, single-arm telemetry, no single-agent baseline)**: **276.60s** wall-clock (**229.82s** workflow) across 2 behavioral TDOs and 1 static `.rdata` PE signature section (2 static standard YARA signatures); excluded both static standard YARA signatures into `out_of_scope_yara_signatures`, survived `2/2` candidates per TDO with judge selection, passed Python `validate_yaral2_structure` with **0 repair rounds**, and received Turn 2 approval from the same persistent `YARA-L 2.0 Architect` conversation.

See also [ADR 0001: Ship ADK Runbooks dynamic workflows with fault-tolerant fan-out and deterministic Python gates](adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md).

---

## Syncing `.agents/workflows/` and running offline tests

Author all workflow edits under `workflows/` only, then mirror regular file copies (zero symlinks) into `.agents/workflows/` for workspace discovery and run the offline pytest suite inside your activated Python virtual environment (`source venv/bin/activate`, matching the Quick Start in [README.md](../README.md)):

```bash
WORKTREE_DIR="/path/to/adk_runbooks"
cd "$WORKTREE_DIR"

# Mirror workflows/ to .agents/workflows/ as regular files and verify sync
python3 -B scripts/sync_workspace_workflows.py --sync
python3 -B scripts/sync_workspace_workflows.py --check

# Run offline workflow unit, end-to-end, schema, and static hygiene tests
python3 -B -m pytest tests/workflows -v

# Run existing repository skill validity and registry tests
python3 -B -m pytest tests/test_all_skills_validity.py tests/test_skill_registry.py -v
```

`pytest.ini` defaults `testpaths` to `evals/tests`, so pass `tests/workflows` explicitly when running workflow tests. GitHub Actions runs these exact checks on pull requests and pushes to `main` via `.github/workflows/workflow-tests.yml` with pinned dependencies (`pytest==8.3.5`, `jsonschema==4.23.0`, `pyyaml==6.0.2`). Before deploying locally validated YARA-L 2.0 rules to production, verify compilation against a test Google SecOps tenant (for example tenant ID `12345678-4321-abcd-ef01-234567890abc`).

---

## `Args` schema reference

All three workflow manifests enforce `"additionalProperties": false` (unknown arguments fail schema validation).

### `adk_skill_hygiene_audit`

| Argument | Type | Default | Constraints | Description |
| :--- | :--- | :--- | :--- | :--- |
| `skills_root` | `string` | `"skills"` | `minLength: 1` | Path to the skills root directory containing `<category>/<skill>/SKILL.md` files (resolved inside the workspace root; symlinks and workspace escapes are rejected). |
| `categories` | `array<string>` | omitted (all) | Item `minLength: 1` | Optional list of category subdirectory names under `skills_root` to audit (for example `["triage", "detection", "hunting"]`). When omitted or empty, all categories are scanned. |
| `max_skills` | `integer` | `16` | `1` to `100` | Maximum number of deterministically sorted `SKILL.md` files to audit. |
| `max_in_flight` | `integer` | `6` | `1` to `12` | Maximum number of per-skill review worker agents running concurrently. |
| `overlap_threshold` | `number` | `0.35` | `0.0` to `1.0` | Minimum TF-IDF cosine similarity threshold over positive `SKILL.md` frontmatter trigger clauses to flag as a frontmatter routing collision. |
| `worker_model` | `string` | `"flash"` | `inherit`, `flash_lite`, `flash`, `pro` | Model tier for isolated per-skill review worker agents. |
| `worker_timeout_seconds` | `integer` | `480` | `60` to `1800` | Per-skill worker and Lead Runbook Auditor timeout in seconds. Timed-out or failed workers are recorded as `INCOMPLETE_NEEDS_REVIEW` without cancelling siblings. |
| `worker_tool_budget` | `integer` | `4` | `1` to `20` | Hard cap on total tool calls each per-skill worker may make (prompts inline static findings, rival overlap, and bounded skill text so workers normally use zero tool calls). |
| `agent_type` | `string` | `"self"` | `minLength: 1` | Agent type (`type_name`) used for per-skill workers and the persistent `Lead Runbook Auditor`. |
| `report_path` | `string` | omitted | `minLength: 1` | Optional file path where the Markdown hygiene audit report is written via `call_tool("write_file")`. Relative paths resolve inside the workspace root. |

### `adk_eval_trajectory_triage`

| Argument | Type | Default | Constraints | Description |
| :--- | :--- | :--- | :--- | :--- |
| `dataset_path` | `string` | `"evals/datasets/production_regressions.json"` | `minLength: 1` | Workspace-relative or absolute path to the evaluation dataset JSON file (top-level list, dict-of-dicts mapping, or object wrapping `scenarios`, `eval_cases`, or `regressions`). |
| `max_scenarios` | `integer` | `8` | `1` to `40` | Maximum number of scenarios to triage in parallel (one investigator agent per scenario). |
| `max_in_flight` | `integer` | `4` | `1` to `10` | Maximum number of scenario attribution agents running concurrently. |
| `worker_model` | `string` | `"flash"` | `inherit`, `flash_lite`, `flash`, `pro` | Model tier for per-scenario attribution agents. |
| `investigator_timeout_seconds` | `integer` | `480` | `60` to `1800` | Per-scenario investigator timeout in seconds. Timed-out or failed investigators never cancel siblings; their scenario is recorded as `INCOMPLETE_NEEDS_REVIEW`. |
| `investigator_tool_budget` | `integer` | `8` | `3` to `30` | Maximum number of local file read tool calls each per-scenario attribution agent may perform before calling `finish`. |
| `agent_type` | `string` | `"self"` | `minLength: 1` | Agent type (`type_name`) for scenario attribution, Flywheel brief synthesis, and verification agents. |
| `report_path` | `string` | omitted | `minLength: 1` | Optional absolute or workspace-relative path where the Markdown Flywheel remediation brief is written via `write_file` (refused if containment safety verification fails). |

### `adk_yaral2_detection_pipeline`

Requires at least one of `threat_report` or `threat_report_path` (`"anyOf": [{"required": ["threat_report"]}, {"required": ["threat_report_path"]}]`).

| Argument | Type | Default | Constraints | Description |
| :--- | :--- | :--- | :--- | :--- |
| `threat_report` | `string` | omitted | required if `threat_report_path` omitted (`anyOf`) | Inline threat intelligence report text used to extract Chronicle SIEM YARA-L 2.0 Threat Detection Opportunities. |
| `threat_report_path` | `string` | omitted | required if `threat_report` omitted (`anyOf`) | Path to a threat intelligence report file read via `call_tool("read_file")`. |
| `max_tdos` | `integer` | `2` | `1` to `8` | Maximum number of behavioral Threat Detection Opportunities to extract and implement as Chronicle SIEM YARA-L 2.0 UDM event rules. |
| `candidates` | `integer` | `2` | `1` to `4` | Number of candidate YARA-L 2.0 rules to draft per opportunity using `fault_tolerant_candidates`. |
| `max_repair_rounds` | `integer` | `2` | `0` to `4` | Maximum staged `pipeline()` repair rounds for rules failing deterministic YARA-L 2.0 structural checks or self-reported validation. |
| `candidate_timeout_seconds` | `integer` | `480` | `60` to `1800` | Per-step timeout in seconds for Architect turns, candidate authoring, judging, fallback, and repair rounds. |
| `worker_model` | `string` | `"inherit"` | `inherit`, `flash_lite`, `flash`, `pro` | Model tier for candidate authoring and staged repair worker agents. |
| `agent_type` | `string` | `"self"` | `minLength: 1` | Agent type (`type_name`) for the persistent Architect, candidate, judge, and repair agents. |
| `report_path` | `string` | omitted | `minLength: 1` | Optional file path where the validated Chronicle SIEM YARA-L 2.0 Markdown rulebook is written via `write_file` (relative paths resolve against the workspace root). |

Run three zero-cloud Antigravity Dynamic Workflows (`/run-workflow`) against ADK Runbooks to audit `SKILL.md` hygiene at high fan-out, attribute evaluation regressions through a verified quality loop, and draft structurally validated Chronicle SIEM YARA-L 2.0 detection rules while keeping parent context clean.

---

## Quick start: copy-paste invocations

All three workflows operate on local repository files with zero cloud credentials and zero MCP server setup.

### Antigravity App (`/run-workflow`)

1. **Audit 12 `SKILL.md` files in parallel (`adk_skill_hygiene_audit`)**:

   ```text
   /run-workflow adk_skill_hygiene_audit {"skills_root": "skills", "categories": ["detection", "irps", "triage"], "max_skills": 12, "max_in_flight": 4, "worker_model": "flash", "report_path": "/tmp/adk_skill_hygiene_report.md"}
   ```

2. **Triage evaluation regressions (`adk_eval_trajectory_triage`)**:

   ```text
   /run-workflow adk_eval_trajectory_triage {"dataset_path": "evals/datasets/production_regressions.json", "max_scenarios": 4, "max_in_flight": 4, "worker_model": "flash", "report_path": "/tmp/adk_eval_flywheel_brief.md"}
   ```

3. **Draft and validate Chronicle SIEM YARA-L 2.0 rules (`adk_yaral2_detection_pipeline`)**:

   ```text
   /run-workflow adk_yaral2_detection_pipeline {"threat_report_path": "/tmp/threat_brief.md", "max_tdos": 2, "candidates": 2, "max_repair_rounds": 2, "report_path": "/tmp/adk_yaral2_rulebook.md"}
   ```

### Headless Antigravity CLI

Define all shell variables before expanding them:

```bash
WORKTREE_DIR="/path/to/adk_runbooks"
REPORT_DIR="/tmp/adk_workflow_reports"
ANTIGRAVITY_CLI="${ANTIGRAVITY_CLI:-antigravity}"
mkdir -p "$REPORT_DIR"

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
THREAT_REPORT_FILE="$REPORT_DIR/sample_threat_brief.md"
cat > "$THREAT_REPORT_FILE" << 'EOF'
Adversary launches encoded PowerShell from winword.exe and beacons externally over TCP/443 within 5 minutes, then runs rundll32.exe comsvcs.dll MiniDump against LSASS. Dropped loader contains static PE .rdata bytes 4D 5A 90 00 ?? ?? 53 45 43 4F 50 53.
EOF

"$ANTIGRAVITY_CLI" \
  -p "Call run_workflow with ScriptPath=\"$WORKTREE_DIR/workflows/adk_yaral2_detection_pipeline/workflow.py\", Cwd=\"$WORKTREE_DIR\", Args={\"threat_report_path\":\"$THREAT_REPORT_FILE\",\"max_tdos\":2,\"candidates\":2,\"max_repair_rounds\":2,\"report_path\":\"$REPORT_DIR/yaral2_rulebook.md\"}." \
  --dangerously-skip-permissions \
  --output-format stream-json \
  --add-dir "$WORKTREE_DIR" \
  --add-dir "$REPORT_DIR"
```

---

## Chronicle SIEM YARA-L 2.0 vs. standard YARA

All ADK Runbooks workflows and Python validators enforce a strict boundary between two different detection technologies:

- **Chronicle SIEM YARA-L 2.0** detects behavioral activity across structured Unified Data Model (UDM) telemetry streams (`PROCESS_LAUNCH`, `NETWORK_CONNECTION`, `NETWORK_DNS`, `USER_LOGIN`). Valid YARA-L 2.0 rules use `rule <identifier>`, `meta:`, `events:`, optional `match:` and `outcome:`, and `condition:` blocks over explicit `$var.<udm.path>` fields.
- **Standard YARA** scans static binary files, dropped payloads, or memory images for hex byte sequences and ASCII strings using `strings:` blocks (for example `$sig = { 4D 5A 90 00 }`).

Standard YARA file signatures are out of scope for Chronicle SIEM rules. `adk_yaral2_detection_pipeline` separates static binary signatures into `out_of_scope_yara_signatures` during Turn 1 extraction, and `adk_runbooks_flow.validate_yaral2_structure` rejects any draft that includes standard YARA `strings:` syntax.

---

## Architecture and workflow suite

Each workflow orchestrates isolated child agents from a Python script and places deterministic Python checks at the input and output boundaries. The shared `"library": true` module `workflows/adk_runbooks_flow/adk_runbooks_flow.py` supplies fault-tolerant orchestration helpers, static validators, containment safety filters, and strict JSON Schema contracts.

| Component | Path | Core pattern | Deterministic Python boundary gate |
| :--- | :--- | :--- | :--- |
| `adk_runbooks_flow` | `workflows/adk_runbooks_flow/` | Shared library (`"library": true`) imported by all three workflows and offline pytest | `capped_map`, `fault_tolerant_candidates`, `audit_skill_static` (RB-01..RB-07), `compute_frontmatter_overlaps`, `validate_yaral2_structure`, `filter_containment_targets`, strict JSON Schemas |
| `adk_skill_hygiene_audit` | `workflows/adk_skill_hygiene_audit/` | Python static pre-scan -> capped parallel `flash` worker map -> persistent 2-turn `Lead Runbook Auditor` sign-off | Exact RB-01..RB-07 counts (350-word / 50-line budgets, Mermaid bloat, `${VAR}` placeholders, `OR network.ip` and SQL `IN (`, IMDS/credential strings, YARA-L 2.0 vs. standard YARA clarity) plus TF-IDF cosine overlap detection |
| `adk_eval_trajectory_triage` | `workflows/adk_eval_trajectory_triage/` | Local dataset load + skill index pre-check -> fault-tolerant parallel `flash` investigators -> `advanced.verify` rubric gate (with 1 corrective revision) | Verifies referenced `skills/**/SKILL.md` paths locally; strips RFC-1918/loopback/link-local/multicast/reserved IPs and signed OS LOLBin hashes/binaries without blocking hostnames or domains |
| `adk_yaral2_detection_pipeline` | `workflows/adk_yaral2_detection_pipeline/` | Persistent 2-turn `YARA-L 2.0 Architect` -> parallel per-TDO `fault_tolerant_candidates` -> bounded `pipeline()` repair loop -> Turn 2 Architect sign-off | `validate_yaral2_structure` enforces `rule`, `events:`, and `condition:`, rejecting `OR network.ip`, SQL `IN (`, bare UDM search aliases inside `events:`, and standard YARA `strings:` blocks |

### Fault tolerance and safety invariants

1. **No sibling cancellation on worker faults.** `adk_runbooks_flow.capped_map(..., return_exceptions=True)` wraps each item with `advanced.with_timeout` and bounded concurrency (`max_in_flight`). A timed-out or failing worker degrades cleanly into an explicit `INCOMPLETE_NEEDS_REVIEW` record while every healthy sibling completes.
2. **Fault-tolerant candidate pooling replaces `advanced.best_of`.** `adk_runbooks_flow.fault_tolerant_candidates` runs candidate authors concurrently with exception capture. When two or more candidates survive, one Judge agent picks the winner (clamping out-of-range indices safely). When one candidate survives, it skips the judge call. When zero survive, it runs an explicit fallback once before raising `AdkWorkflowError`.
3. **Entity-kind-aware containment filtering.** `filter_containment_targets` blocks non-containable IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, multicast, reserved) and signed OS LOLBins (`SIGNED_OS_LOLBINS` such as `rundll32.exe`, `powershell.exe`, `cmd.exe`, `svchost.exe`) only when `kind == "hash"` or matching a signed OS binary basename. It never blocks a `hostname` or `domain` merely because a LOLBin ran on that host.
4. **Compact stdout for parent context isolation.** When `report_path` is written (`report_written: true`), `adk_skill_hygiene_audit` writes the full Markdown report to disk and emits a compact JSON summary (`report_bytes`, `report_markdown: ""`, compact per-skill review summaries), keeping parent tool results small.

---

## Live benchmark highlights

Measured end-to-end in isolated headless Antigravity CLI sessions (full methodology, Trial 1 vs. Trial 2 profiling data, token counts, and honest tradeoffs live in [Dynamic Workflows vs. Single-Agent Benchmark Report](benchmarks/dynamic_workflows_vs_single_agent.md)):

- **12-skill audit (`adk_skill_hygiene_audit` vs. single agent)**: **267.31s** wall-clock (**223.15s** workflow) vs. **329.75s** single agent (**-18.9% faster**), cutting parent tool-result bytes by **87.7%** (**168,857 B -> 20,741 B**) and parent transcript bytes by **82.9%** (**235,870 B -> 40,298 B**) while reporting exact deterministic RB-01..RB-07 counts (`49` static issues across `12/12` skills, `0` incomplete workers).
- **Eval regression triage (`adk_eval_trajectory_triage`)**: **333.01s** wall-clock (**276.48s** workflow) over 4 scenarios from `evals/datasets/production_regressions.json`; all 4 parallel `flash` investigators stayed strictly within the 8-read tool budget (`33s-52s` each), isolated **313,747 B** of child tool reads against **46,907 B** in the parent, and passed `advanced.verify` on Attempt 1.
- **YARA-L 2.0 detection pipeline (`adk_yaral2_detection_pipeline`)**: **276.60s** wall-clock (**229.82s** workflow) across 2 behavioral TDOs and 1 static `.rdata` PE signature; excluded both static standard YARA signatures into `out_of_scope_yara_signatures`, survived `2/2` candidates per TDO with judge selection, passed Python `validate_yaral2_structure` with **0 repair rounds**, and received Turn 2 approval from the same persistent `YARA-L 2.0 Architect` conversation card.

See also [ADR 0001: Ship ADK Runbooks dynamic workflows with fault-tolerant fan-out and deterministic Python gates](adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md).

---

## Syncing `.agents/workflows/` and running offline tests

Author all workflow edits under `workflows/` only, then mirror regular file copies (zero symlinks) into `.agents/workflows/` for workspace discovery and run the offline pytest suite:

```bash
WORKTREE_DIR="/path/to/adk_runbooks"
cd "$WORKTREE_DIR"

# Mirror workflows/ to .agents/workflows/ as regular files and verify sync
python3 -B scripts/sync_workspace_workflows.py --sync
python3 -B scripts/sync_workspace_workflows.py --check

# Run offline workflow unit, end-to-end, schema, and static hygiene tests
.venv/bin/python -B -m pytest tests/workflows -v

# Run existing repository skill validity and registry tests
.venv/bin/python -B -m pytest tests/test_all_skills_validity.py tests/test_skill_registry.py -v
```

Remember that `pytest.ini` defaults `testpaths` to `evals/tests`, so pass `tests/workflows` explicitly when running workflow tests. Before deploying locally validated YARA-L 2.0 rules to production, verify compilation against a test Google SecOps tenant (for example tenant ID `12345678-4321-abcd-ef01-234567890abc`).

---

## `Args` schema reference

### `adk_skill_hygiene_audit`

| Argument | Type | Default | Constraints | Description |
| :--- | :--- | :--- | :--- | :--- |
| `skills_root` | `string` | `"skills"` | `minLength: 1` | Path to the skills root directory containing `<category>/<skill>/SKILL.md` files (resolved relative to workflow working directory if not absolute). |
| `categories` | `array<string>` | omitted (all) | Item `minLength: 1` | Optional list of category subdirectory names under `skills_root` to audit (for example `["detection", "irps", "triage"]`). |
| `max_skills` | `integer` | `16` | `1` to `100` | Maximum number of deterministically sorted `SKILL.md` files to audit. |
| `max_in_flight` | `integer` | `6` | `1` to `12` | Maximum number of per-skill review worker agents running concurrently. |
| `overlap_threshold` | `number` | `0.35` | `0.0` to `1.0` | Minimum TF-IDF cosine similarity threshold over frontmatter `description` fields to flag as a routing collision. |
| `worker_model` | `string` | `"flash"` | `inherit`, `flash_lite`, `flash`, `pro` | Model tier for isolated per-skill review worker agents. |
| `worker_timeout_seconds` | `integer` | `480` | `60` to `1800` | Per-skill worker timeout in seconds; timed-out or failed workers record as `INCOMPLETE_NEEDS_REVIEW` without cancelling siblings. |
| `worker_tool_budget` | `integer` | `4` | `1` to `20` | Hard cap on tool calls each per-skill worker may make (prompts inline static findings, rival overlap, and bounded skill text so workers normally use zero tool calls). |
| `agent_type` | `string` | `"self"` | `minLength: 1` | Agent type (`type_name`) for per-skill workers and the persistent `Lead Runbook Auditor`. |
| `report_path` | `string` | omitted | optional | Optional file path where the verified Markdown hygiene audit report is written via `call_tool("write_file")`. |

### `adk_eval_trajectory_triage`

| Argument | Type | Default | Constraints | Description |
| :--- | :--- | :--- | :--- | :--- |
| `dataset_path` | `string` | `"evals/datasets/production_regressions.json"` | `minLength: 1` | Workspace-relative or absolute path to the evaluation dataset JSON file (top-level list or object wrapping `scenarios`, `eval_cases`, or `regressions`). |
| `max_scenarios` | `integer` | `8` | `1` to `40` | Maximum number of scenarios to triage in parallel (one investigator agent per scenario). |
| `max_in_flight` | `integer` | `4` | `1` to `10` | Maximum number of scenario attribution agents running concurrently. |
| `worker_model` | `string` | `"flash"` | `inherit`, `flash_lite`, `flash`, `pro` | Model tier for per-scenario attribution agents. |
| `investigator_timeout_seconds` | `integer` | `480` | `60` to `1800` | Per-scenario investigator timeout in seconds; failed or timed-out investigators record as `INCOMPLETE_NEEDS_REVIEW` without cancelling siblings. |
| `investigator_tool_budget` | `integer` | `8` | `3` to `30` | Maximum local file-read tool calls each per-scenario investigator may make before calling `finish`. |
| `agent_type` | `string` | `"self"` | `minLength: 1` | Agent type (`type_name`) for scenario attribution and remediation brief synthesis agents. |
| `report_path` | `string` | omitted | `minLength: 1` | Optional path where the verified Markdown remediation brief is written via `call_tool("write_file")`. |

### `adk_yaral2_detection_pipeline`

| Argument | Type | Default | Constraints | Description |
| :--- | :--- | :--- | :--- | :--- |
| `threat_report` | `string` | omitted | optional | Inline threat intelligence report text used to extract Chronicle SIEM YARA-L 2.0 Threat Detection Opportunities. |
| `threat_report_path` | `string` | omitted | optional | Optional file path to a threat intelligence report read via `call_tool("read_file")` (provide either `threat_report` or `threat_report_path`). |
| `max_tdos` | `integer` | `2` | `1` to `8` | Maximum number of behavioral Threat Detection Opportunities to extract and draft as Chronicle SIEM YARA-L 2.0 UDM rules. |
| `candidates` | `integer` | `2` | `1` to `4` | Number of candidate YARA-L 2.0 rules drafted per TDO through `fault_tolerant_candidates`. |
| `max_repair_rounds` | `integer` | `2` | `0` to `4` | Maximum staged `pipeline()` repair rounds for rules failing deterministic `validate_yaral2_structure` checks or self-reported validation. |
| `candidate_timeout_seconds` | `integer` | `480` | `60` to `1800` | Per-candidate timeout in seconds passed to `fault_tolerant_candidates`. |
| `worker_model` | `string` | `"inherit"` | `inherit`, `flash_lite`, `flash`, `pro` | Model tier for candidate authoring and staged repair worker agents. |
| `agent_type` | `string` | `"self"` | `minLength: 1` | Agent type (`type_name`) for the persistent `YARA-L 2.0 Architect`, candidate, judge, and repair agents. |
| `report_path` | `string` | omitted | optional | Optional file path where the validated Chronicle SIEM YARA-L 2.0 Markdown rulebook is written via `call_tool("write_file")`. |

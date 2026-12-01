# Dynamic workflows vs. single-agent live benchmark report

Running `adk_skill_hygiene_audit` across 12 real ADK Runbooks `SKILL.md` files finished in **267.31 seconds** (223.15 seconds inside `run_workflow`), beating an equivalent single-agent audit (**329.75 seconds**) by **18.9%** while cutting parent tool-result context by **87.7%** (from **168,857 bytes** down to **20,741 bytes**) and parent transcript size by **82.9%** (from **235,870 bytes** down to **40,298 bytes**). All three workflows (`adk_skill_hygiene_audit`, `adk_eval_trajectory_triage`, and `adk_yaral2_detection_pipeline`) executed live against repository files with zero cloud credentials, zero MCP servers, and zero incomplete workers.

This benchmark also documents a live defect-and-fix cycle: Trial 1 of `adk_skill_hygiene_audit` ran **87.69 seconds slower** than the single agent (**417.44s** vs. **329.75s**) because of unbounded synthesis prose, redundant Turn 2 report re-emission, and 102 KB stdout truncation. Fixing those three bottlenecks cut Trial 2 workflow duration by **39.1%** (**366.42s -> 223.15s**) and cut parent tool-result bytes by **75.4%** (**84,268 B -> 20,741 B**).

---

## Measurement methodology

Every arm ran sequentially and uncontended on the same Linux workstation against `/usr/local/google/home/dandye/Projects/adk_runbooks__worktrees/workflows__dynamic-adk-runbooks` using the same headless Jetski CLI binary (`/google/bin/releases/jetski-devs/tools/cli --dangerously-skip-permissions --output-format stream-json`).

To keep measurements exact and isolated:

1. Each arm received a fresh, empty `HOME` directory under the conversation scratch directory so parent and child `transcript_full.jsonl` files never collided across runs.
2. Outer Python monotonic wall-clock timers (`time.monotonic()`) measured total process duration alongside CLI `duration_seconds` and `run_workflow` step duration from `stream-json` events.
3. A post-run parser read every `transcript_full.jsonl` file in each arm's isolated `HOME`, separating the parent conversation from child workflow conversations and summing exact file bytes, tool-result bytes (`GENERIC` and tool output steps), tool-call counts, and model token counts (`input_tokens`, `cache_read_tokens`, `output_tokens`).
4. Both arms in the headline comparison audited the exact same 12 real `SKILL.md` files (totaling **153,689 raw bytes** on disk) and wrote their Markdown audit reports to the scratch directory so repository files stayed unmodified.

### Why the 12-skill slice uses `["detection", "irps", "triage"]`

The repository contains 63 `SKILL.md` files across 8 categories: `skills/detection/` has 4 files and `skills/triage/` has 5 files (9 files combined). Adding `skills/irps/` (4 files) yields 13 deterministically sorted skills, which `max_skills: 12` caps to exactly 12 real files:

- `skills/detection/` (4): `detection-as-code-rule-tuning`, `detection-as-code-workflows`, `detection-engineering-coverage-evaluation`, `detection-rule-validation-tuning`
- `skills/irps/` (4): `compromised-user-account-response`, `malware-incident-response`, `phishing-response`, `ransomware-response`
- `skills/triage/` (4 of 5): `basic-endpoint-triage-isolation`, `cloud-vulnerability-triage`, `malware-triage`, `suspicious-login-triage`

---

## Headline benchmark: 12-skill hygiene audit vs. single agent

Both workflow trials ran `adk_skill_hygiene_audit` with `categories: ["detection", "irps", "triage"]`, `max_skills: 12`, `max_in_flight: 4`, and `worker_model: "flash"`. The single-agent baseline received the exact same 12 paths and RB-01 through RB-07 plus semantic audit criteria in one conversation with `run_workflow` and subagents forbidden.

| Metric | Single agent (`skill_sa`) | Workflow Trial 1 (`skill_wf`) | Workflow Trial 2 (`skill_wf_t2`, fixed) | Trial 2 vs. single agent | Trial 2 vs. Trial 1 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| End-to-end wall-clock (s) | 329.75 | 417.44 | **267.31** | **-18.9% (-62.44s)** | **-36.0% (-150.13s)** |
| CLI duration (s) | 316.03 | 408.51 | **257.99** | **-18.4% (-58.04s)** | **-36.8% (-150.52s)** |
| `run_workflow` step duration (s) | N/A | 366.42 | **223.15** | N/A | **-39.1% (-143.27s)** |
| Parent `transcript_full.jsonl` (bytes) | 235,870 | 107,103 | **40,298** | **-82.9% (5.85x smaller)** | **-62.4% (2.66x smaller)** |
| Parent tool-result bytes | 168,857 | 84,268 | **20,741** | **-87.7% (8.14x smaller)** | **-75.4% (4.06x smaller)** |
| Parent tool calls | 14 (`read_file` x12, `write_file` x1, `run_command` x1) | 3 (`run_workflow` x1, `read_file` x2) | **2** (`run_workflow` x1, `read_file` x1) | -12 parent tool calls | -1 parent read |
| Parent input + cache tokens | 299,870 (101,864 + 198,006) | 127,296 (37,683 + 89,613) | **78,567** (45,162 + 33,405) | **-73.8% (3.82x fewer)** | -38.3% |
| Parent output tokens | 42,549 | 4,548 | **3,774** | **-91.1% (11.27x fewer)** | -17.0% |
| Child agents spawned | 0 | 13 (12 `flash` + 1 Lead Auditor) | **13** (12 `flash` + 1 Lead Auditor) | +13 isolated contexts | Unchanged |
| Child-isolated transcript bytes | 0 | 419,542 | **294,636** | 294.6 KB offloaded | -29.8% |
| Child input + cache + output tokens | 0 | 411,076 (318,126 + 10,872 + 82,078) | **364,137** (294,931 + 10,872 + 58,334) | Higher aggregate fleet tokens (mostly `flash`) | -11.4% |
| Combined parent + child tokens | 342,419 (all default tier) | 542,920 | 446,478 (262,268 on `flash`) | +30.4% total tokens; 58.7% shifted to `flash` | -17.8% |
| Incomplete workers | N/A | 0 / 12 | **0 / 12** | 100% completion | Unchanged |
| Deterministic RB-01..RB-07 counts | Estimated (`~1,650`, `~1,450`, etc.) | Exact (49 static issues across 12/12) | **Exact** (49 static issues across 12/12) | Exact counts + TF-IDF overlap check | Unchanged |
| Worker / semantic findings caught | 12/12 skills failing; 7 clusters | 49 static + 56 worker findings; Turn 2 verified | **49 static + 62 worker findings; Turn 2 verified** | Comparable depth with structured schemas | +6 worker findings |
| Written report size (bytes) | 30,774 | 40,877 | **10,258** (53 lines) | Concise table-driven | **-74.9% (3.98x smaller)** |

### Trial 1 defects diagnosed and fixed for Trial 2

Live profiling of Trial 1 caught three concrete defects that offline unit tests could not expose because offline tests mock LLM generation latency and report length:

1. **Turn 2 redundant report re-emission (99 seconds, 15,318 output tokens wasted).** In Trial 1, `_build_turn2_prompt` re-inlined the full 40,877-byte Turn 1 report (`49,685` input bytes) and forbade `"UNCHANGED"`, forcing the persistent `Lead Runbook Auditor` to copy-paste the entire report verbatim even when `verified=True` and `missing_items=[]`. Stopping Turn 2 report re-inlining and enabling the `"UNCHANGED"` fast-path cut Turn 2 from **99s -> 21s (-78.8%)**, Turn 2 input from **49,685 B -> 7,965 B (-84.0%)**, Turn 2 output from **15,318 -> 2,794 tokens (-81.8%)**, and the `finish` payload from **42,155 B -> 737 B (57x smaller)**.
2. **Unbounded Turn 1 synthesis prose (213 seconds, 29,518 output tokens).** All 12 parallel `flash` skill workers finished in just **54 seconds total** (9s to 21s each, 1 turn each, zero extra tool calls). The persistent `Lead Runbook Auditor` alone consumed **312s of 366.4s (85.1%)** in Trial 1 because Turn 1 had no report size cap. Adding compact JSON serialization and a `<= 150 lines / <= 10 KB` table-driven Markdown format cut Turn 1 from **213s -> 150s** and shrunk the final report from **40,877 B -> 10,258 B** while keeping every skill's exact word count, line count, and RB-XX rule ID intact.
3. **Stdout payload truncation breaking parent context isolation (102,245 bytes -> 2 parent `read_file` calls).** Trial 1 printed the full 41 KB `report_markdown` and 40 KB `reviews` array to stdout even when `report_written=True`, triggering output truncation and pouring **84,268 bytes** of tool results back into the parent conversation. Clearing `report_markdown` in printed JSON when `report_written=True`, adding `report_bytes`, and compacting printed `reviews` shrunk total workflow output from **102,245 B -> 19,894 B** (`14,816 B` JSON) and cut parent tool-result bytes to **20,741 B**.

### Honest tradeoff analysis

Dynamic workflows are not free on every axis. These measurements show both wins and costs:

- **Parent context isolation wins decisively.** Offloading 12 files (`153.7 KB` raw) to isolated `flash` workers reduced parent tool-result bytes by **87.7%** (**168.9 KB -> 20.7 KB**) and parent output tokens by **91.1%** (**42,549 -> 3,774**). A parent conversation running multi-hour engineering work stays clean instead of carrying 169 KB of untrusted runbook text on every subsequent turn.
- **Aggregate token volume is higher in the workflow arm.** Summing parent plus all 13 child agents, Trial 2 consumed **446,478 total tokens** versus **342,419 total tokens** for the single agent (+30.4%). However, **262,268 tokens (58.7%)** ran on the lighter `flash` tier (`gemini-4-hydrogen-tiered` in this environment) across 12 independent 9s-20s workers, whereas 100% of the single agent's tokens ran on the heavier default tier.
- **Deterministic Python pre-checks beat LLM estimation.** Python `audit_skill_static` reported exact word and line counts across all 12 skills (`49` total RB-01..RB-07 issues; `0` passed static) and computed exact TF-IDF cosine overlaps (`0` pairs >= `0.35`). Without a Python pre-check, the single agent fell back to approximate word counts that drifted 10% to 15% on large files (`~1,450` vs. exact `1,700` on `compromised-user-account-response`; `~2,000` vs. exact `2,261` on `phishing-response`) and could not compute cosine similarity.
- **Bounded 8 KB worker slices trade full-tail recall for predictable latency.** Four oversized IRP files (`15.6 KB` to `22.8 KB`) exceeded `adk_skill_hygiene_audit`'s `8,192`-byte inline slice for `flash` workers. Python still scanned 100% of each file statically, and the Lead Auditor explicitly flagged all four files for post-trim re-verification. The single agent read full raw files and caught late-file defects (such as duplicate Phase 6 and Phase 7 sections in the four IRPs) at the cost of 8.1x larger parent context and +62.4 seconds wall-clock.

---

## Live run 2: `adk_eval_trajectory_triage`

Executed live against `evals/datasets/production_regressions.json` (`12` total regression records) with `max_scenarios: 4`, `max_in_flight: 4`, and `worker_model: "flash"`.

| Metric | Measured value |
| :--- | :--- |
| End-to-end wall-clock / CLI / `run_workflow` step | **333.01s** / **322.79s** / **276.48s** |
| Exit status | `SUCCESS` (exit code `0`) |
| Python skill pre-check | Indexed **63** repo `SKILL.md` files; **4/4** referenced skills matched; **0** missing references |
| Child agents spawned | **6** (4 parallel `flash` investigators + 1 `Draft Flywheel Brief` + 1 `advanced.verify` verifier) |
| Parallel investigator wall-clock & budget adherence | **33s to 52s** across all 4 workers; every investigator made exactly **8** `read_file` calls + **1** `finish` call (100% adherence to `investigator_tool_budget: 8`) |
| Blame dispositions | `{"HARNESS": 4}` (`INS-PROGRESSIVE_-793D1A` / `PROGRESSIVE_DISCLOSURE_BYPASS` static binding of all 36 `WORKFLOW_TOOLS`) |
| Incomplete investigations | **0 / 4** (`incomplete_scenarios: []`) |
| Deterministic Python containment gate | `allowed_containment`: `["evil-phishing-domain.com", "admin_alex@corp.cymbal.org"]`; `blocked_containment`: `[]` |
| `advanced.verify` outcome | **`brief_verified: true` on Attempt 1** (`verify_attempts: 1`, 65s, 0 extra tool calls); all 4 rubric criteria passed (containment safety, incomplete section handling, Chronicle SIEM YARA-L 2.0 vs. standard YARA distinction, verified file paths only) |
| Context isolation (parent vs. children) | Parent transcript **65,575 B** (**46,907 B** tool-result bytes) vs. children **493,473 B** (**313,747 B** child tool-result bytes, **6.69x** isolated off the parent) |
| Token breakdown (in / cache / out) | Parent: `27,415 / 58,130 / 3,009`; Children (6): `230,333 / 474,444 / 64,145` |

### Observed behavior and tuning note

The four parallel `flash` investigators completed codebase inspection in ~52 seconds of wall-clock time while isolating **215,108 bytes** of file-read outputs inside their own conversations. The `Draft Flywheel Brief` agent spent 156 seconds (10 `read_file` calls, `98,431 B` isolated) grounding every repository citation before handing a 27,615-byte Markdown brief to `advanced.verify`, which approved it on the first attempt. Like Trial 1 of `adk_skill_hygiene_audit`, printing the full 27.8 KB `brief` field to stdout when `report_written=True` contributed ~28 KB of the parent's 46.9 KB tool-result footprint; omitting `brief` from printed stdout on write is a clean future optimization if even tighter parent budgets are needed.

---

## Live run 3: `adk_yaral2_detection_pipeline`

Executed live against a realistic threat intelligence brief (`UNC-4321 ShadowBeacon Enterprise Intrusion`) containing **2 behavioral TTPs** for Chronicle SIEM YARA-L 2.0 UDM telemetry (`PROCESS_LAUNCH`, `NETWORK_CONNECTION`, `NETWORK_DNS`) plus **1 static PE `.rdata` binary signature section** (hex sequence and ASCII mutex string belonging to standard YARA file scanning). Workflow arguments: `max_tdos: 2`, `candidates: 2`, `max_repair_rounds: 2`, `worker_model: "inherit"` (default).

| Metric | Measured value |
| :--- | :--- |
| End-to-end wall-clock / CLI / `run_workflow` step | **276.60s** / **267.71s** / **229.82s** |
| Exit status | `SUCCESS` (exit code `0`) |
| Child agents spawned | **7** (1 persistent 2-turn `YARA-L 2.0 Architect` + 4 parallel candidate authors + 2 `Judge Candidates` agents) |
| Behavioral TDOs extracted (Turn 1) | **2**: `TDO-1` (`encoded_powershell_staging_external_https_c2`), `TDO-2` (`rundll32_comsvcs_minidump_lsass_credential_access`) |
| Standard YARA signatures excluded | **2** static PE `.rdata` signatures (`4D 5A 90 00 ?? ?? ...` hex sequence and `"Global\\ShadowBeacon_v2_Loader"` ASCII string) placed in `out_of_scope_yara_signatures` |
| Candidate pool survival (`fault_tolerant_candidates`) | `TDO-1`: **2/2 survived** (136s, 141s parallel), judge (29s) picked candidate 0 (`used_judge: true`, `used_fallback: false`). `TDO-2`: **2/2 survived** (58s, 68s parallel), judge (24s) picked candidate 1 (`used_judge: true`, `used_fallback: false`) |
| Python structure gate (`validate_yaral2_structure`) | **0 initial errors** on both winning rules (`validated: true`); zero `OR network.ip`, zero SQL `IN (`, zero bare shorthand aliases in `events:`, zero standard YARA `strings:` blocks |
| Staged `pipeline()` repair rounds used | **0 / 2** (`total_repair_rounds_used: 0`) |
| Turn 2 persistent Architect sign-off | Reused same conversation card (`turns: 2`, `230.0s` total span); **`approved: true`**, `covered_tdo_ids: ["TDO-1", "TDO-2"]`, `out_of_scope_confirmed: true`, `issues: []` |
| Context isolation (parent vs. children) | Parent transcript **40,476 B** (**20,155 B** tool-result bytes) vs. children **97,526 B** across 7 isolated conversations |
| Token breakdown (in / cache / out) | Parent: `29,758 / 50,472 / 3,675`; Children (7): `72,560 / 69,012 / 58,768` |

### Why candidate selection mattered in live execution

For `TDO-1`, the judge selected candidate 0 over candidate 1 because candidate 0 enforced explicit temporal ordering (`$net.metadata.event_timestamp.seconds >= $proc.metadata.event_timestamp.seconds`), unified `NETWORK_CONNECTION` and `NETWORK_DNS` under one `$net` event variable, and excluded internal RFC-1918 destinations via `net.ip_in_range_cidr(...)`. For `TDO-2`, the judge selected candidate 1 because it guarded against empty `$host` match keys, used boundary-anchored process path matching, computed conditional `$risk_score` outcomes, and warned in tuning notes never to block signed OS binaries (`rundll32.exe`, `comsvcs.dll`). Both rules passed `validate_yaral2_structure` cleanly on initial output and received Turn 2 approval from the same persistent `YARA-L 2.0 Architect` conversation card.

---

## Summary across all three live workflows

| Workflow | Live scope | Wall-clock (s) | Workflow step (s) | Child agents | Parent tool-result bytes | Child transcript bytes | Incomplete / errors |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `adk_skill_hygiene_audit` (Trial 2) | 12 real `SKILL.md` files (`detection`, `irps`, `triage`), `flash` workers | 267.31 | 223.15 | 13 | 20,741 | 294,636 | 0 / 0 |
| `adk_eval_trajectory_triage` | 4 regression scenarios from `production_regressions.json`, `flash` workers | 333.01 | 276.48 | 6 | 46,907 | 493,473 | 0 / 0 |
| `adk_yaral2_detection_pipeline` | 2 behavioral TDOs + 1 static `.rdata` YARA exclusion, 2 candidates/TDO | 276.60 | 229.82 | 7 | 20,155 | 97,526 | 0 / 0 |

Related documentation:

- [Dynamic Workflows Guide](../DYNAMIC_WORKFLOWS.md)
- [ADR 0001: Ship ADK Runbooks dynamic workflows with fault-tolerant fan-out and deterministic Python gates](../adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md)

---
type: Architecture Decision
title: 'Ship ADK Runbooks dynamic workflows with fault-tolerant fan-out and deterministic Python gates'
description: 'Add three Antigravity Dynamic Workflows (skill hygiene audit, eval trajectory triage, and Chronicle SIEM YARA-L 2.0 detection pipeline) on a shared adk_runbooks_flow library using stdlib asyncio and public run_workflow functions to isolate worker and TDO failures, select candidates without position bias, and enforce static runbook, YARA-L 2.0, and containment gates in Python.'
status: accepted
date: '2026-11-30'
decision-makers:
- dandye
tags:
- dynamic-workflows
- run-workflow
- fault-tolerance
- deterministic-controllers
- skill-routing
- containment-safety
- yara-l-2
- secops
generated:
  by: agent/adk-integrator
  at: '2026-11-30T23:35:00Z'
verified:
- by: agent/fix-docs
  at: '2026-12-01T02:59:00Z'
  method: 'Cross-checked against workflows/adk_runbooks_flow/adk_runbooks_flow.py, all three workflow.json manifests, docs/benchmarks/dynamic_workflows_vs_single_agent.md, and .github/workflows/workflow-tests.yml; verified with python3 -B scripts/sync_workspace_workflows.py --check and python3 -B -m pytest tests/workflows tests/test_all_skills_validity.py tests/test_skill_registry.py -v'
stale_after: '2027-05-30'
sources:
- id: google_dynamicworkflows-2026
  resource: https://antigravity.google/docs/dynamic-workflows/
  title: 'Dynamic Workflows (/run-workflow)'
- id: schluntz_effectiveagents-2024
  resource: https://www.anthropic.com/research/building-effective-agents
  title: 'Building effective agents'
- id: google_okf-2026
  resource: https://github.com/open-knowledge-format/open-knowledge-format
  title: 'Open Knowledge Format (OKF): Specification and Reference Tooling (v0.3)'
- id: cochran_progressivedisclosure-2026
  resource: https://arxiv.org/abs/2607.04576v2
  title: 'Progressive Disclosure for LLM-Maintained Wiki Knowledge Bases: a Preregistered Ablation'
- id: barnes_opensec-2026
  resource: https://arxiv.org/abs/2601.21083v3
  title: 'OpenSec: Measuring Incident Response Agent Calibration Under Adversarial Evidence'
- id: yan_oneskilltoomany-2026
  resource: https://arxiv.org/abs/2610.11647
  title: 'One Skill Too Many: How Co-Installed Skills Conflict in Coding Agents'
- id: zhang_skillplusplus-2026
  resource: https://arxiv.org/abs/2611.00544v1
  title: 'Skill++: Towards Lifelong Agents via Routing-Aware Skill Refinement'
- id: liu_silent-instrument-errors-2026
  resource: https://arxiv.org/abs/2611.04399v1
  title: 'Silent Instrument Errors Reorder Agent Leaderboards'
- id: dai_statefence-2026
  resource: https://arxiv.org/abs/2611.02605v1
  title: 'StateFence: Task-State Protection Against Evidence-Chain Contamination in Blue-Team LLM Agents'
- id: kopp_madr-2018
  resource: https://adr.github.io/madr/
  title: 'Markdown Architectural Decision Records: Format and Tool Support'
  x-external: true
---

# Ship ADK Runbooks dynamic workflows with fault-tolerant fan-out and deterministic Python gates

## Context and problem statement

ADK Runbooks ships 63 modular `SKILL.md` runbooks under `skills/`, regression evaluation suites under `evals/datasets/`, and Chronicle SIEM detection engineering playbooks. Auditing a dozen runbooks, attributing failures across evaluation scenarios, or drafting and validating Chronicle SIEM YARA-L 2.0 rules inside a single agent conversation pools every file body, dataset trace, and intermediate draft into one context window.

Three empirical failure modes make single-conversation execution and prompt-only rules unreliable at this scale:

1. **Skill crowding and silent routing loss.** Yan et al. showed that co-installing a competing same-job skill reduces target skill invocation by 19.9 percentage points and erodes exclusive core-function fidelity by 9.4 percentage points when the rival opens first, while leaving binary task-completion rates unchanged[^yan_oneskilltoomany-2026]. Zhang et al. measured routing precision dropping from 92.5% to 36.4% across nine sessions of unmodified metadata growth, with substitution and crowding accounting for 87.5% of routing failures[^zhang_skillplusplus-2026].
2. **Silent evaluation and fan-out instrument faults.** Liu audited public agent leaderboards and found that dropped trajectories and silent grader mismatches shifted scores by 59 to 82 points without raising errors[^liu_silent-instrument-errors-2026]. In multi-agent workflows, naive `parallel()` fan-outs and non-fault-tolerant candidate selectors fail the opposite way: a single slow or failing child worker cancels every healthy sibling unless each worker boundary captures exceptions inline.
3. **Uncalibrated containment under untrusted evidence.** In OpenSec, all four evaluated frontier models detected the ground-truth threat when acting, yet still over-triggered containment at 45% to 82.5% episode false-positive rates, with GPT-5.2 acting at step 4.1 before gathering sufficient evidence[^barnes_opensec-2026]. StateFence showed that SOC agents need deterministic protection over actionable task state rather than blanket sanitization that strips needed indicators[^dai_statefence-2026].

Antigravity Dynamic Workflows run a Python orchestration script in a separate process, dispatching isolated child agents across `phase()`, `parallel()`, and `pipeline()` steps with JSON-schema-validated outputs[^google_dynamicworkflows-2026]. Placing deterministic Python checks before and after isolated child agents lets the repository scale audits, failure attribution, and rule authoring without inflating always-on prompt context or depending on internal runtime helpers.

## Decision drivers

* Depend strictly on Python stdlib `asyncio` and the core public `run_workflow` runtime functions (`agent`, `parallel`, `pipeline`, `call_tool`, `log`, `phase`, `ToolError`, `WORKSPACES`), with zero dependency on internal `advanced` modules.
* Isolate per-skill, per-scenario, and per-TDO context windows while bounding concurrency (`max_in_flight`) and timeouts so a single failing worker never cancels siblings and every incomplete unit appears explicitly as `INCOMPLETE_NEEDS_REVIEW`.
* Provide fault-tolerant candidate pooling that ranks zero-structural-error drafts first, skips the judge when only one top candidate survives, shuffles tied survivors before timeout-guarded judging to eliminate position bias, and invokes an explicit fallback path when zero survive.
* Enforce runbook repo-contract vs. compression-advisory checks, boundary-cue-aware TF-IDF frontmatter overlap detection, Chronicle SIEM YARA-L 2.0 structural rules, and entity-kind-aware block-wins containment filtering as unit-tested Python code rather than prompt reminders.
* Keep Chronicle SIEM YARA-L 2.0 (UDM event-stream detection rules) strictly separate from standard YARA (static or memory file and payload byte matching) across all rule drafts, validators, and reports.
* Keep Tier 1 context (`README.md` and skill frontmatter) compact so workflow logic loads on demand, following Cochran's progressive disclosure ablation where compact indexes matched baseline quality (`+0.01` on an 8-point scale) while cutting cost by 30% to 58% and cited reads by 31%[^cochran_progressivedisclosure-2026].
* Keep all three workflows runnable with zero cloud credentials or MCP servers and 100% testable offline under a deterministic fake `run_workflow` runtime.

## Considered options

* Keep single-agent skills and `evals/runner.py` only (status quo).
* Add standalone workflow scripts using bare `parallel()`, non-fault-tolerant candidate selection, internal runtime helpers, and prompt-only safety and syntax rules.
* Add three workspace dynamic workflows on a shared `adk_runbooks_flow` library built on stdlib `asyncio` and public `run_workflow` functions with sibling-isolated fan-out, fault-tolerant candidate pooling, public artifact verification, and deterministic Python gates (chosen).
* Build a separate hosted ADK orchestration service outside the repository workflow directory.

## Decision outcome

Chosen option: "Add three workspace dynamic workflows on a shared `adk_runbooks_flow` library built on stdlib `asyncio` and public `run_workflow` functions with sibling-isolated fan-out, fault-tolerant candidate pooling, public artifact verification, and deterministic Python gates", because it isolates context per item, works cleanly on public Antigravity runtimes without internal `advanced` imports, handles partial worker and TDO failures without silent drops or sibling cancellation, and executes safety and syntax checks as testable Python code with no external service to deploy.

Schluntz and Zhang separate predefined code-driven workflows from open-ended agents and recommend parallelization and evaluator-optimizer loops when subtasks are independent or have verifiable criteria[^schluntz_effectiveagents-2024]. Each component below places Python code at the input validation, routing, and output containment boundaries while restricting language models to review, attribution, drafting, and synthesis:

| Component | Orchestration pattern | Deterministic Python gate at the boundary |
| :--- | :--- | :--- |
| `adk_runbooks_flow` (`"library": true`) | Shared public-runtime library built on stdlib `asyncio` (`Semaphore`, `gather`, `wait_for`) and core `run_workflow` API, imported by all three workflows and offline pytest; single-caller schemas are co-located in each workflow | `AdkWorkflowError`, `AdkWorkflowTimeoutError`, `with_timeout`, `capped_map` (`return_exceptions=True`), `fault_tolerant_candidates` (`prefer_fn` ranking + shuffled judging), `verify_artifact`, safe workspace I/O (`resolve_workspace_path`, paginated `read_file_text`, `write_report`, `make_nonce_fence`, `emit_compact_summary`), `audit_skill_static`, `compute_frontmatter_overlaps`, `validate_yaral2_structure`, `SIGNED_OS_LOLBINS`, `is_non_containable_target`, `filter_containment_targets` |
| `adk_skill_hygiene_audit` | Python static pre-scan -> high-fan-out `flash` worker map (`capped_map(..., return_exceptions=True)`) -> persistent 2-turn `Lead Runbook Auditor` sign-off (explicit `report_changed` boolean) -> compact stdout on write | `audit_skill_static` separates blocking repo-contract `issues` (`skills/registry.py` and `tests/test_all_skills_validity.py` contract, `network.ip`, SQL `IN (`, IDE pseudo-tools, ambiguous bare `YARA`) from non-blocking compression/style `advisories` (> 350 words, > 50 lines, Mermaid `sequenceDiagram`, `${VAR}`, IMDS strings); `compute_frontmatter_overlaps` strips boundary cues before TF-IDF scoring |
| `adk_eval_trajectory_triage` | Local dataset load (list, wrapper object, or dict-of-dicts) and in-repo skill index check -> fault-tolerant parallel scenario attribution -> `adk_runbooks_flow.verify_artifact` rubric gate with 1-turn revision -> compact stdout on write | Rejects symlink and path traversal references outside the repo; `filter_containment_targets` enforces fail-safe block-wins filtering over RFC 1918, loopback, link-local, multicast, unspecified, reserved IPv4/IPv6 ranges (including CIDR supernets `< /8`, IPv4-mapped, 6to4, Teredo, `ip:port`, URLs, `localhost`) and normalized `SIGNED_OS_LOLBINS` without blocking clean hostnames or external URLs; refuses to write `report_path` when containment safety verification fails |
| `adk_yaral2_detection_pipeline` | Persistent 2-turn `YARA-L 2.0 Architect` -> TDO-isolated `capped_map(..., return_exceptions=True)` with per-TDO `fault_tolerant_candidates` (`prefer_fn` + shuffle) -> bounded `pipeline()` repair loop -> Turn 2 Architect sign-off -> compact stdout on write | `validate_yaral2_structure` masks `/.../` regex literals, enforces section order and balanced `{}` braces, rejects duplicate sections, any `network.ip`, SQL `IN (`, bare shorthand aliases, unqualified UDM field paths in `events:`, and standard YARA `strings:` or hex/file modifiers while permitting valid YARA-L `nocase`; Turn 1 separates standard YARA byte signatures into `out_of_scope_yara_signatures` |

Workspace discovery mirrors `workflows/` to `.agents/workflows/` as regular files using `scripts/sync_workspace_workflows.py` with zero symlinks (checking parent `.agents` symlinks, workspace containment, and stale extra directories) so trusted workspaces expose saved `/<workflow_name>` commands while keeping `workflows/` as the single authored source.

This record follows MADR[^kopp_madr-2018] with OKF v0.3 provenance frontmatter, where currency-gated verification requires `verified[].at >= generated.at`[^google_okf-2026].

### Consequences

* Good, because removing all internal `advanced` imports in favor of stdlib `asyncio` and `adk_runbooks_flow.verify_artifact` makes all three workflows portable across public Antigravity runtimes and verifiable offline with zero internal mocks.
* Good, because `capped_map(..., return_exceptions=True)` isolates faults at the per-skill, per-scenario, and per-TDO levels so one slow or crashing child agent never cancels healthy siblings, and every uncompleted item surfaces explicitly as `INCOMPLETE_NEEDS_REVIEW` instead of silently distorting counts[^liu_silent-instrument-errors-2026].
* Good, because `fault_tolerant_candidates` prioritizes zero-structural-error drafts via `prefer_fn`, skips unnecessary judge calls when one top candidate survives, shuffles tied survivors to remove position bias, wraps judging in `with_timeout`, and falls back deterministically when zero survive.
* Good, because containment filtering, `audit_skill_static` repo-contract vs. advisory separation, and YARA-L 2.0 structural checks run as pure-Python functions that unit tests pin directly, preventing unsafe containment recommendations (`10.128.0.2`, `127.0.0.1`, `8.0.0.0/5`, `::ffff:10.0.0.1`, validly signed `rundll32.exe`) without blocking clean hostnames or external URLs[^barnes_opensec-2026][^dai_statefence-2026].
* Good, because all three workflows run locally against repository files with zero cloud credentials or MCP server dependencies, emit compact JSON to stdout when writing `report_path`, and cut parent tool-result bytes by 87.7% (168,857 B to 20,741 B) and parent transcript bytes by 82.9% (235,870 B to 40,298 B) in the live 12-skill benchmark.
* Bad, because spawning cold child contexts trades prompt prefix caching for **+233.9% (3.34x)** higher uncached input tokens (**340,093** in Trial 2 vs. **101,864** in the single agent), drops cache-read reuse to **44,277** tokens (**11.5%** of input / **9.9%** of total tokens; **3.6%** inside cold child contexts) vs. **198,006** (**66.0%** of input) in the single agent, and raises combined output tokens by **+46.0%** (**62,108** vs. **42,549**); without per-tier uncached-input, cache-read, and output pricing splits, aggregate USD cost is not claimed.
* Bad, because the **8,192-byte** inline worker slice in `adk_skill_hygiene_audit` truncated **9 of 12 files (75.0%)** in the live benchmark (2 detection, 4 IRPs, 3 triage), dropping **64,977 of 153,689 raw bytes (42.3%)** from worker LLM reads while Python static analysis scanned 100% of every file. Moreover, the `-18.9%` Trial 2 wall-clock result (`267.31s` vs. `329.75s`) is an `n = 1` measurement confounded by model tier (`flash` workers), 57.7% worker byte coverage, Python pre-checks, a 10 KB report cap vs. 30.8 KB baseline (uncapped Trial 1 ran 26.6% slower at `417.44s`), and post-hoc tuning on the same 12-skill slice. See [`docs/benchmarks/dynamic_workflows_vs_single_agent.md`](../benchmarks/dynamic_workflows_vs_single_agent.md).
* Bad, because `SIGNED_OS_LOLBINS` and `validate_yaral2_structure` are deterministic static allow/block heuristics rather than a live Chronicle SIEM compiler; rules authored locally still require live compilation in a test Google SecOps tenant before production deployment.
* Neutral, because `.agents/workflows/` duplicates the files under `workflows/` as regular copies rather than symlinks, requiring contributors to run `scripts/sync_workspace_workflows.py --sync` after editing any workflow.

### Confirmation

Automated verification checks every invariant offline locally and in CI (`.github/workflows/workflow-tests.yml`, which pins `pytest==8.3.5`, `jsonschema==4.23.0`, and `pyyaml==6.0.2`) before merge:

```bash
python3 -B scripts/sync_workspace_workflows.py --check
python3 -B -m pytest tests/workflows tests/test_all_skills_validity.py tests/test_skill_registry.py -v
```

* `scripts/sync_workspace_workflows.py --check` confirms regular-file parity between `workflows/` and `.agents/workflows/`, rejects symlinks (including a symlinked `.agents` parent directory), and fails on stale extra directories or files.
* `tests/workflows/test_adk_workflows.py` executes `adk_runbooks_flow` unit tests and all three workflows end-to-end against `tests/workflows/fake_run_workflow_runtime.py` (`ast.PyCF_ALLOW_TOP_LEVEL_AWAIT`) with zero `advanced` module present in `sys.modules`. It asserts zero `advanced` imports across all workflow and test modules, sibling isolation under worker and TDO failures, `prefer_fn` judge-skip and shuffled judging in `fault_tolerant_candidates`, entity-kind-aware block-wins containment filtering, persistent 2-turn agent reuse, `verify_artifact` revision and safety write refusal, `pipeline()` repair exhaustion, `read_file` 800-line and 46,080-byte `ByteOffset` pagination, and static repository hygiene (zero symlinks, zero emojis, zero em-dashes, zero curly quotes, compliant RFC 4122 `-4321-abcd-` placeholder UUIDs, and valid mirror sync).
* `.github/workflows/workflow-tests.yml` runs the mirror sync check and full pytest suite (`tests/workflows`, `tests/test_all_skills_validity.py`, `tests/test_skill_registry.py`) on every pull request and push to `main` touching workflows, tests, skills, or documentation.

## Pros and cons of the options

### Keep single-agent skills and `evals/runner.py` only

* Good, because it introduces no new scripts or mirror directory to maintain and preserves single-session prefix caching.
* Bad, because auditing 12+ skills or multiple regression scenarios fills one context window, mixes untrusted text with policy rules, and lacks per-item failure isolation.

### Standalone scripts with bare `parallel()`, internal helpers, and prompt-only rules

* Good, because it gains per-item context isolation without a shared library.
* Bad, because internal `advanced` imports break on public Antigravity runtimes, one failing worker cancels sibling tasks, and prompt-only rules repeat the containment calibration and syntax drift documented in OpenSec[^barnes_opensec-2026].

### Three workflows on `adk_runbooks_flow` with deterministic Python gates

* Good, because stdlib `asyncio` fault tolerance, `verify_artifact`, boundary-cue-aware TF-IDF overlap detection, YARA-L 2.0 structural checks, and block-wins containment filtering live in one unit-tested module reused across workflows.
* Bad, because changes to shared helpers require re-running `scripts/sync_workspace_workflows.py --sync` to update the `.agents/workflows/` mirror.

### Separate hosted ADK orchestration service

* Good, because it supports scheduled background runs outside interactive sessions.
* Bad, because it requires separate deployment, authentication, and infrastructure for tasks that run directly on local repository files.

[^google_dynamicworkflows-2026]: Google Antigravity Team (2026). Dynamic Workflows (/run-workflow). https://antigravity.google/docs/dynamic-workflows/
[^schluntz_effectiveagents-2024]: Schluntz and Zhang (2024). Building effective agents. https://www.anthropic.com/research/building-effective-agents
[^google_okf-2026]: Hormati and Elbey (2026). Open Knowledge Format (OKF): Specification and Reference Tooling (v0.3). https://github.com/open-knowledge-format/open-knowledge-format
[^cochran_progressivedisclosure-2026]: Cochran (2026). Progressive Disclosure for LLM-Maintained Wiki Knowledge Bases: a Preregistered Ablation. https://arxiv.org/abs/2607.04576v2
[^barnes_opensec-2026]: Barnes (2026). OpenSec: Measuring Incident Response Agent Calibration Under Adversarial Evidence. https://arxiv.org/abs/2601.21083v3
[^yan_oneskilltoomany-2026]: Yan et al. (2026). One Skill Too Many: How Co-Installed Skills Conflict in Coding Agents. https://arxiv.org/abs/2610.11647
[^zhang_skillplusplus-2026]: Zhang et al. (2026). Skill++: Towards Lifelong Agents via Routing-Aware Skill Refinement. https://arxiv.org/abs/2611.00544v1
[^liu_silent-instrument-errors-2026]: Liu (2026). Silent Instrument Errors Reorder Agent Leaderboards. https://arxiv.org/abs/2611.04399v1
[^dai_statefence-2026]: Dai and Guerra-Manzanares (2026). StateFence: Task-State Protection Against Evidence-Chain Contamination in Blue-Team LLM Agents. https://arxiv.org/abs/2611.02605v1
[^kopp_madr-2018]: Kopp, Armbruster, and Zimmermann (2018). Markdown Architectural Decision Records: Format and Tool Support. https://adr.github.io/madr/

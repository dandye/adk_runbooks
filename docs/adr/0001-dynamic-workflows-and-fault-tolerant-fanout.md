---
type: Architecture Decision
title: 'Ship ADK Runbooks dynamic workflows with fault-tolerant fan-out and deterministic Python gates'
description: 'Add three /run-workflow scripts (skill hygiene audit, eval trajectory triage, and Chronicle SIEM YARA-L 2.0 detection pipeline) on a shared adk_runbooks_flow library that isolates worker failures, replaces non-fault-tolerant candidate pooling, and enforces static runbook, YARA-L 2.0, and containment gates in Python.'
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
- by: agent/adk-integrator
  at: '2026-12-01T00:23:45Z'
  method: 'Registry keys checked verbatim against origin/main:data/registry.yaml; paper claims checked against origin/main:wiki/papers; live benchmark numbers cross-checked against docs/benchmarks/dynamic_workflows_vs_single_agent.md; adr-audit --strict, sync_workspace_workflows.py --check, and pytest tests/workflows run'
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

ADK Runbooks ships more than 62 modular `SKILL.md` runbooks under `skills/`, regression evaluation suites under `evals/datasets/`, and Chronicle SIEM detection engineering playbooks. Auditing a dozen runbooks, attributing failures across evaluation scenarios, or drafting and validating Chronicle SIEM YARA-L 2.0 rules inside a single agent conversation pools every file body, dataset trace, and intermediate draft into one context window.

Three empirical failure modes make single-conversation execution and prompt-only rules unreliable at this scale:

1. **Skill crowding and silent routing loss.** Yan et al. showed that co-installing a competing same-job skill reduces target skill invocation by 19.9 percentage points and erodes exclusive core-function fidelity by 9.4 percentage points when the rival opens first, while leaving binary task-completion rates unchanged[^yan_oneskilltoomany-2026]. Zhang et al. measured routing precision dropping from 92.5% to 36.4% across nine sessions of unmodified metadata growth, with substitution and crowding accounting for 87.5% of routing failures[^zhang_skillplusplus-2026].
2. **Silent evaluation and fan-out instrument faults.** Liu audited public agent leaderboards and found that dropped trajectories and silent grader mismatches shifted scores by 59 to 82 points without raising errors[^liu_silent-instrument-errors-2026]. In multi-agent workflows, bare `parallel()` or `advanced.best_of()` calls fail the opposite way: a single slow or failing child worker cancels every healthy sibling unless each worker boundary catches exceptions inline.
3. **Uncalibrated containment under untrusted evidence.** In OpenSec, all four evaluated frontier models detected the ground-truth threat when acting, yet still over-triggered containment at 45% to 82.5% episode false-positive rates, with GPT-5.2 acting at step 4.1 before gathering sufficient evidence[^barnes_opensec-2026]. StateFence showed that SOC agents need deterministic protection over actionable task state rather than blanket sanitization that strips needed indicators[^dai_statefence-2026].

Antigravity Dynamic Workflows (`/run-workflow`) run a Python orchestration script in a separate process, dispatching isolated child agents across `phase()`, `parallel()`, and `pipeline()` steps with JSON-schema-validated outputs[^google_dynamicworkflows-2026]. Placing deterministic Python checks before and after isolated child agents lets the repository scale audits, failure attribution, and rule authoring without inflating always-on prompt context.

## Decision drivers

* Isolate per-skill, per-scenario, and per-TDO context windows while bounding concurrency (`max_in_flight`) and isolating timeouts so a single failing worker never cancels siblings and every incomplete unit appears explicitly as `INCOMPLETE_NEEDS_REVIEW`.
* Replace non-fault-tolerant `advanced.best_of()` with a fault-tolerant candidate pool that keeps surviving candidates, skips the judge when only one candidate survives, and invokes an explicit fallback path when zero survive.
* Enforce runbook hygiene (`RB-01` through `RB-07`), TF-IDF frontmatter overlap checks, Chronicle SIEM YARA-L 2.0 structural rules, and entity-kind-aware containment filtering as unit-tested Python code rather than free-form prompt reminders.
* Keep Chronicle SIEM YARA-L 2.0 (UDM event-stream detection rules) strictly separate from standard YARA (static or memory file and payload byte matching) across all rule drafts, validators, and reports.
* Keep Tier 1 context (`README.md` and skill frontmatter) compact so workflow logic loads on demand, following Cochran's progressive disclosure ablation where compact indexes matched baseline quality (`+0.01` on an 8-point scale) while cutting cost by 30% to 58% and cited reads by 31%[^cochran_progressivedisclosure-2026].
* Keep all three workflows runnable with zero cloud credentials or MCP servers and 100% testable offline under a deterministic fake `run_workflow` runtime.

## Considered options

* Keep single-agent skills and `evals/runner.py` only (status quo).
* Add standalone `/run-workflow` scripts using bare `parallel()`, bare `advanced.best_of()`, and prompt-only safety and syntax rules.
* Add three `/run-workflow` scripts on a shared `adk_runbooks_flow` library with fault-tolerant fan-out, fault-tolerant candidate pooling, and deterministic Python gates (chosen).
* Build a separate hosted ADK orchestration service outside the repository workflow directory.

## Decision outcome

Chosen option: "Add three `/run-workflow` scripts on a shared `adk_runbooks_flow` library with fault-tolerant fan-out, fault-tolerant candidate pooling, and deterministic Python gates", because it isolates context per item, handles partial worker failures without silent drops or sibling cancellation, and executes safety and syntax checks as testable Python code with no external service to deploy.

Schluntz and Zhang separate predefined code-driven workflows from open-ended agents and recommend parallelization and evaluator-optimizer loops when subtasks are independent or have verifiable criteria[^schluntz_effectiveagents-2024]. Each component below places Python code at the decision boundaries (control surfaces `C7` and `C8`) while restricting language models to review, attribution, drafting, and synthesis:

| Component | Orchestration pattern | Deterministic Python gate at the boundary |
| :--- | :--- | :--- |
| `adk_runbooks_flow` (`"library": true`) | Shared runtime-safe library imported by all three workflows and offline pytest | `AdkWorkflowError`, `capped_map` (`return_exceptions=True`, timeout and retry), `fault_tolerant_candidates`, `audit_skill_static`, `compute_frontmatter_overlaps`, `validate_yaral2_structure`, `SIGNED_OS_LOLBINS`, `is_non_containable_target`, `filter_containment_targets`, and strict JSON Schemas |
| `adk_skill_hygiene_audit` | Python static pre-scan -> high-fan-out `flash` worker map (`capped_map`) -> persistent 2-turn `Lead Runbook Auditor` sign-off | `audit_skill_static` (`RB-01`..`RB-07` word/line budgets, Mermaid sequence bloat, template placeholders, forbidden UDM/SQL patterns, IMDS/credential strings, YARA-L 2.0 vs. standard YARA clarity) and `compute_frontmatter_overlaps` TF-IDF cosine clustering |
| `adk_eval_trajectory_triage` | Local dataset load and skill existence check -> fault-tolerant parallel scenario attribution -> `advanced.verify` rubric gate with 1-turn revision | `filter_containment_targets` strips RFC 1918, loopback, link-local, multicast, and reserved IPs plus signed OS binaries (`hash` or `SIGNED_OS_LOLBINS` basename only, never blocking `hostname` or `domain` targets); failed workers stay explicit as `INCOMPLETE_NEEDS_REVIEW` |
| `adk_yaral2_detection_pipeline` | Persistent 2-turn `YARA-L 2.0 Architect` -> parallel per-TDO `fault_tolerant_candidates` -> bounded `pipeline()` repair loop -> Turn 2 Architect sign-off | `validate_yaral2_structure` enforces `rule`, `events:`, and `condition:` blocks, rejects OR-chained `network.ip` clauses, SQL inline list clauses, bare shorthand UDM search aliases inside `events:`, and standard YARA `strings:` byte blocks; Turn 1 separates standard YARA byte signatures into `out_of_scope_yara_signatures` |

Workspace discovery mirrors `workflows/` to `.agents/workflows/` as regular files using `scripts/sync_workspace_workflows.py` with zero symlinks, matching workspace workflow lookup rules while keeping `workflows/` as the single authored source.

This record follows MADR[^kopp_madr-2018] with OKF v0.3 provenance frontmatter, where currency-gated verification requires `verified[].at >= generated.at`[^google_okf-2026].

### Consequences

* Good, because `capped_map(..., return_exceptions=True)` prevents one slow or crashing child agent from cancelling healthy siblings, and every uncompleted skill or scenario surfaces explicitly as `INCOMPLETE_NEEDS_REVIEW` instead of silently distorting counts[^liu_silent-instrument-errors-2026].
* Good, because `fault_tolerant_candidates` eliminates whole-pipeline aborts when one candidate author times out, skips unnecessary judge calls when one candidate survives, and falls back deterministically when zero survive.
* Good, because containment filtering and YARA-L 2.0 structural checks run as pure-Python functions that unit tests pin directly, preventing unsafe containment recommendations (`10.128.0.2`, `127.0.0.1`, validly signed `rundll32.exe`) without blocking legitimate hostnames or stripping IOCs from evidence[^barnes_opensec-2026][^dai_statefence-2026].
* Good, because all three workflows run locally against repository files with zero cloud credentials or MCP server dependencies.
* Good, because live benchmarking across 12 real `SKILL.md` files (153,689 raw bytes) showed `adk_skill_hygiene_audit` Trial 2 finished in 267.31s wall-clock (223.15s workflow) versus 329.75s for a single agent (-18.9% faster), reduced parent tool-result bytes by 87.7% (168,857 B to 20,741 B) and parent transcript bytes by 82.9% (235,870 B to 40,298 B), and eliminated ~10% to 15% LLM word-count estimation drift. See [`docs/benchmarks/dynamic_workflows_vs_single_agent.md`](../benchmarks/dynamic_workflows_vs_single_agent.md).
* Bad, because spawning isolated child agents raises combined fleet tokens (+30.4% in Trial 2: 446,478 combined tokens across 13 children plus parent versus 342,419 for the single agent, with 58.7% shifted to `flash`), and unbounded synthesis or stdout serialization hurts latency and isolation (Trial 1 ran 417.44s and spilled 84,268 B of tool results to the parent until Turn 2 `"UNCHANGED"` fast-path, compact report caps, and compact stdout on write were added).
* Bad, because `SIGNED_OS_LOLBINS` and `validate_yaral2_structure` are deterministic static allow/block heuristics rather than a live Chronicle SIEM compiler; rules authored locally still require live compilation in a test Google SecOps tenant before production deployment.
* Neutral, because `.agents/workflows/` duplicates the files under `workflows/` as regular copies rather than symlinks, requiring contributors to run `scripts/sync_workspace_workflows.py --sync` after editing any workflow.

### Confirmation

Automated verification checks every invariant offline before merge:

```bash
REPO_DIR="."
python3 -B "$REPO_DIR/scripts/sync_workspace_workflows.py" --check
"$REPO_DIR/.venv/bin/python" -B -m pytest "$REPO_DIR/tests/workflows" -v
"$REPO_DIR/.venv/bin/python" -B -m pytest "$REPO_DIR/tests/test_all_skills_validity.py" "$REPO_DIR/tests/test_skill_registry.py" -v
```

* `tests/workflows/test_adk_workflows.py` executes `adk_runbooks_flow` unit tests and all three workflows end-to-end against `tests/workflows/fake_run_workflow_runtime.py` (`ast.PyCF_ALLOW_TOP_LEVEL_AWAIT`), asserting sibling isolation under worker failure, judge-skip and fallback paths in `fault_tolerant_candidates`, entity-kind-aware containment filtering, persistent 2-turn agent reuse, `advanced.verify` revision, `pipeline()` repair exhaustion, and static repository hygiene (zero symlinks, zero emojis, zero em-dashes, zero curly quotes, and valid sync).
* Provenance and currency for this ADR are enforced with `manage.py adr-audit --strict docs/adr` against `data/registry.yaml`.

## Pros and cons of the options

### Keep single-agent skills and `evals/runner.py` only

* Good, because it introduces no new scripts or mirror directory to maintain.
* Bad, because auditing 12+ skills or multiple regression scenarios fills one context window, mixes untrusted text with policy rules, and lacks per-item failure isolation.

### Standalone `/run-workflow` scripts with bare `parallel()`, `advanced.best_of()`, and prompt-only rules

* Good, because it gains per-item context isolation without a shared library.
* Bad, because one failing worker cancels sibling tasks, `advanced.best_of()` aborts on single-candidate timeouts, and prompt-only rules repeat the containment calibration and syntax drift documented in OpenSec[^barnes_opensec-2026].

### Three workflows on `adk_runbooks_flow` with deterministic Python gates

* Good, because fault tolerance, TF-IDF overlap detection, YARA-L 2.0 structural checks, and entity-kind containment filtering live in one unit-tested module reused across workflows.
* Bad, because changes to schema fields or shared validators require updating both `workflows/adk_runbooks_flow/` and the `.agents/workflows/` mirror.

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

# ADK Runbooks

A comprehensive multi-agent cybersecurity operations system built on Google's Agent Development Kit (ADK). This project provides specialized AI agents that collaborate to handle complex security operations tasks, including incident response, threat hunting, detection engineering, alert triage, and investigation, powered by a **Progressive Disclosure Skills Architecture**.

## Documentation

The full documentation for this project, including detailed runbooks and agent information, is available at:
[https://dandye.github.io/adk_runbooks](https://dandye.github.io/adk_runbooks)

## Overview

ADK Runbooks implements a manager-orchestrated multi-agent system where specialized security agents work together to execute security operations. Instead of inlining entire runbook corpora into system prompts, the system employs **Progressive Disclosure**: agents receive concise skill catalogs in their context and dynamically load full procedural playbooks, execution guidelines, and rubrics on-demand using specialized skill tools.

### Key Features

- **Multi-Agent Architecture**: A root Manager agent coordinates specialized sub-agents with domain expertise and shared toolsets.
- **Dual-Tier Progressive Disclosure Framework**:
  - **Tier 1 (Skills)**: 62+ battle-tested security skills organized into standard taxonomy packages (`SKILL.md`) indexed by `SkillRegistry`. Agents dynamically fetch step-by-step instructions via `load_skill()`.
  - **Tier 2 (MCP Discovery)**: Client-side progressive tool discovery (`MCPToolRegistry`) replaces 30+ upfront static JSON parameter schemas with dynamic meta-tools (`search_mcp_tools`, `get_mcp_tool_schema`, `execute_mcp_tool`), achieving **60.5% token reduction beyond skills alone and 94.0% reduction vs monolithic prompts**.
- **Detection-as-Code (DAC) & Google SecOps 1P MCP Integration**: Dedicated `dac-agent` and Detection Engineer sub-agent integrated with Google Cloud SecOps 1P Agentic Detection Engineering MCP Server (70+ tools for TDO extraction, synthetic UDM events, coverage evaluation, and YARA-L rule generation).
- **Enterprise Security MCP Tooling**: Unified integration across Chronicle SIEM, Chronicle SOAR, VirusTotal / Google Threat Intelligence (GTI), and SecOps Detection Engineering.
- **Rigorous Evaluation & Benchmarking**: 4-rubric graph workflow evaluation framework covering 36+ end-to-end security operations workflows with automated scoring, latency measurement, token usage tracking, and Markdown/JSON report generation.

---

## Dual Progressive Disclosure Architecture

Operational procedures and external MCP tools are loaded strictly on-demand to prevent prompt bloat and context degradation:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ DUAL PROGRESSIVE DISCLOSURE ARCHITECTURE                                   │
│                                                                            │
│ ┌────────────────────────────────────────────────────────────────────────┐ │
│ │ TIER 1: Procedural Skills Progressive Disclosure (`SkillRegistry`)     │ │
│ │  - Lean catalog of available skills injected into agent prompt.        │ │
│ │  - Full procedural runbook loaded on demand via `load_skill()`.        │ │
│ └────────────────────────────────────────────────────────────────────────┘ │
│                                                                            │
│ ┌────────────────────────────────────────────────────────────────────────┐ │
│ │ TIER 2: Progressive MCP Tool Discovery (`MCPToolRegistry`)             │ │
│ │  - Replaces 30+ static tool schemas with 3 lightweight meta-tools:     │ │
│ │      1. search_mcp_tools(query, server) -> Search available tools      │ │
│ │      2. get_mcp_tool_schema(tool_name)  -> Retrieve JSON schema        │ │
│ │      3. execute_mcp_tool(tool_name, args) -> Dynamic tool execution    │ │
│ └────────────────────────────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────────┘
```

### Skill Taxonomy Categories

| Category | Description | Examples |
|---|---|---|
| **`skills/triage/`** | Alert triage and initial investigation | `triage-alerts`, `suspicious-login-triage`, `malware-triage`, `cloud-vulnerability-triage` |
| **`skills/irps/`** | Incident Response Plans for specific incident classes | `malware-incident-response`, `phishing-response`, `ransomware-response`, `compromised-user-account-response` |
| **`skills/investigation/`** | Case investigation, grouping, timelines, and IOC analysis | `deep-dive-ioc-analysis`, `prioritize-and-investigate-case`, `case-event-timeline-analysis`, `ioc-containment` |
| **`skills/hunting/`** | Proactive threat hunting playbooks | `advanced-threat-hunting`, `apt-threat-hunt`, `ioc-threat-hunt`, `lateral-movement-hunt-psexec-wmi` |
| **`skills/detection/`** | Detection-as-Code workflows, coverage evaluation, and rule validation | `detection-engineering-coverage-evaluation`, `detection-rule-validation-tuning`, `detection-as-code-workflows` |
| **`skills/reporting/`** | Standardized reporting guidelines and templates | `report-writing-guidelines`, `create-investigation-report`, `alert-report`, `case-report`, `detection-report` |
| **`skills/atomic/`** | Atomic IOC lookups and enrichment steps | `lookup-ip-chronicle`, `lookup-domain-gti`, `search-chronicle-udm-hash`, `lookup-user-chronicle` |
| **`skills/common/`** | Reusable operational procedures | `document-in-soar`, `close-soar-artifact`, `find-relevant-soar-case`, `enrich-ioc`, `generate-report-file` |

---

## Security Agents & Model Distribution

| Agent | Module | Default Model | Role & Core Responsibilities |
|---|---|:---:|---|
| **Manager Agent** | `multi-agent/manager/agent.py` | `gemini-3.7-flash` | Root orchestrator; triages requests, delegates to specialists, tracks IRP lifecycle. |
| **SOC Analyst Tier 1** | `multi-agent/manager/sub_agents/soc_analyst_tier1/` | `gemini-2.5-flash-lite` | High-speed initial alert triage, basic IOC enrichment, duplicate case handling. |
| **SOC Analyst Tier 2** | `multi-agent/manager/sub_agents/soc_analyst_tier2/` | `gemini-2.5-flash-lite` | Case investigation, event timeline analysis, GTI campaign correlation. |
| **SOC Analyst Tier 3** | `multi-agent/manager/sub_agents/soc_analyst_tier3/` | `gemini-3.7-flash` | Advanced forensics, complex incident escalation, detection rule tuning. |
| **Threat Hunter** | `multi-agent/manager/sub_agents/threat_hunter/` | `gemini-3.7-flash` | Proactive hypothesis-driven hunting, APT campaigns, TTP credential access & lateral movement hunts. |
| **CTI Researcher** | `multi-agent/manager/sub_agents/cti_researcher/` | `gemini-3.7-flash` | Cyber threat intelligence research, GTI collections, actor profiling, malware communication analysis. |
| **Incident Responder** | `multi-agent/manager/sub_agents/incident_responder/` | `gemini-3.7-flash` | Containment, eradication, recovery, endpoint isolation, and full IRP execution. |
| **Detection Engineer** | `multi-agent/manager/sub_agents/detection_engineer/` | `gemini-3.7-flash` | Rule authoring, YARA-L 2.0 validation, Detection-as-Code workflows, false positive tuning. |
| **LLM Judge** | `multi-agent/manager/sub_agents/llm_judge/` | `gemini-3.7-flash` | Procedural compliance assessment and rubric-based report evaluation. |
| **DAC Agent** | `dac-agent/agent.py` | `gemini-3.7-flash` | Standalone Detection-as-Code agent with Google SecOps 1P Agentic Detection Engineering MCP Server integration. |

---

## Project Structure

```
adk_runbooks/
├── multi-agent/              # Multi-agent system implementation
│   ├── manager/              # Manager agent and sub-agents
│   │   ├── sub_agents/       # Specialized security sub-agents
│   │   └── tools/            # MCP tool configurations & skill loading tools
│   └── reports/              # Generated markdown operational reports
├── dac-agent/                # Standalone Detection-as-Code agent
├── skills/                   # Standardized security skills repository (SKILL.md)
│   ├── atomic/               # Atomic IOC lookups and enrichment skills
│   ├── common/               # Reusable SOAR and reporting procedures
│   ├── detection/            # Detection engineering and rule tuning
│   ├── hunting/              # Threat hunting playbooks
│   ├── investigation/        # Case investigation and timeline analysis
│   ├── irps/                 # Incident Response Plans (IRPs)
│   ├── reporting/            # Standardized report writing guidelines
│   ├── triage/               # Alert and vulnerability triage procedures
│   └── registry.py           # Central SkillRegistry and parser engine
├── rules-bank/               # Agent personas and behavioral definitions
│   └── personas/             # System prompts and role definitions
├── evals/                    # Evaluation and benchmark framework
│   ├── datasets/             # Workflow benchmark datasets (core, all 36, expanded)
│   ├── rubrics/              # 4-rubric evaluation implementations
│   ├── runner.py             # CLI benchmark evaluation runner
│   └── registry.py           # Workflow definitions and graph executor
├── workflows/                # Authored Antigravity Dynamic Workflows and shared adk_runbooks_flow library
├── .agents/workflows/        # Regular-file workspace discovery mirrors synced from workflows/ (zero symlinks)
├── scripts/                  # Repository automation (sync_workspace_workflows.py mirror sync and check)
├── docs/                     # Architecture guides, dynamic workflow docs, benchmarks, and ADRs
└── tests/                    # Unit, skill validity, and offline dynamic workflow test suites
    └── workflows/            # Offline run_workflow runtime harness and workflow regression tests
```

---

## Quick Start

### Screencast Walkthrough

**Standard (`venv` + `pip` + `adk`) Workflow:**

![ADK Runbooks Quick Start & Multi-Agent System Screencast](docs/images/adk_runbooks_screencast.gif)

<details>
<summary><strong>Modernized <code>just</code> + <code>uv</code> Workflow Screencast (<code>just setup</code>, <code>just config-auto-discover</code>, <code>just run-manager</code>, <code>just adk-web</code>)</strong></summary>

<br>

![ADK Runbooks just + uv Screencast](docs/images/adk_runbooks_just_screencast.gif)

</details>

### Prerequisites

- Python 3.10+
- Google API key (for Gemini models)
- Virtual environment tool (`venv`)

### Basic Setup

```bash
# Clone the repository with submodules
git clone --recurse-submodules https://github.com/dandye/adk_runbooks.git
cd adk_runbooks

# If already cloned without submodules:
git submodule update --init --recursive

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r multi-agent/requirements.txt

# Configure environment
cp multi-agent/manager/.env.example multi-agent/manager/.env
# Edit multi-agent/manager/.env and add your GOOGLE_API_KEY
```

### Running the Multi-Agent System

```bash
# Run CLI interface
cd multi-agent
adk run manager

# Run Web UI
adk web
```

---

## Dynamic Workflows

ADK Runbooks includes three zero-cloud [Antigravity Dynamic Workflows](docs/DYNAMIC_WORKFLOWS.md) built on a shared `adk_runbooks_flow` Python library (`workflows/adk_runbooks_flow/`, pure stdlib `asyncio` and core public `run_workflow` functions). In a trusted workspace, invoke them directly as saved slash commands (`/<workflow_name> {...}`), or run them headlessly via the CLI. All three isolate per-item agent contexts, emit compact stdout when writing reports, and enforce deterministic Python gates for runbook hygiene, containment safety, and Chronicle SIEM YARA-L 2.0 rule structure.

| Workflow | Purpose | Key deterministic gates |
|---|---|---|
| `adk_skill_hygiene_audit` | Parallel `SKILL.md` runbook hygiene audit across `skills/` with persistent 2-turn Lead Auditor synthesis | `audit_skill_static` (blocking repo-contract `issues` vs. compression `advisories`), boundary-cue-aware TF-IDF overlap detection, sibling-safe `capped_map` |
| `adk_eval_trajectory_triage` | Parallel failure attribution over `evals/datasets/` with Two-Loop Agent Quality Flywheel brief and `verify_artifact` gate | Block-wins `filter_containment_targets` blocking RFC 1918/loopback/supernet IPs and signed OS LOLBins while preserving clean hostnames/URLs; refuses report write on safety failure |
| `adk_yaral2_detection_pipeline` | Persistent 2-turn Architect, TDO-isolated `fault_tolerant_candidates` with shuffled judging, and bounded `pipeline()` repair for Chronicle SIEM YARA-L 2.0 UDM rules | `validate_yaral2_structure` and Turn 1 scope separation keeping Chronicle SIEM YARA-L 2.0 distinct from standard YARA static/memory byte signatures |

Workspace discovery reads regular-file mirrors under `.agents/workflows/` (zero symlinks). From your activated virtual environment (`source venv/bin/activate`), verify mirror sync and offline workflow tests with:

```bash
python3 -B scripts/sync_workspace_workflows.py --check
python3 -B -m pytest tests/workflows tests/test_all_skills_validity.py tests/test_skill_registry.py -v
```

Read the full documentation and evaluation records:

- Usage guide, saved `/<name>` and CLI invocations, and `Args` schemas: [docs/DYNAMIC_WORKFLOWS.md](docs/DYNAMIC_WORKFLOWS.md)
- Live 12-skill benchmark results, threats to validity, and single-arm telemetry: [docs/benchmarks/dynamic_workflows_vs_single_agent.md](docs/benchmarks/dynamic_workflows_vs_single_agent.md)
- Architectural decision record (MADR + OKF v0.3): [docs/adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md](docs/adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md)

---

## Testing & Benchmarking

### Running Test Suites

```bash
# Run all unit and integration tests
./venv/bin/pytest tests/ evals/tests/ -v
```

### Running Workflow Evaluations

The evaluation harness tests multi-agent and graph workflows against 4 procedural compliance rubrics (Triage/IRP, Threat Hunting, Detection Engineering, Reporting):

```bash
# Run core benchmark workflows (10 test cases)
./venv/bin/python -m evals.runner --dataset core_workflows

# Run all 36 operational workflows
./venv/bin/python -m evals.runner --dataset all_36_workflows

# Run expanded cases and alerts dataset (25 test cases)
./venv/bin/python -m evals.runner --dataset expanded_cases_alerts
```

---

## Contributing

Contributions are welcome! Please see our contributing guidelines for more information.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- Built on [Google's Agent Development Kit (ADK)](https://github.com/google/adk)
- Leverages [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) for security tool integration
- Security procedures based on industry best practices and frameworks
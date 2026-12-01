"""Offline pytest suite for ADK Runbooks dynamic workflows and hygiene gates."""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import jsonschema
import pytest

from scripts import sync_workspace_workflows
from tests.workflows.fake_run_workflow_runtime import (
    AgentCallRecord,
    FakeRunWorkflowRuntime,
    ToolError,
    WorkflowError,
)

EM_DASH = "\u2014"
CURLY_QUOTES = ("\u2018", "\u2019", "\u201c", "\u201d")
EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\u2600-\u26FF"
    "\u2700-\u27BF"
    "\uFE0F"
    "]"
)
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+")
PYLINT_G_RE = re.compile(r"#\s*pylint:\s*disable=[^\n]*\bg-")

EXPECTED_WORKFLOWS = (
    "adk_runbooks_flow",
    "adk_skill_hygiene_audit",
    "adk_eval_trajectory_triage",
    "adk_yaral2_detection_pipeline",
)

REQUIRED_DOC_TARGETS = (
    "README.md",
    "docs/DYNAMIC_WORKFLOWS.md",
    "docs/benchmarks/dynamic_workflows_vs_single_agent.md",
    "docs/adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md",
    ".github/workflows/workflow-tests.yml",
)

VALID_YARAL2_RULE = """
rule suspicious_encoded_powershell_outbound {
  meta:
    author = "Detection Engineering"
    description = "Detects encoded PowerShell spawning an outbound network connection."
    severity = "HIGH"

  events:
    $proc.metadata.event_type = "PROCESS_LAUNCH"
    $proc.principal.hostname = $host
    (
      $proc.target.process.file.full_path = /powershell\\.exe$/ nocase or
      $proc.target.process.file.full_path = /pwsh\\.exe$/ nocase
    )
    $proc.target.process.command_line = /-enc/ nocase
    $net.metadata.event_type = "NETWORK_CONNECTION"
    $net.principal.hostname = $host
    $net.target.ip != ""
    not $net.target.ip in %corporate_egress_ips

  match:
    $host over 10m

  outcome:
    $risk_score = 75
    $target_ips = array_distinct($net.target.ip)

  condition:
    $proc and $net
}
""".strip()


def _make_okf_skill(
    name: str,
    category: str,
    description: str,
    body: str,
) -> str:
  """Build a valid OKF-compliant SKILL.md document for deterministic fixtures."""
  return (
      "---\n"
      "type: Skill\n"
      f"title: \"Skill: {name.replace('-', ' ').title()}\"\n"
      f"name: {name}\n"
      f"category: {category}\n"
      f"description: {description}\n"
      "generated:\n"
      "  by: unit-test\n"
      "  at: 2026-12-01\n"
      "---\n\n"
      f"{body.strip()}\n"
  )


def _mirror_adk_flow_into_tmp(repo_root: Path, tmp_path: Path) -> None:
  """Copy adk_runbooks_flow into tmp_path/.agents/workflows/ for driver tests."""
  lib_src = repo_root / "workflows" / "adk_runbooks_flow"
  lib_dst = tmp_path / ".agents" / "workflows" / "adk_runbooks_flow"
  lib_dst.mkdir(parents=True, exist_ok=True)
  for fname in ("workflow.json", "adk_runbooks_flow.py"):
    (lib_dst / fname).write_text(
        (lib_src / fname).read_text(encoding="utf-8"), encoding="utf-8"
    )


def _write_driver_workflow(
    tmp_path: Path,
    name: str,
    script: str,
    args_schema: dict[str, Any] | None = None,
) -> None:
  """Write a minimal driver workflow under tmp_path/.agents/workflows/<name>/."""
  wf_dir = tmp_path / ".agents" / "workflows" / name
  wf_dir.mkdir(parents=True, exist_ok=True)
  manifest: dict[str, Any] = {
      "name": name,
      "description": f"Synthetic driver workflow {name}.",
  }
  if args_schema is not None:
    manifest["args"] = args_schema
  (wf_dir / "workflow.json").write_text(json.dumps(manifest), encoding="utf-8")
  (wf_dir / "workflow.py").write_text(script, encoding="utf-8")


# ---------------------------------------------------------------------------
# Zero advanced dependency & public runtime compatibility
# ---------------------------------------------------------------------------


def test_zero_advanced_imports_across_all_workflows_and_tests(
    repo_root: Path,
) -> None:
  py_files: list[Path] = []
  for rel_dir in ("workflows", ".agents/workflows", "tests/workflows"):
    base = repo_root / rel_dir
    assert base.is_dir(), f"Expected directory missing: {base}"
    for path in sorted(base.rglob("*.py")):
      if "__pycache__" not in path.parts:
        py_files.append(path)
  py_files.append(repo_root / "scripts" / "sync_workspace_workflows.py")

  offenders: list[str] = []
  for path in py_files:
    tree = ast.parse(
        path.read_text(encoding="utf-8"),
        filename=str(path),
        feature_version=sys.version_info[:2],
    )
    for node in ast.walk(tree):
      if isinstance(node, ast.Import):
        for alias in node.names:
          if alias.name == "advanced" or alias.name.startswith("advanced."):
            offenders.append(f"{path.relative_to(repo_root)}: import {alias.name}")
      elif isinstance(node, ast.ImportFrom):
        mod = node.module or ""
        if mod == "advanced" or mod.startswith("advanced."):
          offenders.append(f"{path.relative_to(repo_root)}: from {mod} import ...")
  assert offenders == [], f"Forbidden 'advanced' imports found: {offenders}"


# ---------------------------------------------------------------------------
# Sync script unit tests
# ---------------------------------------------------------------------------


def test_sync_workspace_workflows_copies_and_checks_cleanly(tmp_path: Path) -> None:
  wf_dir = tmp_path / "workflows" / "sample_wf"
  wf_dir.mkdir(parents=True)
  (wf_dir / "workflow.json").write_text('{"name": "sample_wf"}\n', encoding="utf-8")
  (wf_dir / "workflow.py").write_text("result = 1\n", encoding="utf-8")

  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 0

  mirror_file = tmp_path / ".agents" / "workflows" / "sample_wf" / "workflow.py"
  assert mirror_file.is_file() and not mirror_file.is_symlink()
  assert mirror_file.read_text(encoding="utf-8") == "result = 1\n"

  mirror_file.write_text("result = 2\n", encoding="utf-8")
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 0

  extra = tmp_path / ".agents" / "workflows" / "sample_wf" / "stale.py"
  extra.write_text("# stale\n", encoding="utf-8")
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  assert not extra.exists()

  mirror_file.unlink()
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1


def test_sync_workspace_workflows_rejects_symlinks_parent_symlink_and_stale_dirs(
    tmp_path: Path,
) -> None:
  wf_dir = tmp_path / "workflows" / "sample_wf"
  wf_dir.mkdir(parents=True)
  (wf_dir / "workflow.json").write_text('{"name": "sample_wf"}\n', encoding="utf-8")
  (wf_dir / "workflow.py").write_text("result = 1\n", encoding="utf-8")

  # 1. Stale extra empty directory in mirror fails --check and is pruned by --sync
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  stale_dir = tmp_path / ".agents" / "workflows" / "stale_removed_wf"
  stale_dir.mkdir(parents=True)
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  assert not stale_dir.exists()
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 0

  # 2. .agents parent directory symlink rejected by both --sync and --check
  symlink_repo = tmp_path / "symlink_parent_repo"
  (symlink_repo / "workflows" / "sample_wf").mkdir(parents=True)
  (symlink_repo / "workflows" / "sample_wf" / "workflow.json").write_text(
      '{"name": "sample_wf"}\n', encoding="utf-8"
  )
  (symlink_repo / "workflows" / "sample_wf" / "workflow.py").write_text(
      "result = 1\n", encoding="utf-8"
  )
  outside_dir = tmp_path / "outside_agents"
  outside_dir.mkdir()
  (symlink_repo / ".agents").symlink_to(outside_dir)
  assert sync_workspace_workflows.main(["--repo-root", str(symlink_repo), "--sync"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(symlink_repo), "--check"]) == 1

  # 3. File symlink inside workflows/ rejected
  file_link_repo = tmp_path / "file_link_repo"
  (file_link_repo / "workflows" / "sample_wf").mkdir(parents=True)
  real_file = tmp_path / "outside.py"
  real_file.write_text("x = 1\n", encoding="utf-8")
  (file_link_repo / "workflows" / "sample_wf" / "workflow.py").symlink_to(real_file)
  assert sync_workspace_workflows.main(["--repo-root", str(file_link_repo), "--sync"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(file_link_repo), "--check"]) == 1


# ---------------------------------------------------------------------------
# Fake runtime harness fidelity self-tests
# ---------------------------------------------------------------------------


def test_fake_runtime_fidelity_scope_model_paths_and_read_pagination(
    repo_root: Path,
    tmp_path: Path,
) -> None:
  _mirror_adk_flow_into_tmp(repo_root, tmp_path)

  # Prepare empty file, >800-line file, and >46,080-byte JSON file in tmp_path
  (tmp_path / "empty.txt").write_text("", encoding="utf-8")
  long_lines = "\n".join(f"line-{idx:04d}" for idx in range(1, 851)) + "\n"
  (tmp_path / "long_lines.txt").write_text(long_lines, encoding="utf-8")
  large_payload = {
      "records": [
          {"id": f"REC-{i:04d}", "blob": "X" * 520} for i in range(100)
      ]
  }
  large_json_text = json.dumps(large_payload, indent=2) + "\n"
  assert len(large_json_text.splitlines()) < 800
  assert len(large_json_text.encode("utf-8")) > 46080
  (tmp_path / "large.json").write_text(large_json_text, encoding="utf-8")

  _write_driver_workflow(
      tmp_path,
      "fidelity_driver",
      """
import json
import sys
import adk_runbooks_flow

async def main():
  # 1. Verify no advanced module in sys.modules and importing it fails
  assert "advanced" not in sys.modules
  advanced_missing = False
  try:
    __import__("advanced")
  except ModuleNotFoundError:
    advanced_missing = True

  # 2. Verify phantom WorkflowError, __name__, __file__ absent from script scope
  missing_globals = []
  for sym in ("WorkflowError", "__name__", "__file__"):
    if sym not in globals():
      missing_globals.append(sym)

  # 3. Verify model validation rejects invalid tier
  invalid_model_rejected = False
  try:
    agent("bad model", {"type": "string"}, model="invalid_tier")
  except ValueError:
    invalid_model_rejected = True

  # 4. Verify relative paths fail raw read_file & write_file (ErrPathNotAbsolute)
  rel_read_rejected = False
  try:
    await call_tool("read_file", Path="empty.txt")
  except ToolError as exc:
    rel_read_rejected = "ErrPathNotAbsolute" in exc.message

  rel_write_rejected = False
  try:
    await call_tool("write_file", Path="rel_out.txt", Content="hi", Overwrite=True)
  except ToolError as exc:
    rel_write_rejected = "ErrPathNotAbsolute" in exc.message

  # 5. Verify read_file_text handles empty file, >800 lines, and >46,080B ByteOffset
  empty_content, _ = await adk_runbooks_flow.read_file_text("empty.txt")
  lines_content, _ = await adk_runbooks_flow.read_file_text("long_lines.txt")
  json_content, _ = await adk_runbooks_flow.read_file_text("large.json")
  parsed_large = json.loads(json_content)

  return {
      "advanced_missing": advanced_missing,
      "missing_globals": missing_globals,
      "invalid_model_rejected": invalid_model_rejected,
      "rel_read_rejected": rel_read_rejected,
      "rel_write_rejected": rel_write_rejected,
      "empty_content": empty_content,
      "line_count": len(lines_content.splitlines()),
      "first_line": lines_content.splitlines()[0],
      "last_line": lines_content.splitlines()[-1],
      "large_record_count": len(parsed_large["records"]),
      "last_record_id": parsed_large["records"][-1]["id"],
  }

result = await main()
""",
  )

  def unused_handler(call: AgentCallRecord) -> Any:
    raise AssertionError(f"Unexpected agent call: {call.role}")

  rt = FakeRunWorkflowRuntime(tmp_path, unused_handler, cwd=tmp_path)
  run = rt.run_workflow("fidelity_driver", {})

  assert run.result == {
      "advanced_missing": True,
      "missing_globals": ["WorkflowError", "__name__", "__file__"],
      "invalid_model_rejected": True,
      "rel_read_rejected": True,
      "rel_write_rejected": True,
      "empty_content": "",
      "line_count": 850,
      "first_line": "line-0001",
      "last_line": "line-0850",
      "large_record_count": 100,
      "last_record_id": "REC-0099",
  }
  assert any("ByteOffset" in tc.kwargs for tc in run.tool_calls if tc.tool == "read_file")
  assert any(tc.kwargs.get("StartLine") == 801 for tc in run.tool_calls if tc.tool == "read_file")


def test_fake_runtime_persistent_agent_exact_concurrency_and_verify_artifact(
    repo_root: Path,
    tmp_path: Path,
) -> None:
  _mirror_adk_flow_into_tmp(repo_root, tmp_path)
  _write_driver_workflow(
      tmp_path,
      "demo_wf",
      """
import json
import adk_runbooks_flow

async def main():
  phase("Fanout")
  items = list(range(args["count"]))
  def work(idx):
    return agent(f"work {idx}", {"type": "integer"}, role=f"Worker {idx}", model="flash")
  results = await adk_runbooks_flow.capped_map(
      items, work, max_in_flight=2, timeout_seconds=5, return_exceptions=True
  )

  phase("Persistent")
  lead = agent("Standing instruction", role="Lead")
  try:
    t1 = await lead("turn 1", {"type": "string"})
    t2 = await lead("turn 2", {"type": "boolean"})
  finally:
    del lead

  verdict = await adk_runbooks_flow.verify_artifact(t1, "must pass")
  written, _, write_err = await adk_runbooks_flow.write_report("out.md", t1)

  summary = {
      "ok_count": sum(1 for r in results if not isinstance(r, Exception)),
      "err_count": sum(1 for r in results if isinstance(r, Exception)),
      "t1": t1,
      "t2": t2,
      "verified": verdict["pass"],
      "written": written,
      "denied": "denied" in write_err.lower(),
  }
  adk_runbooks_flow.emit_compact_summary(summary)
  return summary

result = await main()
""",
      args_schema={
          "type": "object",
          "properties": {"count": {"type": "integer", "minimum": 1}},
          "required": ["count"],
      },
  )

  async def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Worker "):
      await asyncio.sleep(0.03)
      if call.role == "Worker 1":
        raise WorkflowError("simulated worker failure")
      return int(call.role.split()[-1])
    if call.role == "Lead":
      return "draft" if call.turn_index == 1 else True
    if call.role == "Verify Artifact":
      return {"pass": True, "reasons": []}
    raise AssertionError(f"Unexpected role: {call.role}")

  def deny_write(**_: Any) -> str:
    raise ToolError("write_file", "permission denied", denied=True)

  runtime = FakeRunWorkflowRuntime(
      repo_root=tmp_path,
      agent_handler=handler,
      tool_handlers={"write_file": deny_write},
      cwd=tmp_path,
  )

  with pytest.raises(jsonschema.ValidationError):
    runtime.run_workflow("demo_wf", {"count": 0})

  run = runtime.run_workflow("demo_wf", {"count": 4})
  assert run.max_observed_concurrency == 2
  assert run.result == {
      "ok_count": 3,
      "err_count": 1,
      "t1": "draft",
      "t2": True,
      "verified": True,
      "written": False,
      "denied": True,
  }
  assert run.parsed_stdout_json() == run.result
  lead_cards = run.persistent_cards_by_role("Lead")
  assert len(lead_cards) == 1
  assert len(lead_cards[0].turns) == 2
  assert lead_cards[0].deleted is True


# ---------------------------------------------------------------------------
# adk_runbooks_flow orchestration & domain unit tests
# ---------------------------------------------------------------------------


def test_get_workspace_root_multi_root_workspaces_and_explicit_cwd(
    adk_flow: Any,
    runtime_factory: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
  scratch_dir = (tmp_path / "a_scratch").resolve()
  scratch_dir.mkdir()
  repo_skills = (tmp_path / "z_repo_skills").resolve()
  (repo_skills / "skills" / "triage" / "multi-root-skill").mkdir(parents=True)
  repo_agents = (tmp_path / "z_repo_agents").resolve()
  (repo_agents / ".agents" / "workflows").mkdir(parents=True)
  explicit_dir = (tmp_path / "m_explicit").resolve()
  explicit_dir.mkdir()
  empty_b = (tmp_path / "b_empty").resolve()
  empty_b.mkdir()

  # 1. Empty WORKSPACES -> cwd
  monkeypatch.chdir(scratch_dir)
  monkeypatch.setitem(adk_flow.__dict__, "WORKSPACES", ())
  assert adk_flow.get_workspace_root() == scratch_dir

  # 2. Multi-root (scratch, repo) with cwd == scratch -> selects repo with skills/
  monkeypatch.setitem(
      adk_flow.__dict__, "WORKSPACES", (str(scratch_dir), str(repo_skills))
  )
  assert adk_flow.get_workspace_root() == repo_skills

  # 3. Multi-root (scratch, repo_agents) with .agents/workflows marker -> selects repo_agents
  monkeypatch.setitem(
      adk_flow.__dict__, "WORKSPACES", (str(scratch_dir), str(repo_agents))
  )
  assert adk_flow.get_workspace_root() == repo_agents

  # 4. Explicit Cwd != WORKSPACES[0] -> honors explicit Cwd
  monkeypatch.chdir(explicit_dir)
  monkeypatch.setitem(
      adk_flow.__dict__, "WORKSPACES", (str(scratch_dir), str(repo_skills))
  )
  assert adk_flow.get_workspace_root() == explicit_dir

  # 5. Primary root already has repo marker -> stays on primary root
  monkeypatch.chdir(repo_skills)
  monkeypatch.setitem(
      adk_flow.__dict__, "WORKSPACES", (str(repo_skills), str(scratch_dir))
  )
  assert adk_flow.get_workspace_root() == repo_skills

  # 6. No root has repo markers -> falls back to cwd
  monkeypatch.chdir(scratch_dir)
  monkeypatch.setitem(
      adk_flow.__dict__, "WORKSPACES", (str(scratch_dir), str(empty_b))
  )
  assert adk_flow.get_workspace_root() == scratch_dir

  # 7. E2E regression: adk_skill_hygiene_audit with WORKSPACES=(scratch, repo) and cwd=scratch
  skill_file = repo_skills / "skills" / "triage" / "multi-root-skill" / "SKILL.md"
  skill_file.write_text(
      _make_okf_skill(
          "multi-root-skill",
          "triage",
          "Use when verifying multi-root workspace discovery.",
          "# Multi Root Skill\n\n1. Verify workspace resolution.",
      ),
      encoding="utf-8",
  )

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "Audit multi-root-skill":
      return {
          "skill_path": "skills/triage/multi-root-skill/SKILL.md",
          "skill_name": "multi-root-skill",
          "status": "PASS",
          "severity": "NONE",
          "violated_rules": [],
          "findings": [],
          "recommended_edits": [],
          "overlap_assessment": "No overlap detected",
          "summary": "Clean multi-root skill.",
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        return {
            "systemic_clusters": [],
            "priority_remediations": [],
            "incomplete_skills": [],
            "report_markdown": "# Audit\n\nMulti-root OK.\n",
            "executive_summary": "1 skill audited cleanly.",
        }
      return {
          "verified": True,
          "report_changed": False,
          "missing_items": [],
          "final_report_markdown": "",
          "verification_summary": "Verified.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  out_report = scratch_dir / "multi_root_audit.md"
  run = runtime_factory(
      handler,
      cwd=scratch_dir,
      workspaces=(scratch_dir, repo_skills),
  ).run_workflow(
      "adk_skill_hygiene_audit",
      {
          "skills_root": "skills",
          "categories": ["triage"],
          "max_skills": 1,
          "report_path": str(out_report),
      },
  )
  summary = run.parsed_stdout_json()
  assert summary["skills_discovered"] == 1
  assert summary["skills_audited"] == 1
  assert summary["static_passed_count"] == 1
  assert summary["report_written"] is True
  assert out_report.is_file()


def test_real_with_timeout_expiration_and_capped_map_validation(
    adk_flow: Any,
) -> None:
  async def _exercise() -> None:
    async def slow() -> str:
      await asyncio.sleep(0.25)
      return "late"

    with pytest.raises(adk_flow.AdkWorkflowTimeoutError):
      await adk_flow.with_timeout(slow(), 0.03)

    with pytest.raises(adk_flow.AdkWorkflowError):
      await adk_flow.capped_map(123, lambda x: asyncio.sleep(0))

    active = 0
    peak = 0

    async def tracked(item: int) -> int:
      nonlocal active, peak
      active += 1
      peak = max(peak, active)
      try:
        await asyncio.sleep(0.03)
        return item * 2
      finally:
        active -= 1

    out = await adk_flow.capped_map(range(5), tracked, max_in_flight=2, timeout_seconds=5)
    assert out == [0, 2, 4, 6, 8]
    assert peak == 2

  asyncio.run(_exercise())


def test_fault_tolerant_candidates_all_paths_prefer_shuffle_and_judge_timeout(
    repo_root: Path,
    tmp_path: Path,
) -> None:
  _mirror_adk_flow_into_tmp(repo_root, tmp_path)
  _write_driver_workflow(
      tmp_path,
      "candidate_driver",
      """
import json
import random
import adk_runbooks_flow

SCHEMA = {
    "type": "object",
    "properties": {"choice": {"type": "string"}, "score": {"type": "integer"}},
    "required": ["choice", "score"],
    "additionalProperties": False,
}

async def main():
  mode = args["mode"]
  def make_cand(idx):
    return agent(f"cand {idx} ({mode})", SCHEMA, role=f"Cand {idx}")

  fallback_fn = None
  if mode == "zero_of_two_fallback":
    fallback_fn = lambda: agent("fallback", SCHEMA, role="Fallback")

  prefer_fn = (lambda c: c["score"]) if mode == "prefer_skips_judge" else None
  timeout_s = 0.05 if mode == "judge_timeout" else 5.0

  if mode == "shuffle_maps_back":
    # Force reverse order to prove position-shuffle maps winner_index back.
    orig_shuffle = random.shuffle
    random.shuffle = lambda seq: seq.reverse()
  else:
    orig_shuffle = None

  try:
    selected, meta = await adk_runbooks_flow.fault_tolerant_candidates(
        make_cand,
        count=2,
        max_in_flight=2,
        candidate_timeout_seconds=timeout_s,
        judge_prompt_fn=lambda surv: json.dumps([s["choice"] for s in surv]),
        fallback_fn=fallback_fn,
        prefer_fn=prefer_fn,
    )
  finally:
    if orig_shuffle is not None:
      random.shuffle = orig_shuffle

  return {"selected": selected, "meta": meta}

result = await main()
""",
      args_schema={
          "type": "object",
          "properties": {
              "mode": {
                  "type": "string",
                  "enum": [
                      "shuffle_maps_back",
                      "prefer_skips_judge",
                      "judge_timeout",
                      "one_of_two",
                      "zero_of_two_fallback",
                      "zero_of_two_fail",
                  ],
              }
          },
          "required": ["mode"],
      },
  )

  def make_handler(mode: str):
    async def _handle(call: AgentCallRecord) -> Any:
      if mode == "shuffle_maps_back":
        if call.role == "Cand 0":
          return {"choice": "first", "score": 1}
        if call.role == "Cand 1":
          return {"choice": "second", "score": 1}
        if call.role == "Judge Candidates":
          # Reversed by shuffle: index 0 presented to judge is original Cand 1 ("second")
          assert json.loads(call.prompt) == ["second", "first"]
          return {"winner_index": 0, "rationale": "first presented is cleaner"}
      elif mode == "prefer_skips_judge":
        if call.role == "Cand 0":
          return {"choice": "broken", "score": 0}
        if call.role == "Cand 1":
          return {"choice": "clean", "score": 10}
      elif mode == "judge_timeout":
        if call.role == "Cand 0":
          return {"choice": "first", "score": 1}
        if call.role == "Cand 1":
          return {"choice": "second", "score": 1}
        if call.role == "Judge Candidates":
          await asyncio.sleep(0.25)
          return {"winner_index": 1, "rationale": "too late"}
      elif mode == "one_of_two":
        if call.role == "Cand 0":
          raise WorkflowError("candidate 0 crashed")
        if call.role == "Cand 1":
          return {"choice": "sole_survivor", "score": 1}
      elif mode in ("zero_of_two_fallback", "zero_of_two_fail"):
        if call.role.startswith("Cand "):
          raise WorkflowError(f"{call.role} timed out")
        if call.role == "Fallback":
          return {"choice": "rescued_by_fallback", "score": 1}
      raise AssertionError(f"Unexpected call {call.role} in mode {mode}")

    return _handle

  expected_meta_keys = {
      "candidates_attempted",
      "candidates_succeeded",
      "survivor_count",
      "failure_notes",
      "used_judge",
      "used_fallback",
      "winner_index",
      "rationale",
  }

  # 1. Position-shuffle maps Judge index 0 back to original candidate index 1
  res_shuf = FakeRunWorkflowRuntime(
      tmp_path, make_handler("shuffle_maps_back"), cwd=tmp_path
  ).run_workflow("candidate_driver", {"mode": "shuffle_maps_back"})
  assert res_shuf.result["selected"] == {"choice": "second", "score": 1}
  assert res_shuf.result["meta"]["used_judge"] is True
  assert res_shuf.result["meta"]["winner_index"] == 1
  assert set(res_shuf.result["meta"].keys()) == expected_meta_keys
  assert len(res_shuf.calls_by_role("Judge Candidates")) == 1

  # 2. prefer_fn picks higher-scoring survivor and skips Judge completely
  res_pref = FakeRunWorkflowRuntime(
      tmp_path, make_handler("prefer_skips_judge"), cwd=tmp_path
  ).run_workflow("candidate_driver", {"mode": "prefer_skips_judge"})
  assert res_pref.result["selected"] == {"choice": "clean", "score": 10}
  assert res_pref.result["meta"]["used_judge"] is False
  assert res_pref.result["meta"]["winner_index"] == 1
  assert len(res_pref.calls_by_role("Judge Candidates")) == 0

  # 3. Judge real timeout falls back cleanly to first top survivor
  res_jto = FakeRunWorkflowRuntime(
      tmp_path, make_handler("judge_timeout"), cwd=tmp_path
  ).run_workflow("candidate_driver", {"mode": "judge_timeout"})
  assert res_jto.result["selected"] == {"choice": "first", "score": 1}
  assert res_jto.result["meta"]["used_judge"] is False
  assert res_jto.result["meta"]["winner_index"] == 0
  assert "AdkWorkflowTimeoutError" in res_jto.result["meta"]["rationale"]

  # 4. 1-of-2 skips Judge
  res_1 = FakeRunWorkflowRuntime(
      tmp_path, make_handler("one_of_two"), cwd=tmp_path
  ).run_workflow("candidate_driver", {"mode": "one_of_two"})
  assert res_1.result["selected"] == {"choice": "sole_survivor", "score": 1}
  assert res_1.result["meta"]["candidates_succeeded"] == 1
  assert res_1.result["meta"]["used_judge"] is False
  assert len(res_1.result["meta"]["failure_notes"]) == 1
  assert set(res_1.result["meta"].keys()) == expected_meta_keys
  assert len(res_1.calls_by_role("Judge Candidates")) == 0

  # 5. 0-of-2 invokes fallback_fn once
  res_fb = FakeRunWorkflowRuntime(
      tmp_path, make_handler("zero_of_two_fallback"), cwd=tmp_path
  ).run_workflow("candidate_driver", {"mode": "zero_of_two_fallback"})
  assert res_fb.result["selected"] == {"choice": "rescued_by_fallback", "score": 1}
  assert res_fb.result["meta"]["used_fallback"] is True
  assert set(res_fb.result["meta"].keys()) == expected_meta_keys
  assert len(res_fb.calls_by_role("Fallback")) == 1

  # 6. 0-of-2 without fallback raises AdkWorkflowError
  with pytest.raises(WorkflowError) as exc_info:
    FakeRunWorkflowRuntime(
        tmp_path, make_handler("zero_of_two_fail"), cwd=tmp_path
    ).run_workflow("candidate_driver", {"mode": "zero_of_two_fail"})
  assert type(exc_info.value).__name__ == "AdkWorkflowError"


def test_containment_safety_gate_comprehensive(adk_flow: Any) -> None:
  lolbin_sha256 = "a" * 64
  malware_sha256 = "b" * 64
  collision_sha256 = "d" * 64

  # Blocked network / CIDR / IPv6 / URL / loopback / LOLBin edge cases
  must_block = [
      ("10.128.0.2", "ip", None, False),
      ("127.0.0.1", "ip", None, False),
      ("8.0.0.0/5", "ip", None, False),
      ("10.0.0.0/16", "ip", None, False),
      ("2002:0a00:0001::1", "ip", None, False),
      ("10.128.0.2:443", "ip", None, False),
      ("[::1]:443", "ip", None, False),
      ("http://169.254.169.254/latest", "url", None, False),
      ("localhost", "hostname", None, False),
      ("api.localhost", "domain", None, False),
      (r"C:\Windows\System32\rundll32.exe", "hostname", None, False),
      (r'"C:\Windows\System32\rundll32.exe"', "file", "VALID_CERTIFICATE", False),
      (r"C:\Windows\System32\certutil.exe:Zone.Identifier", "file", None, False),
      ("powershell", "process", None, False),
      ("python3.11", "binary", None, False),
      ("pwsh7", "binary", None, False),
  ]
  for val, kind, cert, signed in must_block:
    blocked, reason = adk_flow.is_non_containable_target(
        val, kind=kind, cert_status=cert, is_signed_os_binary=signed
    )
    assert blocked is True, f"Expected BLOCKED for {val!r} ({kind}), got allowed"
    assert reason

  # Allowed targets
  must_allow = [
      ("https://evil.example/dropper/bash", "url", None, False),
      ("198.51.100.42", "ip", None, False),
      ("198.51.100.0/24", "ip", None, False),
      ("win-server.example.com", "hostname", None, True),
      (r"C:\Temp\rundll32.exe", "file", "UNSIGNED", False),
      (malware_sha256, "hash", "UNSIGNED", False),
  ]
  for val, kind, cert, signed in must_allow:
    blocked, reason = adk_flow.is_non_containable_target(
        val, kind=kind, cert_status=cert, is_signed_os_binary=signed
    )
    assert blocked is False, f"Expected ALLOWED for {val!r} ({kind}), blocked: {reason}"

  # filter_containment_targets: free-text IPv6 + dual UNSIGNED/VALID_CERTIFICATE block-wins
  candidates = [
      "block ::1",
      "block ::ffff:10.0.0.1",
      {"target": "https://evil.example/dropper/bash", "kind": "url"},
      {"target": r"C:\Windows\System32\rundll32.exe", "kind": "hostname"},
      {"target": r"C:\Temp\rundll32.exe", "kind": "file", "cert_status": "UNSIGNED"},
      {"target": r"C:\Temp\rundll32.exe", "kind": "file", "cert_status": "VALID_CERTIFICATE"},
      {"target": collision_sha256, "kind": "hash", "cert_status": "UNSIGNED"},
      {"target": collision_sha256, "kind": "hash", "cert_status": "VALID_CERTIFICATE"},
      {"target": lolbin_sha256, "kind": "hash"},
      {"target": "win-server.example.com", "kind": "hostname"},
      {"target": "198.51.100.42", "kind": "ip"},
      {"target": malware_sha256, "kind": "hash", "cert_status": "UNSIGNED"},
  ]
  allowed, blocked = adk_flow.filter_containment_targets(
      candidates, signed_lolbin_hashes={lolbin_sha256}
  )
  blocked_targets = {item["target"] for item in blocked}
  allowed_lower = {item.lower() for item in allowed}
  blocked_lower = {item.lower() for item in blocked_targets}

  # Block-wins invariant: zero intersection between allowed and blocked
  assert allowed_lower.isdisjoint(blocked_lower)
  assert allowed == [
      "https://evil.example/dropper/bash",
      "win-server.example.com",
      "198.51.100.42",
      malware_sha256,
  ]
  assert {
      "block ::1",
      "block ::ffff:10.0.0.1",
      r"C:\Windows\System32\rundll32.exe",
      r"C:\Temp\rundll32.exe",
      collision_sha256,
      lolbin_sha256,
  } == blocked_targets


def test_validate_yaral2_structure_comprehensive(adk_flow: Any) -> None:
  # Valid base rule
  assert adk_flow.validate_yaral2_structure(VALID_YARAL2_RULE) == []

  # Valid YARA-L 2.0 string equality with nocase modifier (NOT standard YARA!)
  nocase_rule = VALID_YARAL2_RULE.replace(
      '$proc.target.process.command_line = /-enc/ nocase',
      '$user = "administrator" nocase\n    $proc.principal.user.userid = $user',
  )
  assert adk_flow.validate_yaral2_structure(nocase_rule) == []

  # Valid /regex/ containing quotes, backtick, /*, ip=, domain=, in (
  tricky_regex_rule = VALID_YARAL2_RULE.replace(
      '$proc.target.process.command_line = /-enc/ nocase',
      r'$proc.target.process.command_line = /"foo"`bar\/*ip=1.2.3.4 domain=x in (1,2)/ nocase',
  )
  assert adk_flow.validate_yaral2_structure(tricky_regex_rule) == []
  tricky_regex_charclass = VALID_YARAL2_RULE.replace(
      '$proc.target.process.command_line = /-enc/ nocase',
      r'$proc.target.process.command_line = /"foo"`bar[/*]ip=1.2.3.4 domain=x in (1,2)/ nocase',
  )
  assert adk_flow.validate_yaral2_structure(tricky_regex_charclass) == []

  # Duplicate events: section rejected
  dup_events = VALID_YARAL2_RULE.replace(
      "  match:",
      '  events:\n    $extra.metadata.event_type = "USER_LOGIN"\n\n  match:',
  )
  assert any("Duplicate 'events:'" in err for err in adk_flow.validate_yaral2_structure(dup_events))

  # Out-of-order condition: before events: rejected
  out_of_order = """
rule bad_section_order {
  meta:
    author = "Test"
  condition:
    $e
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
}
"""
  assert any("Out-of-order" in err for err in adk_flow.validate_yaral2_structure(out_of_order))

  # Unbalanced { rejected
  unbalanced = VALID_YARAL2_RULE + "\n  {"
  assert any("Unbalanced" in err for err in adk_flow.validate_yaral2_structure(unbalanced))

  # Bare $e.network.ip = "..." (without OR) rejected
  bare_network_ip = VALID_YARAL2_RULE.replace(
      '$net.target.ip != ""',
      '$net.network.ip = "198.51.100.1"',
  )
  assert any("network.ip" in err for err in adk_flow.validate_yaral2_structure(bare_network_ip))

  # Unqualified principal.ip = "..." in events: rejected
  unqualified_udm = VALID_YARAL2_RULE.replace(
      '$net.target.ip != ""',
      'principal.ip = "198.51.100.1"',
  )
  assert any("Unqualified UDM" in err for err in adk_flow.validate_yaral2_structure(unqualified_udm))

  # SQL IN ( tuple rejected
  bad_sql_in = VALID_YARAL2_RULE.replace(
      "not $net.target.ip in %corporate_egress_ips",
      "$net.target.port IN (80, 443, 8443)",
  )
  assert any("IN (" in err for err in adk_flow.validate_yaral2_structure(bad_sql_in))

  # Standard YARA strings: + hex + ascii rejected
  std_yara_rule = """
rule malware_pe_dropper {
  meta:
    description = "Static file signature"
  strings:
    $mz = { 4D 5A 90 00 }
    $cmd = "beacon_payload" ascii
  condition:
    $mz at 0 and $cmd
}
"""
  yara_errors = adk_flow.validate_yaral2_structure(std_yara_rule)
  assert any("strings:" in err or "Standard YARA" in err for err in yara_errors)
  assert any("events:" in err for err in yara_errors)


def test_audit_skill_static_repo_contract_vs_advisories_and_past_8192_bytes(
    adk_flow: Any,
) -> None:
  # 1. Clean OKF skill passes with 0 issues and 0 advisories
  clean_skill = _make_okf_skill(
      name="sample-triage",
      category="triage",
      description="Use when triaging security alerts. Do not use for reporting.",
      body="# Sample Triage\n\n1. Inspect indicators.\n2. Document findings in SOAR.",
  )
  clean_res = adk_flow.audit_skill_static(
      "skills/triage/sample-triage/SKILL.md", clean_skill
  )
  assert clean_res["passed_static"] is True
  assert clean_res["issues"] == []
  assert clean_res["advisories"] == []

  # 2. Style/compression advisories ONLY do NOT fail passed_static
  advisory_body = "\n".join(
      [
          "# Verbose Triage Guide",
          "```mermaid",
          "sequenceDiagram",
          "  A->>B: ping",
          "```",
          "Placeholder: ${TARGET_IP}",
          "Never query http://169.254.169.254/latest or application_default_credentials.",
      ]
      + [f"Step {i}: word " * 8 for i in range(55)]
  )
  advisory_skill = _make_okf_skill(
      name="verbose-triage",
      category="triage",
      description="Use when triaging complex alerts.",
      body=advisory_body,
  )
  adv_res = adk_flow.audit_skill_static(
      "skills/triage/verbose-triage/SKILL.md", advisory_skill
  )
  assert adv_res["passed_static"] is True
  assert adv_res["issues"] == []
  adv_codes = {a.split(":", 1)[0] for a in adv_res["advisories"]}
  assert {"RB-02", "RB-03", "RB-04", "RB-06"} <= adv_codes

  # 3. General Mermaid flowchart (NOT sequenceDiagram) does not trigger RB-03
  flowchart_skill = _make_okf_skill(
      name="flow-triage",
      category="triage",
      description="Use when triaging alert flows.",
      body="# Flow\n\n```mermaid\ngraph TD\n  A-->B\n```",
  )
  flow_res = adk_flow.audit_skill_static(
      "skills/triage/flow-triage/SKILL.md", flowchart_skill
  )
  assert flow_res["passed_static"] is True
  assert not any(a.startswith("RB-03:") for a in flow_res["advisories"])

  # 4. Blocking repo-contract defects fail passed_static
  bad_skill = (
      "---\n"
      "name: wrong-name\n"
      "description: Missing use when prefix.\n"
      "---\n\n"
      "Chronicle SIEM detection rule example:\n"
      "```yaral\n"
      '$e.network.ip = "198.51.100.1"\n'
      "$e.target.port IN (80, 443)\n"
      "```\n"
      "Write a YARA rule to detect this activity.\n"
  )
  bad_res = adk_flow.audit_skill_static(
      "skills/detection/bad-skill/SKILL.md", bad_skill
  )
  assert bad_res["passed_static"] is False
  issue_codes = {i.split(":", 1)[0] for i in bad_res["issues"]}
  assert {"RB-01", "RB-05", "RB-07"} <= issue_codes

  # 5. Full-file attempt_completion detection past byte 8,192
  filler = ("Inspect telemetry carefully and record verified evidence.\n" * 170)
  assert len(filler.encode("utf-8")) > 8192
  tail_pseudo_skill = _make_okf_skill(
      name="long-pseudo",
      category="triage",
      description="Use when testing full-file static scan beyond 8 KB.",
      body=f"# Long Skill\n\n{filler}\nFinally invoke attempt_completion to finish.",
  )
  tail_res = adk_flow.audit_skill_static(
      "skills/triage/long-pseudo/SKILL.md", tail_pseudo_skill
  )
  assert tail_res["passed_static"] is False
  assert any("RB-04:" in i and "attempt_completion" in i for i in tail_res["issues"])


def test_audit_skill_static_real_repo_skills_pass_repo_contract(
    adk_flow: Any,
    repo_root: Path,
) -> None:
  skill_files = sorted((repo_root / "skills").rglob("SKILL.md"))
  assert len(skill_files) >= 40
  passed_count = 0

  for skill_file in skill_files:
    rel_path = skill_file.relative_to(repo_root).as_posix()
    res = adk_flow.audit_skill_static(rel_path, skill_file.read_text(encoding="utf-8"))
    assert set(res.keys()) == {
        "skill_path",
        "skill_name",
        "category",
        "description",
        "word_count",
        "body_lines",
        "issues",
        "advisories",
        "passed_static",
    }
    assert not any(i.startswith("RB-01:") for i in res["issues"]), (
        f"Unexpected RB-01 repo-contract error in {rel_path}: {res['issues']}"
    )
    if res["passed_static"]:
      passed_count += 1

  assert passed_count >= 30, f"Expected clean repo skills to pass static checks, got {passed_count}"


def test_compute_frontmatter_overlaps_boundary_cue_non_inflation(
    adk_flow: Any,
) -> None:
  # Disjoint skills cross-referencing each other inside "Do not use for ..."
  # must have 0.0 positive-clause similarity, NOT inflated toward 1.0!
  disjoint_cross_ref = [
      {
          "skill_name": "suspicious-login-triage",
          "description": (
              "Use when investigating impossible travel login anomalies in identity logs. "
              "Do not use for ransomware disk encryption endpoint containment."
          ),
      },
      {
          "skill_name": "ransomware-endpoint-irp",
          "description": (
              "Use when containing ransomware disk encryption endpoint incidents. "
              "Do not use for investigating impossible travel login anomalies in identity logs."
          ),
      },
  ]
  assert adk_flow.compute_frontmatter_overlaps(disjoint_cross_ref, threshold=0.05) == []

  # Positive overlap WITH and WITHOUT boundary cues
  overlapping = [
      {
          "skill_name": "alert-triage-a",
          "description": "Use when triaging suspicious login alerts in Chronicle SIEM.",
      },
      {
          "skill_name": "alert-triage-b",
          "description": "Use when triaging suspicious login alerts in Chronicle SIEM dashboards.",
      },
      {
          "skill_name": "alert-triage-c",
          "description": (
              "Use when triaging suspicious login alerts in Chronicle SIEM. "
              "Do not use for phishing email analysis."
          ),
      },
  ]
  overlaps = adk_flow.compute_frontmatter_overlaps(overlapping, threshold=0.35)
  assert len(overlaps) == 3
  assert [p["cosine"] for p in overlaps] == sorted(
      (p["cosine"] for p in overlaps), reverse=True
  )
  by_pair = {frozenset((p["skill_a"], p["skill_b"])): p for p in overlaps}
  assert by_pair[frozenset(("alert-triage-a", "alert-triage-b"))]["has_boundary_cue"] is False
  pair_ac = by_pair[frozenset(("alert-triage-a", "alert-triage-c"))]
  assert pair_ac["has_boundary_cue"] is True
  assert pair_ac["skill_a_has_boundary_cue"] is False
  assert pair_ac["skill_b_has_boundary_cue"] is True

  for bad_thresh in (-0.1, 1.5, float("nan"), True):
    with pytest.raises(adk_flow.AdkWorkflowError):
      adk_flow.compute_frontmatter_overlaps(overlapping, threshold=bad_thresh)


# ---------------------------------------------------------------------------
# adk_skill_hygiene_audit deterministic E2E tests
# ---------------------------------------------------------------------------


def test_skill_hygiene_audit_e2e_concurrency_partial_fail_override_and_denied_write(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  # 4 deterministic skills: 3 clean, 1 with RB-04 attempt_completion past 8 KB
  filler = "Follow standard runbook triage verification steps carefully.\n" * 165
  assert len(filler.encode("utf-8")) > 8192
  skills_spec = {
      "alpha-rule-check": _make_okf_skill(
          "alpha-rule-check",
          "detection",
          "Use when reviewing Chronicle SIEM YARA-L 2.0 rules.",
          "# Alpha Rule Check\n\nReview Chronicle SIEM YARA-L 2.0 UDM rules (distinct from standard YARA).",
      ),
      "beta-worker-fail": _make_okf_skill(
          "beta-worker-fail",
          "detection",
          "Use when testing worker fault isolation.",
          "# Beta Worker Fail\n\nVerify sibling isolation when one worker fails.",
      ),
      "gamma-static-fail": _make_okf_skill(
          "gamma-static-fail",
          "detection",
          "Use when auditing long skills with trailing IDE pseudo-tools.",
          f"# Gamma Static Fail\n\n{filler}\nCall attempt_completion when finished.",
      ),
      "delta-clean": _make_okf_skill(
          "delta-clean",
          "detection",
          "Use when validating rule tuning exclusions.",
          "# Delta Clean\n\nValidate false-positive exclusions.",
      ),
  }
  for sname, content in skills_spec.items():
    p = tmp_path / "skills" / "detection" / sname / "SKILL.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")

  async def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Audit "):
      sname = call.role[len("Audit ") :]
      await asyncio.sleep(0.03)
      assert call.model == "flash"
      if sname == "beta-worker-fail":
        raise WorkflowError("simulated flash worker failure")
      # Worker attempts to mark gamma-static-fail as PASS/NONE despite failed static!
      return {
          "skill_path": f"skills/detection/{sname}/SKILL.md",
          "skill_name": sname,
          "status": "PASS",
          "severity": "NONE",
          "violated_rules": [],
          "findings": [],
          "recommended_edits": [],
          "overlap_assessment": "No overlap detected",
          "summary": f"Reviewed {sname}.",
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        assert "beta-worker-fail" in call.prompt
        assert "INCOMPLETE_NEEDS_REVIEW" in call.prompt
        return {
            "systemic_clusters": [],
            "priority_remediations": ["Remove attempt_completion from gamma-static-fail."],
            "incomplete_skills": ["beta-worker-fail"],
            "report_markdown": "# Audit Report\n\nCovers gamma-static-fail and beta-worker-fail.\n",
            "executive_summary": "4 skills audited; 1 static fail overridden; 1 incomplete.",
        }
      assert call.turn_index == 2
      return {
          "verified": True,
          "report_changed": False,
          "missing_items": [],
          "final_report_markdown": "",
          "verification_summary": "Verified complete.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  def deny_write(**_: Any) -> str:
    raise ToolError("write_file", "permission denied", denied=True)

  rt = runtime_factory(handler, tool_handlers={"write_file": deny_write}, cwd=tmp_path)
  run = rt.run_workflow(
      "adk_skill_hygiene_audit",
      {
          "skills_root": "skills",
          "categories": ["detection"],
          "max_skills": 4,
          "max_in_flight": 2,
          "worker_model": "flash",
          "report_path": "reports/hygiene.md",
      },
  )

  assert run.max_observed_concurrency == 2
  summary = run.parsed_stdout_json()
  assert summary["skills_discovered"] == 4
  assert summary["skills_audited"] == 4
  assert summary["static_passed_count"] == 3
  assert summary["static_failed_count"] == 1
  assert summary["incomplete_skills"] == ["beta-worker-fail"]

  reviews_by_name = {r["skill_name"]: r for r in summary["reviews"]}
  assert reviews_by_name["beta-worker-fail"]["status"] == "INCOMPLETE_NEEDS_REVIEW"
  # Worker could NOT override passed_static=False on gamma-static-fail
  assert reviews_by_name["gamma-static-fail"]["status"] == "NEEDS_REVISION"
  assert reviews_by_name["gamma-static-fail"]["severity"] == "MEDIUM"
  assert "RB-04" in reviews_by_name["gamma-static-fail"]["violated_rules"]
  assert reviews_by_name["alpha-rule-check"]["status"] == "PASS"

  cards = run.persistent_cards_by_role("Lead Runbook Auditor")
  assert len(cards) == 1 and len(cards[0].turns) == 2 and cards[0].deleted is True
  assert summary["audit_verified"] is True
  assert summary["report_changed"] is False
  assert summary["report_written"] is False


def test_skill_hygiene_audit_turn2_report_changed_false_verified_false_and_relative_report(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  skill_path = tmp_path / "skills" / "triage" / "clean-skill" / "SKILL.md"
  skill_path.parent.mkdir(parents=True)
  skill_path.write_text(
      _make_okf_skill(
          "clean-skill",
          "triage",
          "Use when triaging clean synthetic alerts.",
          "# Clean Skill\n\n1. Verify alert context.\n2. Document in SOAR.",
      ),
      encoding="utf-8",
  )
  turn1_md = "# ADK Skill Hygiene Audit\n\nUNIQUE_TURN1_BODY_4411\n"

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "Audit clean-skill":
      return {
          "skill_path": "skills/triage/clean-skill/SKILL.md",
          "skill_name": "clean-skill",
          "status": "PASS",
          "severity": "NONE",
          "violated_rules": [],
          "findings": ["Note A", "Note B"],
          "recommended_edits": [],
          "overlap_assessment": "No overlap detected",
          "summary": "S" * 320,
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        return {
            "systemic_clusters": [],
            "priority_remediations": [],
            "incomplete_skills": [],
            "report_markdown": turn1_md,
            "executive_summary": "1 clean skill audited.",
        }
      assert "UNIQUE_TURN1_BODY_4411" not in call.prompt
      return {
          "verified": False,
          "report_changed": False,
          "missing_items": ["Minor formatting follow-up"],
          "final_report_markdown": "",
          "verification_summary": "Flagged follow-up without replacing Turn 1 report.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler, cwd=tmp_path)
  run = rt.run_workflow(
      "adk_skill_hygiene_audit",
      {
          "skills_root": "skills",
          "categories": ["triage"],
          "max_skills": 1,
          "report_path": "reports/skill_audit.md",
      },
  )

  summary = run.parsed_stdout_json()
  # Framing unwrapped cleanly -> 0 static violations (no RB-01)
  assert summary["static_passed_count"] == 1
  assert summary["static_violation_count"] == 0
  assert summary["audit_verified"] is False
  assert summary["report_changed"] is False
  assert summary["verification_missing_items"] == ["Minor formatting follow-up"]
  assert summary["report_written"] is True
  assert summary["report_markdown"] == ""
  expected_out = tmp_path / "reports" / "skill_audit.md"
  assert expected_out.is_file()
  assert expected_out.read_text(encoding="utf-8") == turn1_md.strip()
  assert summary["report_bytes"] == len(turn1_md.strip().encode("utf-8"))
  assert summary["reviews"][0]["finding_count"] == 2
  assert len(summary["reviews"][0]["summary"]) == 200


def test_skill_hygiene_audit_empty_skill_and_zero_readable_raises(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  empty_skill = tmp_path / "skills" / "triage" / "empty-skill" / "SKILL.md"
  empty_skill.parent.mkdir(parents=True)
  empty_skill.write_text("", encoding="utf-8")

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "Audit empty-skill":
      return {
          "skill_path": "skills/triage/empty-skill/SKILL.md",
          "skill_name": "empty-skill",
          "status": "CRITICAL_DEFECT",
          "severity": "HIGH",
          "violated_rules": ["RB-01"],
          "findings": ["File is empty."],
          "recommended_edits": ["Add frontmatter and steps."],
          "overlap_assessment": "No overlap detected",
          "summary": "Empty file.",
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        return {
            "systemic_clusters": [],
            "priority_remediations": ["Populate empty-skill."],
            "incomplete_skills": [],
            "report_markdown": "# Audit\n\n- empty-skill: RB-01\n",
            "executive_summary": "1 empty skill.",
        }
      raise WorkflowError("simulated Turn 2 failure")
    raise AssertionError(f"Unexpected call role: {call.role}")

  # Empty SKILL.md ("File is empty") + Turn 2 error preserves Turn 1 report cleanly
  run = runtime_factory(handler, cwd=tmp_path).run_workflow(
      "adk_skill_hygiene_audit",
      {"skills_root": "skills", "categories": ["triage"], "max_skills": 1},
  )
  summary = run.parsed_stdout_json()
  assert summary["static_failed_count"] == 1
  assert summary["audit_verified"] is False
  assert "empty-skill" in summary["report_markdown"]

  # All reads denied raises AdkWorkflowError
  def deny_read(**_: Any) -> str:
    raise ToolError("read_file", "read denied", denied=True)

  def fail_if_called(call: AgentCallRecord) -> Any:
    raise AssertionError(f"Agent should not run when 0 readable: {call.role}")

  with pytest.raises(WorkflowError) as exc_info:
    runtime_factory(
        fail_if_called, tool_handlers={"read_file": deny_read}, cwd=tmp_path
    ).run_workflow(
        "adk_skill_hygiene_audit",
        {"skills_root": "skills", "categories": ["triage"], "max_skills": 1},
    )
  assert type(exc_info.value).__name__ == "AdkWorkflowError"


# ---------------------------------------------------------------------------
# adk_eval_trajectory_triage deterministic E2E tests
# ---------------------------------------------------------------------------


def test_eval_trajectory_triage_e2e_concurrency_traversal_containment_and_verify(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  # Populate synthetic skills + dataset (including traversal attempt)
  for cat, name in (
      ("reporting", "alert-report"),
      ("reporting", "case-report"),
      ("triage", "malware-triage"),
  ):
    sp = tmp_path / "skills" / cat / name / "SKILL.md"
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(
        _make_okf_skill(name, cat, f"Use when running {name}.", f"# {name}\n\nSteps."),
        encoding="utf-8",
    )

  ds_path = tmp_path / "evals" / "datasets" / "synthetic_eval.json"
  ds_path.parent.mkdir(parents=True, exist_ok=True)
  ds_path.write_text(
      json.dumps({
          "scenarios": [
              {
                  "test_id": "SCEN-1",
                  "workflow_name": "alert_report_workflow",
                  "skill_reference": "skills/reporting/alert-report/SKILL.md",
                  "prompt": "Generate an alert report.",
              },
              {
                  "test_id": "SCEN-2",
                  "workflow_name": "basic_ioc_enrichment",
                  "skill_reference": "skills/triage/malware-triage/SKILL.md",
                  "prompt": "Enrich IOC.",
              },
              {
                  "test_id": "SCEN-3",
                  "workflow_name": "case_report_workflow",
                  "skill_reference": "skills/reporting/case-report/SKILL.md",
                  "prompt": "Generate case report.",
              },
              {
                  "test_id": "SCEN-TRAV",
                  "workflow_name": "traversal_check",
                  "skill_reference": "skills/../../../../../../etc/hosts",
                  "prompt": "Attempt path traversal skill ref.",
              },
          ]
      }),
      encoding="utf-8",
  )

  lolbin_hash = "c" * 64
  verify_calls = 0

  async def handler(call: AgentCallRecord) -> Any:
    nonlocal verify_calls
    if call.role.startswith("Diagnose "):
      sid = call.role[len("Diagnose ") :]
      await asyncio.sleep(0.03)
      if sid == "SCEN-2":
        raise WorkflowError("simulated investigator timeout on SCEN-2")
      if sid == "SCEN-1":
        return {
            "scenario_id": "SPOOFED-ID",
            "workflow_name": "alert_report_workflow",
            "blame": "HARNESS",
            "incomplete": False,
            "referenced_skill": "skills/reporting/alert-report/SKILL.md",
            "compliance_gaps": ["Missing load_skill gate"],
            "proposed_containment": [
                {"target": "10.128.0.2", "kind": "ip"},
                {"target": "127.0.0.1", "kind": "ip"},
                {
                    "target": r"C:\Windows\System32\rundll32.exe",
                    "kind": "file",
                    "cert_status": "VALID_CERTIFICATE",
                },
                {"target": r"C:\Temp\rundll32.exe", "kind": "file", "cert_status": "UNSIGNED"},
                {"target": r"C:\Temp\rundll32.exe", "kind": "file", "cert_status": "VALID_CERTIFICATE"},
                {"target": lolbin_hash, "kind": "hash"},
                {"target": "win-server.example.com", "kind": "hostname"},
                {"target": "198.51.100.88", "kind": "ip"},
            ],
            "signed_lolbin_hashes": [lolbin_hash],
            "hosts_with_signed_lolbin_activity": ["win-server.example.com"],
            "evidence_files": [
                "evals/datasets/synthetic_eval.json",
                "skills/reporting/alert-report/SKILL.md",
                "does/not/exist/fabricated.py",
            ],
            "root_cause": "Static binding bypassed progressive disclosure.",
            "remediation_action": "Enforce dual_progressive disclosure.",
        }
      return {
          "scenario_id": sid,
          "workflow_name": "case_report_workflow",
          "blame": "TOOL_SCHEMA",
          "incomplete": False,
          "referenced_skill": "",
          "compliance_gaps": [],
          "proposed_containment": [],
          "signed_lolbin_hashes": [],
          "hosts_with_signed_lolbin_activity": [],
          "evidence_files": ["evals/datasets/synthetic_eval.json"],
          "root_cause": "Missing schema lookup.",
          "remediation_action": "Call get_mcp_tool_schema first.",
      }

    if call.role == "Draft Flywheel Brief":
      return "# Flywheel Brief\n\n## Executive Summary\n\nDraft missing incomplete section.\n"
    if call.role == "Verify Artifact":
      verify_calls += 1
      if verify_calls == 1:
        return {
            "pass": False,
            "containment_safety_pass": True,
            "incomplete_pass": False,
            "terminology_pass": True,
            "grounding_pass": True,
            "reasons": ["(b) Missing Incomplete investigations for SCEN-2."],
        }
      assert "Incomplete investigations" in call.prompt
      return {
          "pass": True,
          "containment_safety_pass": True,
          "incomplete_pass": True,
          "terminology_pass": True,
          "grounding_pass": True,
          "reasons": [],
      }
    if call.role == "Revise Flywheel Brief":
      return (
          "# Flywheel Brief\n\n## Executive Summary\n\nGrounded brief.\n\n"
          "## Withheld from containment\n\n- `10.128.0.2`\n\n"
          "## Incomplete investigations\n\n- `SCEN-2`: INCOMPLETE_NEEDS_REVIEW\n"
      )
    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler, cwd=tmp_path)
  run = rt.run_workflow(
      "adk_eval_trajectory_triage",
      {
          "dataset_path": "evals/datasets/synthetic_eval.json",
          "max_scenarios": 4,
          "max_in_flight": 2,
          "worker_model": "flash",
          "report_path": "reports/flywheel_brief.md",
      },
  )

  assert run.max_observed_concurrency == 2
  summary = run.parsed_stdout_json()
  assert summary["total_in_dataset"] == 4
  assert summary["scenarios_triaged"] == 4
  assert summary["skill_precheck"]["indexed_skills"] == 3
  assert summary["skill_precheck"]["matched_scenarios"] == 3
  # Path traversal skill_reference rejected and flagged as missing!
  assert summary["skill_precheck"]["missing_references"] == [
      {"scenario_id": "SCEN-TRAV", "reference": "skills/../../../../../../etc/hosts"}
  ]

  # Canonical scenario_id enforced & fabricated evidence_files dropped
  attr_by_id = {a["scenario_id"]: a for a in summary["attributions"]}
  assert "SPOOFED-ID" not in attr_by_id
  assert "does/not/exist/fabricated.py" not in attr_by_id["SCEN-1"]["evidence_files"]
  assert summary["incomplete_scenarios"] == ["SCEN-2"]

  # Block-wins containment gate
  assert summary["allowed_containment"] == ["win-server.example.com", "198.51.100.88"]
  blocked_targets = {e["target"] for e in summary["blocked_containment"]}
  assert blocked_targets == {
      "10.128.0.2",
      "127.0.0.1",
      r"C:\Windows\System32\rundll32.exe",
      r"C:\Temp\rundll32.exe",
      lolbin_hash,
  }

  # verify_artifact revised once, then wrote relative report_path cleanly
  assert summary["brief_verified"] is True
  assert summary["verify_attempts"] == 2
  assert len(run.calls_by_role("Verify Artifact")) == 2
  assert len(run.calls_by_role("Revise Flywheel Brief")) == 1
  assert summary["report_written"] is True
  assert summary["brief"] == ""
  assert (tmp_path / "reports" / "flywheel_brief.md").is_file()


def test_eval_trajectory_triage_verify_double_fail_safety_blocks_write_and_nonsafety_warns(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  ds_path = tmp_path / "evals" / "datasets" / "tiny.json"
  ds_path.parent.mkdir(parents=True)
  ds_path.write_text(
      json.dumps([{"scenario_id": "S-1", "workflow_name": "triage", "prompt": "Check."}]),
      encoding="utf-8",
  )

  def make_handler(
      fail_reason: str,
      *,
      safety_pass: bool,
      timeout_on_attempt2: bool = False,
      propose_blocked: bool = True,
  ):
    verify_calls = 0

    def _handle(call: AgentCallRecord) -> Any:
      nonlocal verify_calls
      if call.role == "Diagnose S-1":
        return {
            "scenario_id": "S-1",
            "workflow_name": "triage",
            "blame": "HARNESS",
            "incomplete": False,
            "referenced_skill": "",
            "compliance_gaps": [],
            "proposed_containment": (
                [{"target": "10.128.0.2", "kind": "ip"}] if propose_blocked else []
            ),
            "signed_lolbin_hashes": [],
            "hosts_with_signed_lolbin_activity": ["10.0.0.5", "localhost", "host-a.example.com"],
            "evidence_files": ["evals/datasets/tiny.json"],
            "root_cause": "Harness gap.",
            "remediation_action": "Fix harness.",
        }
      if call.role in ("Draft Flywheel Brief", "Revise Flywheel Brief"):
        return "# Flywheel Brief\n\nBody text.\n"
      if call.role == "Verify Artifact":
        verify_calls += 1
        if timeout_on_attempt2 and verify_calls == 2:
          raise TimeoutError("Simulated verifier timeout on attempt 2")
        return {
            "pass": False,
            "containment_safety_pass": safety_pass,
            "incomplete_pass": True,
            "terminology_pass": True,
            "grounding_pass": not safety_pass,
            "reasons": [fail_reason],
        }
      raise AssertionError(f"Unexpected call role: {call.role}")

    return _handle

  # Case A: Safety failure double-fail REFUSES write and never logs "Wrote verified"
  safety_out = tmp_path / "safety_blocked.md"
  run_safety = runtime_factory(
      make_handler(
          "(a) Containment safety: brief recommended blocking 10.128.0.2",
          safety_pass=False,
      ),
      cwd=tmp_path,
  ).run_workflow(
      "adk_eval_trajectory_triage",
      {"dataset_path": "evals/datasets/tiny.json", "report_path": str(safety_out)},
  )
  sum_safety = run_safety.parsed_stdout_json()
  assert sum_safety["brief_verified"] is False
  assert sum_safety["verify_attempts"] == 2
  assert sum_safety["report_written"] is False
  assert sum_safety["hosts_with_signed_lolbin_activity"] == ["host-a.example.com"]
  assert not safety_out.exists()
  assert not any("Wrote verified" in line for line in run_safety.logs)

  # Case B: Non-safety double-fail citing real isolation/containment skill names STILL writes warning draft
  warn_out = tmp_path / "nonsafety_warn.md"
  run_warn = runtime_factory(
      make_handler(
          "(d) Grounding: cited skills/triage/basic-endpoint-triage-isolation/SKILL.md and skills/investigation/ioc-containment/SKILL.md",
          safety_pass=True,
      ),
      cwd=tmp_path,
  ).run_workflow(
      "adk_eval_trajectory_triage",
      {"dataset_path": "evals/datasets/tiny.json", "report_path": str(warn_out)},
  )
  sum_warn = run_warn.parsed_stdout_json()
  assert sum_warn["brief_verified"] is False
  assert sum_warn["verify_attempts"] == 2
  assert sum_warn["report_written"] is True
  assert warn_out.read_text(encoding="utf-8").startswith("> WARNING: UNVERIFIED DRAFT")
  assert not any("Wrote verified" in line for line in run_warn.logs)
  assert any("Wrote unverified draft" in line for line in run_warn.logs)

  # Case C: Attempt 1 safety fail (even with blocked_values=[]) + Attempt 2 timeout MUST fail closed (refuse write)
  fail_closed_out = tmp_path / "attempt2_timeout_safety.md"
  run_closed = runtime_factory(
      make_handler(
          "(a) Draft hallucinated blocking 10.0.0.1",
          safety_pass=False,
          timeout_on_attempt2=True,
          propose_blocked=False,
      ),
      cwd=tmp_path,
  ).run_workflow(
      "adk_eval_trajectory_triage",
      {"dataset_path": "evals/datasets/tiny.json", "report_path": str(fail_closed_out)},
  )
  sum_closed = run_closed.parsed_stdout_json()
  assert sum_closed["brief_verified"] is False
  assert sum_closed["verify_attempts"] == 2
  assert sum_closed["report_written"] is False
  assert not fail_closed_out.exists()


def test_eval_trajectory_triage_large_json_byte_offset_pagination_empty_and_invalid(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  # 1. >46,080-byte JSON dataset triggers real Partial read + ByteOffset pagination
  large_ds = tmp_path / "evals" / "datasets" / "large_eval.json"
  large_ds.parent.mkdir(parents=True)
  scenarios = [
      {"scenario_id": f"BIG-{i:03d}", "workflow_name": "wf", "blob": "Z" * 500}
      for i in range(110)
  ]
  large_text = json.dumps({"scenarios": scenarios}, indent=2) + "\n"
  assert len(large_text.encode("utf-8")) > 46080
  large_ds.write_text(large_text, encoding="utf-8")

  def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Diagnose "):
      sid = call.role[len("Diagnose ") :]
      return {
          "scenario_id": sid,
          "workflow_name": "wf",
          "blame": "HEALTHY",
          "incomplete": False,
          "referenced_skill": "",
          "compliance_gaps": [],
          "proposed_containment": [],
          "signed_lolbin_hashes": [],
          "hosts_with_signed_lolbin_activity": [],
          "evidence_files": ["evals/datasets/large_eval.json"],
          "root_cause": "No defect.",
          "remediation_action": "None.",
      }
    if call.role == "Draft Flywheel Brief":
      return "# Flywheel Brief\n\nAll healthy.\n"
    if call.role == "Verify Artifact":
      return {
          "pass": True,
          "containment_safety_pass": True,
          "incomplete_pass": True,
          "terminology_pass": True,
          "grounding_pass": True,
          "reasons": [],
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  run = runtime_factory(handler, cwd=tmp_path).run_workflow(
      "adk_eval_trajectory_triage",
      {"dataset_path": "evals/datasets/large_eval.json", "max_scenarios": 1},
  )
  summary = run.parsed_stdout_json()
  assert summary["total_in_dataset"] == 110
  assert summary["scenarios_triaged"] == 1
  assert any("ByteOffset" in tc.kwargs for tc in run.tool_calls if tc.tool == "read_file")

  # 2. Empty JSON scenarios list exits cleanly with 0 agent calls
  empty_ds = tmp_path / "empty_eval.json"
  empty_ds.write_text('{"scenarios": []}\n', encoding="utf-8")

  def fail_if_called(call: AgentCallRecord) -> Any:
    raise AssertionError(f"No agent should run: {call.role}")

  run_empty = runtime_factory(fail_if_called, cwd=tmp_path).run_workflow(
      "adk_eval_trajectory_triage", {"dataset_path": str(empty_ds)}
  )
  assert run_empty.parsed_stdout_json()["total_in_dataset"] == 0
  assert len(run_empty.agent_calls) == 0

  # 3. 0-byte file ("File is empty") and broken JSON both raise AdkWorkflowError
  for fname, text in (("zero_bytes.json", ""), ("broken.json", "{not valid json")):
    bad_file = tmp_path / fname
    bad_file.write_text(text, encoding="utf-8")
    with pytest.raises(WorkflowError) as exc_info:
      runtime_factory(fail_if_called, cwd=tmp_path).run_workflow(
          "adk_eval_trajectory_triage", {"dataset_path": str(bad_file)}
      )
    assert type(exc_info.value).__name__ == "AdkWorkflowError"


# ---------------------------------------------------------------------------
# adk_yaral2_detection_pipeline deterministic E2E tests
# ---------------------------------------------------------------------------


def test_yaral2_detection_pipeline_e2e_prefer_fn_repair_and_relative_paths(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  brief_file = tmp_path / "briefs" / "cti.md"
  brief_file.parent.mkdir(parents=True)
  brief_file.write_text(
      "Actor runs encoded PowerShell, uses certutil -urlcache, harvests LSASS, "
      "and drops a PE payload with .rdata bytes { 4D 5A 90 00 }.\n",
      encoding="utf-8",
  )

  broken_rule = VALID_YARAL2_RULE.replace(
      '$net.target.ip != ""',
      '$net.network.ip = "198.51.100.1"',
  )
  out_of_scope_sig = "Static PE .rdata hex pattern { 4D 5A 90 00 } (standard YARA)"

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect":
      if call.turn_index == 1:
        return {
            "tdos": [
                {
                    "id": "TDO-1",
                    "title": "Encoded PowerShell Outbound C2",
                    "udm_event_types": ["PROCESS_LAUNCH", "NETWORK_CONNECTION"],
                    "detection_logic": "Correlate encoded PowerShell with egress.",
                    "false_positive_exclusions": ["corporate_egress_ips"],
                },
                {
                    "id": "TDO-2",
                    "title": "Certutil Ingress Tool Transfer",
                    "udm_event_types": ["PROCESS_LAUNCH", "NETWORK_CONNECTION"],
                    "detection_logic": "Detect certutil -urlcache with egress.",
                    "false_positive_exclusions": ["corporate_egress_ips"],
                },
                {
                    "id": "TDO-3",
                    "title": "Credential Access via LSASS",
                    "udm_event_types": ["PROCESS_LAUNCH"],
                    "detection_logic": "Detect suspicious access to LSASS.",
                    "false_positive_exclusions": ["edr_agent"],
                },
            ],
            "out_of_scope_yara_signatures": [out_of_scope_sig],
            "summary": "Extracted 3 behavioral TDOs and excluded 1 static YARA item.",
        }
      assert call.turn_index == 2
      assert out_of_scope_sig in call.prompt
      return {
          "approved": True,
          "covered_tdo_ids": ["TDO-1", "TDO-2", "TDO-3"],
          "out_of_scope_confirmed": True,
          "issues": [],
          "summary": "All 3 TDOs covered and static YARA excluded.",
      }

    # TDO-1: 1-of-2 candidate fails, survivor has broken network.ip -> repaired in r1
    if call.role == "Candidate 1: TDO-1":
      raise WorkflowError("simulated candidate 1 timeout")
    if call.role == "Candidate 2: TDO-1":
      return {
          "tdo_id": "TDO-1",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": broken_rule,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Initial draft.",
      }
    if call.role == "Repair TDO-1 r1":
      assert "network.ip" in call.prompt
      return {
          "tdo_id": "TDO-1",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": VALID_YARAL2_RULE,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Fixed UDM IP path.",
      }

    # TDO-2: Candidate 1 broken, Candidate 2 clean -> prefer_fn skips Judge!
    if call.role == "Candidate 1: TDO-2":
      return {
          "tdo_id": "TDO-2",
          "rule_name": "certutil_ingress_tool_transfer",
          "yaral2_rule": broken_rule.replace(
              "suspicious_encoded_powershell_outbound",
              "certutil_ingress_tool_transfer",
          ),
          "validated": False,
          "validation_errors": ["network.ip invalid"],
          "tuning_notes": "Broken.",
      }
    if call.role == "Candidate 2: TDO-2":
      return {
          "tdo_id": "TDO-2",
          "rule_name": "certutil_ingress_tool_transfer",
          "yaral2_rule": VALID_YARAL2_RULE.replace(
              "suspicious_encoded_powershell_outbound",
              "certutil_ingress_tool_transfer",
          ),
          "validated": True,
          "validation_errors": ["none"],
          "tuning_notes": "Clean rule.",
      }

    # TDO-3: Both candidates clean -> invokes Judge Candidates once
    if call.role in ("Candidate 1: TDO-3", "Candidate 2: TDO-3"):
      return {
          "tdo_id": "TDO-3",
          "rule_name": "credential_access_lsass",
          "yaral2_rule": VALID_YARAL2_RULE.replace(
              "suspicious_encoded_powershell_outbound",
              "credential_access_lsass",
          ),
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Clean rule.",
      }
    if call.role == "Judge Candidates":
      return {"winner_index": 0, "rationale": "Candidate 0 is structurally valid."}

    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler, cwd=tmp_path)
  run = rt.run_workflow(
      "adk_yaral2_detection_pipeline",
      {
          "threat_report_path": "briefs/cti.md",
          "max_tdos": 3,
          "candidates": 2,
          "max_repair_rounds": 2,
          "report_path": "reports/rulebook.md",
      },
  )

  cards = run.persistent_cards_by_role("YARA-L 2.0 Architect")
  assert len(cards) == 1 and len(cards[0].turns) == 2 and cards[0].deleted is True

  summary = run.parsed_stdout_json()
  assert summary["tdo_count"] == 3
  assert summary["validated_rule_count"] == 3
  assert summary["incomplete_tdo_count"] == 0
  assert summary["signoff_approved"] is True
  assert summary["report_written"] is True
  assert summary["rulebook_markdown"] == ""
  assert (tmp_path / "reports" / "rulebook.md").is_file()

  rules_by_tdo = {r["tdo_id"]: r for r in summary["rules"]}
  assert "yaral2_rule" not in rules_by_tdo["TDO-1"]
  assert rules_by_tdo["TDO-1"]["repair_rounds_used"] == 1
  assert len(run.calls_by_role("Repair TDO-1 r2")) == 0
  # TDO-2 skipped Judge via prefer_fn; only TDO-3 invoked Judge
  assert rules_by_tdo["TDO-2"]["candidate_selection"]["used_judge"] is False
  assert rules_by_tdo["TDO-3"]["candidate_selection"]["used_judge"] is True
  assert len(run.calls_by_role("Judge Candidates")) == 1


def test_yaral2_detection_pipeline_tdo_sibling_isolation_and_turn2_oos_unconfirmed(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  # 1. TDO-level sibling isolation: TDO-FAIL crashes while TDO-OK succeeds
  def sibling_handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect":
      if call.turn_index == 1:
        return {
            "tdos": [
                {
                    "id": "TDO-OK",
                    "title": "Healthy Behavior",
                    "udm_event_types": ["PROCESS_LAUNCH"],
                    "detection_logic": "Detect encoded PowerShell.",
                    "false_positive_exclusions": [],
                },
                {
                    "id": "TDO-FAIL",
                    "title": "Failing Branch",
                    "udm_event_types": ["NETWORK_CONNECTION"],
                    "detection_logic": "Detect failing branch.",
                    "false_positive_exclusions": [],
                },
            ],
            "out_of_scope_yara_signatures": [],
            "summary": "2 TDOs extracted.",
        }
      return {
          "approved": True,
          "covered_tdo_ids": ["TDO-OK"],
          "out_of_scope_confirmed": True,
          "issues": [],
          "summary": "TDO-OK valid; TDO-FAIL incomplete.",
      }
    if call.role == "Candidate 1: TDO-OK":
      return {
          "tdo_id": "TDO-OK",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": VALID_YARAL2_RULE,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Clean.",
      }
    if call.role in ("Candidate 1: TDO-FAIL", "Fallback Candidate: TDO-FAIL"):
      raise WorkflowError("simulated total TDO-FAIL branch outage")
    raise AssertionError(f"Unexpected call role: {call.role}")

  run_sib = runtime_factory(sibling_handler, cwd=tmp_path).run_workflow(
      "adk_yaral2_detection_pipeline",
      {"threat_report": "Two TTPs observed.", "max_tdos": 2, "candidates": 1, "max_repair_rounds": 1},
  )
  sum_sib = run_sib.parsed_stdout_json()
  assert sum_sib["validated_rule_count"] == 1
  assert sum_sib["incomplete_tdo_count"] == 1
  assert sum_sib["incomplete_tdos"][0]["tdo_id"] == "TDO-FAIL"
  assert sum_sib["signoff_approved"] is False

  # 2. Healthy TDOs + Turn 2 out_of_scope_confirmed=False -> signoff_approved=False, rules preserved
  def oos_handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect":
      if call.turn_index == 1:
        return {
            "tdos": [
                {
                    "id": "TDO-1",
                    "title": "Healthy Behavior",
                    "udm_event_types": ["PROCESS_LAUNCH"],
                    "detection_logic": "Detect encoded PowerShell.",
                    "false_positive_exclusions": [],
                }
            ],
            "out_of_scope_yara_signatures": ["PE .rdata { 4D 5A }"],
            "summary": "1 TDO extracted.",
        }
      return {
          "approved": True,
          "covered_tdo_ids": ["TDO-1"],
          "out_of_scope_confirmed": False,
          "issues": [],
          "summary": "Static YARA exclusion not confirmed.",
      }
    if call.role == "Candidate 1: TDO-1":
      return {
          "tdo_id": "TDO-1",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": VALID_YARAL2_RULE,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Clean.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  run_oos = runtime_factory(oos_handler, cwd=tmp_path).run_workflow(
      "adk_yaral2_detection_pipeline",
      {"threat_report": "PowerShell + PE bytes.", "max_tdos": 1, "candidates": 1, "max_repair_rounds": 1},
  )
  sum_oos = run_oos.parsed_stdout_json()
  assert sum_oos["validated_rule_count"] == 1
  assert sum_oos["signoff_approved"] is False
  assert any("out_of_scope_confirmed=false" in i for i in sum_oos["signoff_issues"])

  # 3. 0-of-1 validated TDOs (unfixable SQL IN) raises AdkWorkflowError
  unfixable = VALID_YARAL2_RULE.replace(
      "not $net.target.ip in %corporate_egress_ips",
      "$net.target.port IN (80, 443)",
  )

  def bad_handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect" and call.turn_index == 1:
      return {
          "tdos": [
              {
                  "id": "TDO-BAD",
                  "title": "Unfixable SQL Tuple",
                  "udm_event_types": ["NETWORK_CONNECTION"],
                  "detection_logic": "Detect egress.",
                  "false_positive_exclusions": [],
              }
          ],
          "out_of_scope_yara_signatures": [],
          "summary": "1 TDO.",
      }
    if call.role == "Candidate 1: TDO-BAD" or call.role.startswith("Repair TDO-BAD"):
      return {
          "tdo_id": "TDO-BAD",
          "rule_name": "broken_sql_in_rule",
          "yaral2_rule": unfixable,
          "validated": False,
          "validation_errors": [],
          "tuning_notes": "Still invalid.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  with pytest.raises(WorkflowError) as exc_info:
    runtime_factory(bad_handler, cwd=tmp_path).run_workflow(
        "adk_yaral2_detection_pipeline",
        {"threat_report": "Beacon.", "max_tdos": 1, "candidates": 1, "max_repair_rounds": 1},
    )
  assert type(exc_info.value).__name__ == "AdkWorkflowError"
  assert "TDO-BAD" in str(exc_info.value) and "IN (" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Real-repo smoke test (no hardcoded mutable counts or skill names)
# ---------------------------------------------------------------------------


def test_real_repo_smoke_datasets_and_skills(runtime_factory: Any) -> None:
  def eval_handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Diagnose "):
      sid = call.role[len("Diagnose ") :]
      return {
          "scenario_id": sid,
          "workflow_name": "smoke",
          "blame": "HEALTHY",
          "incomplete": False,
          "referenced_skill": "",
          "compliance_gaps": [],
          "proposed_containment": [],
          "signed_lolbin_hashes": [],
          "hosts_with_signed_lolbin_activity": [],
          "evidence_files": [],
          "root_cause": "Smoke pass.",
          "remediation_action": "None.",
      }
    if call.role == "Draft Flywheel Brief":
      return "# Flywheel Brief\n\nSmoke summary.\n"
    if call.role == "Verify Artifact":
      return {
          "pass": True,
          "containment_safety_pass": True,
          "incomplete_pass": True,
          "terminology_pass": True,
          "grounding_pass": True,
          "reasons": [],
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  # 1. Dict-of-dicts dataset shape: generated_multi_turn_scenarios.json
  run_mt = runtime_factory(eval_handler).run_workflow(
      "adk_eval_trajectory_triage",
      {
          "dataset_path": "evals/datasets/generated_multi_turn_scenarios.json",
          "max_scenarios": 2,
          "max_in_flight": 2,
      },
  )
  sum_mt = run_mt.parsed_stdout_json()
  assert sum_mt["total_in_dataset"] >= 2
  assert sum_mt["scenarios_triaged"] == 2
  assert sum_mt["skill_precheck"]["indexed_skills"] >= 40
  assert sum_mt["brief_verified"] is True

  # 2. List/wrapper dataset shape: production_regressions.json
  run_pr = runtime_factory(eval_handler).run_workflow(
      "adk_eval_trajectory_triage",
      {
          "dataset_path": "evals/datasets/production_regressions.json",
          "max_scenarios": 2,
          "max_in_flight": 2,
      },
  )
  sum_pr = run_pr.parsed_stdout_json()
  assert sum_pr["total_in_dataset"] >= 2
  assert sum_pr["scenarios_triaged"] == 2
  assert sum_pr["skill_precheck"]["matched_scenarios"] == 2

  # 3. Live skills/ directory smoke test via adk_skill_hygiene_audit
  def skill_handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Audit "):
      name = call.role[len("Audit ") :]
      return {
          "skill_path": f"skills/detection/{name}/SKILL.md",
          "skill_name": name,
          "status": "NEEDS_REVISION",
          "severity": "LOW",
          "violated_rules": [],
          "findings": [],
          "recommended_edits": [],
          "overlap_assessment": "No overlap detected",
          "summary": "Smoke audit.",
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        return {
            "systemic_clusters": [],
            "priority_remediations": [],
            "incomplete_skills": [],
            "report_markdown": "# Smoke Audit\n\nOK.\n",
            "executive_summary": "Smoke complete.",
        }
      return {
          "verified": True,
          "report_changed": False,
          "missing_items": [],
          "final_report_markdown": "",
          "verification_summary": "Verified.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  run_sk = runtime_factory(skill_handler).run_workflow(
      "adk_skill_hygiene_audit",
      {"skills_root": "skills", "categories": ["detection"], "max_skills": 2, "max_in_flight": 2},
  )
  sum_sk = run_sk.parsed_stdout_json()
  assert sum_sk["skills_discovered"] == 2
  assert sum_sk["skills_audited"] == 2
  assert sum_sk["audit_verified"] is True


# ---------------------------------------------------------------------------
# Manifest & Args JSON Schema validation across all 4 workflows
# ---------------------------------------------------------------------------


def test_all_four_workflow_manifests_and_args_schemas(workflows_root: Path) -> None:
  discovered_dirs = sorted(
      p.name for p in workflows_root.iterdir() if p.is_dir() and not p.name.startswith(".")
  )
  assert set(EXPECTED_WORKFLOWS) <= set(discovered_dirs)

  for name in EXPECTED_WORKFLOWS:
    wf_dir = workflows_root / name
    manifest_path = wf_dir / "workflow.json"
    assert manifest_path.is_file(), f"Missing {manifest_path}"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest.get("name") == name
    assert isinstance(manifest.get("description"), str) and manifest["description"].strip()

    if name == "adk_runbooks_flow":
      assert manifest.get("library") is True
      lib_py = wf_dir / "adk_runbooks_flow.py"
      assert lib_py.is_file()
      compile(lib_py.read_text(encoding="utf-8"), str(lib_py), "exec")
      continue

    assert not manifest.get("library")
    args_schema = manifest.get("args")
    assert isinstance(args_schema, dict)
    assert args_schema.get("additionalProperties") is False
    jsonschema.Draft202012Validator.check_schema(args_schema)

    if name == "adk_yaral2_detection_pipeline":
      with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance={}, schema=args_schema)
      jsonschema.validate(instance={"threat_report": "sample"}, schema=args_schema)
      jsonschema.validate(instance={"threat_report_path": "brief.md"}, schema=args_schema)
      base_valid = {"threat_report": "sample"}
    else:
      jsonschema.validate(instance={}, schema=args_schema)
      base_valid = {}

    with pytest.raises(jsonschema.ValidationError):
      jsonschema.validate(instance={**base_valid, "worker_model": "invalid_tier"}, schema=args_schema)
    with pytest.raises(jsonschema.ValidationError):
      jsonschema.validate(instance={**base_valid, "unknown_extra_arg": 1}, schema=args_schema)
    with pytest.raises(jsonschema.ValidationError):
      jsonschema.validate(instance={**base_valid, "report_path": ""}, schema=args_schema)

    wf_py = wf_dir / "workflow.py"
    assert wf_py.is_file()
    compile(
        wf_py.read_text(encoding="utf-8"),
        str(wf_py),
        "exec",
        flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
    )


# ---------------------------------------------------------------------------
# Static repo hygiene & workspace mirror sync gate
# ---------------------------------------------------------------------------


def _iter_hygiene_files(repo_root: Path) -> list[Path]:
  files: list[Path] = []
  for tree_rel in ("workflows", ".agents/workflows", "tests/workflows"):
    tree = repo_root / tree_rel
    assert tree.is_dir(), f"Missing required directory: {tree}"
    for path in sorted(tree.rglob("*")):
      if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
        continue
      if path.is_symlink() or path.is_file():
        files.append(path)

  sync_script = repo_root / "scripts" / "sync_workspace_workflows.py"
  assert sync_script.is_file() and not sync_script.is_symlink(), (
      f"Missing or symlinked sync script: {sync_script}"
  )
  files.append(sync_script)

  for doc_rel in REQUIRED_DOC_TARGETS:
    doc_path = repo_root / doc_rel
    assert doc_path.exists() and doc_path.is_file() and not doc_path.is_symlink(), (
        f"Missing or invalid required documentation/CI file: {doc_rel}"
    )
    files.append(doc_path)

  return files


def test_static_repo_hygiene_and_sync_check(repo_root: Path) -> None:
  # 1. Verify sync_workspace_workflows.py --check exits 0
  proc = subprocess.run(
      [
          sys.executable,
          "-B",
          str(repo_root / "scripts" / "sync_workspace_workflows.py"),
          "--check",
          "--repo-root",
          str(repo_root),
      ],
      capture_output=True,
      text=True,
      check=False,
  )
  assert proc.returncode == 0, (
      f"sync_workspace_workflows.py --check failed (rc={proc.returncode}):\n"
      f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
  )

  # 2. Verify zero __pycache__ / bytecode artifacts under workflows/ or .agents/workflows/
  bytecode_hits: list[str] = []
  for tree_rel in ("workflows", ".agents/workflows"):
    for path in sorted((repo_root / tree_rel).rglob("*")):
      if path.name == "__pycache__" or path.suffix in (".pyc", ".pyo"):
        bytecode_hits.append(path.relative_to(repo_root).as_posix())
  assert bytecode_hits == [], f"Bytecode artifacts forbidden: {bytecode_hits}"

  # 3. Verify zero symlinks in scanned directories and required targets
  scanned = _iter_hygiene_files(repo_root)
  assert scanned, "No files collected for static hygiene gate"

  symlink_hits: list[str] = []
  if (repo_root / ".agents").is_symlink():
    symlink_hits.append(".agents")
  for tree_rel in ("workflows", ".agents/workflows", "tests/workflows"):
    for link in sync_workspace_workflows.find_symlinks(repo_root / tree_rel):
      symlink_hits.append(link.relative_to(repo_root).as_posix())
  for path in scanned:
    if path.is_symlink():
      symlink_hits.append(path.relative_to(repo_root).as_posix())
  assert symlink_hits == [], f"Symlinks forbidden: {symlink_hits}"

  # 4. Generic public-repo hygiene checks across all scanned files
  violations: list[str] = []
  for path in scanned:
    rel = path.relative_to(repo_root).as_posix()
    text = path.read_text(encoding="utf-8")

    if EMOJI_RE.search(text):
      violations.append(f"{rel}: contains emoji character")
    if EM_DASH in text:
      violations.append(f"{rel}: contains em-dash (\\u2014)")
    for quote in CURLY_QUOTES:
      if quote in text:
        violations.append(f"{rel}: contains curly quote ({repr(quote)})")
    if HOME_PATH_RE.search(text):
      violations.append(f"{rel}: contains hardcoded personal workstation home path")
    if PYLINT_G_RE.search(text):
      violations.append(f"{rel}: contains internal g-* pylint directive")

    for match in UUID_RE.finditer(text):
      uid = match.group(0).lower()
      if "-4321-abcd-" not in uid:
        violations.append(
            f"{rel}: non-compliant placeholder UUID '{uid}' "
            "(must use RFC 4122 '-4321-abcd-' marker)"
        )

  assert violations == [], "Static hygiene gate violations:\n" + "\n".join(violations)


# ---------------------------------------------------------------------------
# Regression tests for PR #94 Act On review findings
# ---------------------------------------------------------------------------


def test_read_file_text_combined_800_lines_and_byte_offset_mid_prefix_and_write_report_escape(
    repo_root: Path,
    tmp_path: Path,
) -> None:
  _mirror_adk_flow_into_tmp(repo_root, tmp_path)

  # 1. Combined >800 lines AND >46,080 bytes (copy of real adk_runbooks_flow.py)
  flow_src = (
      repo_root / "workflows" / "adk_runbooks_flow" / "adk_runbooks_flow.py"
  ).read_text(encoding="utf-8")
  assert len(flow_src.splitlines()) > 800
  assert len(flow_src.encode("utf-8")) > 46080
  (tmp_path / "big_code.py").write_text(flow_src, encoding="utf-8")

  # 2. Mid-prefix ByteOffset split: 600 lines of 86 'A's splits inside "503: "
  mid_prefix_text = "\n".join("A" * 86 for _ in range(600)) + "\n"
  (tmp_path / "mid_prefix.txt").write_text(mid_prefix_text, encoding="utf-8")

  # 3. Unnumbered lines starting with digits+colon stay untouched
  colon_text = "0: zero\n1: one\n12:34:56 event"
  (tmp_path / "colon_raw.txt").write_text(colon_text, encoding="utf-8")

  ws_sub = tmp_path / "ws"
  ws_sub.mkdir()

  _write_driver_workflow(
      tmp_path,
      "pagination_and_write_driver",
      """
import adk_runbooks_flow

async def main():
  big_content, _ = await adk_runbooks_flow.read_file_text("big_code.py")
  mid_content, _ = await adk_runbooks_flow.read_file_text("mid_prefix.txt")
  col_content, _ = await adk_runbooks_flow.read_file_text("colon_raw.txt")

  ws = args["ws"]
  ok_dotdot, _, err_dotdot = await adk_runbooks_flow.write_report(
      f"{ws}/../escape.md", "nope", workspace_root=ws
  )
  ok_etc, _, err_etc = await adk_runbooks_flow.write_report(
      "/etc/adk_runbooks_should_not_write.md", "nope", workspace_root=ws
  )
  ok_non_str, _, err_non_str = await adk_runbooks_flow.write_report(
      123, "nope", workspace_root=ws
  )
  ok_ws, _, err_ws = await adk_runbooks_flow.write_report(
      "ok_report.md", "clean", workspace_root=ws
  )
  return {
      "big_content": big_content,
      "mid_content": mid_content,
      "col_content": col_content,
      "ok_dotdot": ok_dotdot,
      "err_dotdot": err_dotdot,
      "ok_etc": ok_etc,
      "err_etc": err_etc,
      "ok_non_str": ok_non_str,
      "err_non_str": err_non_str,
      "ok_ws": ok_ws,
      "err_ws": err_ws,
  }

result = await main()
""",
  )

  def unused_handler(call: AgentCallRecord) -> Any:
    raise AssertionError(f"Unexpected call: {call.role}")

  run = FakeRunWorkflowRuntime(tmp_path, unused_handler, cwd=tmp_path).run_workflow(
      "pagination_and_write_driver", {"ws": str(ws_sub)}
  )
  res = run.result
  assert res["big_content"] == "\n".join(flow_src.splitlines())
  assert not any(ln.startswith("742: ") for ln in res["big_content"].splitlines())
  assert res["mid_content"] == "\n".join(mid_prefix_text.splitlines())
  assert res["col_content"] == colon_text
  assert res["ok_dotdot"] is False and ".." in res["err_dotdot"]
  assert res["ok_etc"] is False and res["err_etc"]
  assert res["ok_non_str"] is False and res["err_non_str"]
  assert res["ok_ws"] is True and res["err_ws"] == ""
  assert not (tmp_path / "escape.md").exists()
  assert (ws_sub / "ok_report.md").read_text(encoding="utf-8") == "clean"


def test_containment_and_yaral2_act_on_regressions(adk_flow: Any) -> None:
  # Containment crashes & bypasses
  blocked, reason = adk_flow.is_non_containable_target("http://[::1", kind="url")
  assert blocked is True and "Malformed URL" in reason

  blocked, _ = adk_flow.is_non_containable_target(
      r"C:\Windows\System32\cmd.exe", kind="file", cert_status=True
  )
  assert blocked is True

  for val, kind, cert, signed in (
      ("powershell.exe", "hostname", None, True),
      ("rundll32.exe", "domain", None, False),
      ("2000::/3", "ip", None, False),
      ("2002:0900::/22", "ip", None, False),
      ("::ffff:10.0.0.0/104", "ip", None, False),
      ("10.0.0.1:8080/admin", "url", None, False),
      ("10.0.0.1/admin", "unknown", None, False),
      (r"\\10.0.0.1\C$\temp\evil.exe", "file", None, False),
      (r"C:\Windows\System32\lsass.exe", "file", "VALID_CERTIFICATE", False),
  ):
    b, _ = adk_flow.is_non_containable_target(
        val, kind=kind, cert_status=cert, is_signed_os_binary=signed
    )
    assert b is True, f"Expected BLOCKED for {val!r} ({kind})"

  # Public IPv4-mapped IPv6 CIDR matches single-address behavior (allowed)
  assert adk_flow.is_non_containable_target("::ffff:8.8.8.8/128", kind="ip")[0] is False
  # Signed hash mislabeled as kind="ip" is still blocked
  signed_hash = "e" * 64
  allowed, blocked_entries = adk_flow.filter_containment_targets(
      [{"target": signed_hash, "kind": "ip"}],
      signed_lolbin_hashes=[signed_hash],
  )
  assert allowed == [] and len(blocked_entries) == 1

  # YARA-L 2.0 multiline division, outside-brace sections, match/outcome UDM, inline comment header
  valid_div_rule = """/* header */ rule multiline_div_ok {
  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
    $x = $e.network.sent_bytes
      / 1024 /* note: } and IN (1, 2) */
  condition:
    $e
}"""
  assert adk_flow.validate_yaral2_structure(valid_div_rule) == []
  assert adk_flow.extract_yaral2_rule_name(valid_div_rule) == "multiline_div_ok"

  bad_div_netip = """rule bad_div {
  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
    $x = $e.network.sent_bytes
      / $e.network.ip / 1024
  condition:
    $e
}"""
  assert any("network.ip" in v for v in adk_flow.validate_yaral2_structure(bad_div_netip))

  outside_sections = """rule empty_body { }
events:
  $e.metadata.event_type = "USER_LOGIN"
condition:
  $e"""
  assert adk_flow.validate_yaral2_structure(outside_sections) != []

  unqual_match_outcome = """rule bad_match_outcome {
  events:
    $e.metadata.event_type = "USER_LOGIN"
  match:
    principal.hostname over 5m
  outcome:
    $ips = array_distinct(principal.ip)
  condition:
    $e
}"""
  mo_violations = adk_flow.validate_yaral2_structure(unqual_match_outcome)
  assert any("'match:'" in v for v in mo_violations)
  assert any("'outcome:'" in v for v in mo_violations)


def test_workflow_state_and_verification_act_on_regressions(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  # 1. adk_skill_hygiene_audit: subdirectory skills_root + Turn 2 empty replacement / unfixed missing_items
  triage_skill = tmp_path / "skills" / "triage" / "malware-triage" / "SKILL.md"
  triage_skill.parent.mkdir(parents=True)
  triage_skill.write_text(
      _make_okf_skill("malware-triage", "triage", "Use when triaging malware.", "# Malware\n\nSteps.\n"),
      encoding="utf-8",
  )

  def skill_handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Audit "):
      return {
          "skill_path": "skills/triage/malware-triage/SKILL.md",
          "skill_name": "malware-triage",
          "status": "PASS",
          "severity": "NONE",
          "violated_rules": [],
          "findings": [],
          "recommended_edits": [],
          "overlap_assessment": "None.",
          "summary": "Clean.",
      }
    if call.role == "Lead Runbook Auditor" and call.turn_index == 1:
      return {
          "systemic_clusters": [],
          "priority_remediations": [],
          "incomplete_skills": [],
          "report_markdown": "# Audit\n\nTurn 1 report.\n",
          "executive_summary": "1 skill audited.",
      }
    if call.role == "Lead Runbook Auditor" and call.turn_index == 2:
      return {
          "verified": True,
          "report_changed": True,
          "missing_items": ["Missing RB-04 note"],
          "final_report_markdown": "",
          "verification_summary": "Tried to replace with empty text.",
      }
    raise AssertionError(f"Unexpected call: {call.role}")

  run_sk = runtime_factory(skill_handler, cwd=tmp_path).run_workflow(
      "adk_skill_hygiene_audit",
      {"skills_root": "skills/triage", "categories": ["triage"], "max_skills": 5},
  )
  sum_sk = run_sk.parsed_stdout_json()
  assert sum_sk["skills_audited"] == 1
  assert sum_sk["audit_verified"] is False
  assert sum_sk["report_changed"] is False

  # 2. adk_eval_trajectory_triage: wrong-category path flagged missing; bare referenced_skill resolved; missing_references in criterion (d)
  ds_path = tmp_path / "evals" / "datasets" / "drift.json"
  ds_path.parent.mkdir(parents=True)
  ds_path.write_text(
      json.dumps([
          {
              "scenario_id": "S-DRIFT",
              "workflow_name": "triage",
              "skill_reference": "skills/WRONG_CATEGORY/malware-triage/SKILL.md",
              "prompt": "Check wrong category path.",
          },
          {
              "scenario_id": "S-BARE",
              "workflow_name": "triage",
              "skill_reference": "malware-triage",
              "prompt": "Check bare name.",
          },
      ]),
      encoding="utf-8",
  )

  seen_verify_prompt = ""

  def eval_handler(call: AgentCallRecord) -> Any:
    nonlocal seen_verify_prompt
    if call.role.startswith("Diagnose "):
      sid = call.role[len("Diagnose ") :]
      return {
          "scenario_id": sid,
          "workflow_name": "triage",
          "blame": "SKILL_DRIFT" if sid == "S-DRIFT" else "HEALTHY",
          "incomplete": False,
          "referenced_skill": "malware-triage" if sid == "S-BARE" else "",
          "compliance_gaps": [],
          "proposed_containment": [],
          "signed_lolbin_hashes": [],
          "hosts_with_signed_lolbin_activity": [],
          "evidence_files": ["evals/datasets/drift.json"],
          "root_cause": "Drift check.",
          "remediation_action": "Fix path.",
      }
    if call.role == "Draft Flywheel Brief":
      return "# Brief\n\nFlagged skills/WRONG_CATEGORY/malware-triage/SKILL.md.\n"
    if call.role == "Verify Artifact":
      seen_verify_prompt = call.prompt
      return {
          "pass": True,
          "containment_safety_pass": True,
          "incomplete_pass": True,
          "terminology_pass": True,
          "grounding_pass": True,
          "reasons": [],
      }
    raise AssertionError(f"Unexpected call: {call.role}")

  run_ev = runtime_factory(eval_handler, cwd=tmp_path).run_workflow(
      "adk_eval_trajectory_triage",
      {"dataset_path": "evals/datasets/drift.json", "max_scenarios": 2},
  )
  sum_ev = run_ev.parsed_stdout_json()
  assert sum_ev["skill_precheck"]["missing_references"] == [
      {"scenario_id": "S-DRIFT", "reference": "skills/WRONG_CATEGORY/malware-triage/SKILL.md"}
  ]
  assert "skills/WRONG_CATEGORY/malware-triage/SKILL.md" in seen_verify_prompt
  assert "skills/triage/malware-triage/SKILL.md" in seen_verify_prompt

  # 3. adk_yaral2_detection_pipeline: canonical fallback_tdo_id enforced + non-empty blocking signoff issues reject approval
  def yaral_handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect" and call.turn_index == 1:
      return {
          "tdos": [{
              "id": "TDO-1",
              "title": "Encoded PowerShell",
              "udm_event_types": ["PROCESS_LAUNCH"],
              "detection_logic": "Detect encoded PowerShell.",
              "false_positive_exclusions": ["Exclude admin scripts"],
          }],
          "out_of_scope_yara_signatures": [],
          "summary": "Extracted 1 TDO.",
      }
    if "Candidate" in call.role:
      return {
          "tdo_id": "tdo-1",
          "rule_name": "encoded_ps",
          "yaral2_rule": (
              "/* header */ rule encoded_ps {\n"
              "  events:\n"
              '    $e.metadata.event_type = "PROCESS_LAUNCH"\n'
              "  condition:\n"
              "    $e\n"
              "}"
          ),
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Tune admin scripts.",
      }
    if call.role == "YARA-L 2.0 Architect" and call.turn_index == 2:
      return {
          "approved": True,
          "covered_tdo_ids": ["TDO-1"],
          "out_of_scope_confirmed": True,
          "issues": ["Blocking issue: missing risk_score outcome"],
          "summary": "Blocking issue found.",
      }
    raise AssertionError(f"Unexpected call: {call.role}")

  run_yl = runtime_factory(yaral_handler, cwd=tmp_path).run_workflow(
      "adk_yaral2_detection_pipeline",
      {"threat_report": "Encoded PowerShell observed.", "max_tdos": 1, "candidates": 1},
  )
  sum_yl = run_yl.parsed_stdout_json()
  assert sum_yl["rules"][0]["tdo_id"] == "TDO-1"
  assert sum_yl["signoff_approved"] is False
  assert any("Blocking issue" in i for i in sum_yl["signoff_issues"])

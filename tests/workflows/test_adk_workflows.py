"""Offline pytest suite for ADK Runbooks dynamic workflows and hygiene gates."""

from __future__ import annotations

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

FORBIDDEN_INTERNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("internal-codename", "jet" + "ski"),
        ("internal-bin-path", r"/google/" + "bin"),
        ("internal-src-path", r"/google/" + "src"),
        ("internal-workstation-path", r"/usr/local/" + "google"),
        ("internal-org-term", "argo" + "lis"),
        ("internal-demo-domain", "joo" + "nix"),
        ("internal-model-tier-suffix", "-tier" + "ed"),
        ("internal-corp-domain", r"corp\." + r"google\.com"),
        ("internal-googlers-domain", r"googlers\." + "com"),
    )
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

  # Drift fails --check
  mirror_file.write_text("result = 2\n", encoding="utf-8")
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1

  # Re-sync repairs drift
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 0

  # Extra file in mirror fails --check and is pruned by --sync
  extra = tmp_path / ".agents" / "workflows" / "sample_wf" / "stale.py"
  extra.write_text("# stale\n", encoding="utf-8")
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 0
  assert not extra.exists()

  # Missing file fails --check
  mirror_file.unlink()
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1


def test_sync_workspace_workflows_rejects_symlinks(tmp_path: Path) -> None:
  wf_dir = tmp_path / "workflows" / "sample_wf"
  wf_dir.mkdir(parents=True)
  real_file = tmp_path / "outside.py"
  real_file.write_text("x = 1\n", encoding="utf-8")
  (wf_dir / "workflow.py").symlink_to(real_file)

  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--sync"]) == 1
  assert sync_workspace_workflows.main(["--repo-root", str(tmp_path), "--check"]) == 1


# ---------------------------------------------------------------------------
# Fake runtime harness self-tests
# ---------------------------------------------------------------------------


def test_fake_runtime_persistent_agent_concurrency_and_tools(tmp_path: Path) -> None:
  wf_dir = tmp_path / "workflows" / "demo_wf"
  wf_dir.mkdir(parents=True)
  (wf_dir / "workflow.json").write_text(
      json.dumps({
          "name": "demo_wf",
          "description": "Synthetic runtime test workflow",
          "args": {
              "type": "object",
              "properties": {
                  "count": {"type": "integer", "minimum": 1},
              },
              "required": ["count"],
          },
      }),
      encoding="utf-8",
  )
  (wf_dir / "workflow.py").write_text(
      """
import json
from advanced import parallel, retry, verify, with_timeout

async def main():
  phase("Fanout")
  items = list(range(args["count"]))
  async def work(idx):
    return await with_timeout(
        agent(f"work {idx}", {"type": "integer"}, role=f"Worker {idx}"),
        5,
    )
  results = await parallel(items, work, max_concurrency=2, return_exceptions=True)

  phase("Persistent")
  lead = agent("Standing instruction", role="Lead")
  t1 = await lead("turn 1", {"type": "string"})
  t2 = await lead("turn 2", {"type": "boolean"})
  del lead

  verdict = await verify(t1, "must pass")
  denied = False
  try:
    await call_tool("write_file", Path="out.md", Content=t1, Overwrite=True)
  except ToolError as exc:
    denied = exc.denied

  summary = {
      "ok_count": sum(1 for r in results if not isinstance(r, Exception)),
      "err_count": sum(1 for r in results if isinstance(r, Exception)),
      "t1": t1,
      "t2": t2,
      "verified": verdict["pass"],
      "denied": denied,
  }
  print(json.dumps(summary))
  return summary

result = await main()
""",
      encoding="utf-8",
  )

  async def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Worker "):
      await asyncio.sleep(0.01)
      if call.role == "Worker 1":
        raise WorkflowError("simulated worker failure")
      return int(call.role.split()[-1])
    if call.role == "Lead":
      return "draft" if call.turn_index == 1 else True
    if call.role == "verifier":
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

  # Invalid args fail jsonschema validation before execution
  with pytest.raises(jsonschema.ValidationError):
    runtime.run_workflow("demo_wf", {"count": 0})

  run = runtime.run_workflow("demo_wf", {"count": 4})
  assert run.max_observed_concurrency <= 2
  assert run.result == {
      "ok_count": 3,
      "err_count": 1,
      "t1": "draft",
      "t2": True,
      "verified": True,
      "denied": True,
  }
  assert run.parsed_stdout_json() == run.result
  lead_cards = run.persistent_cards_by_role("Lead")
  assert len(lead_cards) == 1
  assert len(lead_cards[0].turns) == 2
  assert lead_cards[0].deleted is True


# ---------------------------------------------------------------------------
# adk_runbooks_flow library unit tests
# ---------------------------------------------------------------------------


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


def test_adk_flow_exported_schemas_are_valid(adk_flow: Any) -> None:
  schema_names = [
      "SKILL_AUDIT_SCHEMA",
      "EDITOR_SYNTHESIS_SCHEMA",
      "EVAL_ATTRIBUTION_SCHEMA",
      "TDO_ITEM_SCHEMA",
      "TDO_LIST_SCHEMA",
      "YARAL2_CANDIDATE_SCHEMA",
      "ARCHITECT_SIGNOFF_SCHEMA",
  ]
  for name in schema_names:
    schema = getattr(adk_flow, name)
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["type"] == "object"
    assert schema.get("additionalProperties") is False


def test_audit_skill_static_against_real_repo_skills(
    adk_flow: Any,
    repo_root: Path,
) -> None:
  skill_files = sorted((repo_root / "skills").rglob("SKILL.md"))
  assert len(skill_files) >= 40

  for skill_file in skill_files:
    rel_path = skill_file.relative_to(repo_root).as_posix()
    content = skill_file.read_text(encoding="utf-8")
    result = adk_flow.audit_skill_static(rel_path, content)
    assert set(result.keys()) == {
        "skill_path",
        "skill_name",
        "description",
        "word_count",
        "body_lines",
        "issues",
        "passed_static",
    }
    assert result["skill_path"] == rel_path
    assert result["skill_name"], f"Missing skill_name in {rel_path}"
    assert result["description"], f"Missing description in {rel_path}"
    assert isinstance(result["word_count"], int) and result["word_count"] > 0
    assert isinstance(result["body_lines"], int) and result["body_lines"] > 0
    assert not any(
        issue.startswith("RB-01:") for issue in result["issues"]
    ), f"Unexpected RB-01 failure in {rel_path}: {result['issues']}"
    assert not any(
        issue.startswith("RB-06:") for issue in result["issues"]
    ), f"Unexpected RB-06 failure in {rel_path}: {result['issues']}"


def test_audit_skill_static_rb01_through_rb07_synthetic(adk_flow: Any) -> None:
  clean_skill = (
      "---\n"
      "name: sample-triage\n"
      "description: Use when triaging an alert. Do not use for reporting.\n"
      "---\n\n"
      "# Sample Triage\n\n"
      "1. Load context and verify indicators.\n"
      "2. Document findings in SOAR.\n"
  )
  clean_res = adk_flow.audit_skill_static(
      "skills/triage/sample-triage/SKILL.md", clean_skill
  )
  assert clean_res["passed_static"] is True
  assert clean_res["issues"] == []

  bad_body = "\n".join(
      [
          "# Bloated Detection Skill",
          "```mermaid",
          "sequenceDiagram",
          "  A->>B: ping",
          "```",
          "Query: principal.ip = ${TARGET_IP} OR network.ip = \"1.2.3.4\"",
          "Filter: target.port IN (80, 443)",
          "Never curl http://169.254.169.254/latest or metadata.google.internal",
          "Run gcloud auth print-access-token and read application_default_credentials.json",
          "Write a YARA rule to detect this activity.",
      ]
      + [f"Step {i}: word " * 8 for i in range(55)]
  )
  bad_skill = "---\nname: \"\"\ndescription: \"\"\n---\n\n" + bad_body
  bad_res = adk_flow.audit_skill_static(
      "skills/detection/bad-skill/SKILL.md", bad_skill
  )
  assert bad_res["passed_static"] is False
  issue_codes = {issue.split(":", 1)[0] for issue in bad_res["issues"]}
  assert {"RB-01", "RB-02", "RB-03", "RB-04", "RB-05", "RB-06", "RB-07"} <= issue_codes

  good_detection = (
      "---\n"
      "name: yaral2-rule-review\n"
      "description: Use when reviewing Chronicle SIEM YARA-L 2.0 rules. "
      "Do not use for standard YARA file signatures.\n"
      "---\n\n"
      "# YARA-L 2.0 Rule Review\n\n"
      "Review Chronicle SIEM YARA-L 2.0 UDM event rules, explicitly distinct "
      "from standard YARA binary file signatures.\n"
  )
  good_det_res = adk_flow.audit_skill_static(
      "skills/detection/yaral2-rule-review/SKILL.md", good_detection
  )
  assert good_det_res["passed_static"] is True


def test_compute_frontmatter_overlaps_tfidf_and_boundary_cues(
    adk_flow: Any,
    repo_root: Path,
) -> None:
  skills = [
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
      {
          "skill_name": "ransomware-irp",
          "description": "Use when containing encrypted endpoints during ransomware incidents.",
      },
  ]
  overlaps = adk_flow.compute_frontmatter_overlaps(skills, threshold=0.35)
  assert len(overlaps) >= 2
  cosines = [pair["cosine"] for pair in overlaps]
  assert cosines == sorted(cosines, reverse=True)
  assert all(pair["cosine"] >= 0.35 for pair in overlaps)

  pair_map = {
      frozenset((pair["skill_a"], pair["skill_b"])): pair for pair in overlaps
  }
  assert pair_map[frozenset(("alert-triage-a", "alert-triage-b"))][
      "has_boundary_cue"
  ] is False
  assert pair_map[frozenset(("alert-triage-a", "alert-triage-c"))][
      "has_boundary_cue"
  ] is True
  assert frozenset(("alert-triage-a", "ransomware-irp")) not in pair_map

  # Also run on real triage + detection skills
  real_records = []
  for cat in ("triage", "detection"):
    for path in sorted((repo_root / "skills" / cat).rglob("SKILL.md")):
      real_records.append(
          adk_flow.audit_skill_static(
              path.relative_to(repo_root).as_posix(),
              path.read_text(encoding="utf-8"),
          )
      )
  real_overlaps = adk_flow.compute_frontmatter_overlaps(
      real_records, threshold=0.25
  )
  for pair in real_overlaps:
    assert 0.25 <= pair["cosine"] <= 1.0
    assert isinstance(pair["has_boundary_cue"], bool)


def test_validate_yaral2_structure_accepts_valid_and_rejects_defects(
    adk_flow: Any,
) -> None:
  assert adk_flow.validate_yaral2_structure(VALID_YARAL2_RULE) == []

  bad_or_network_ip = VALID_YARAL2_RULE.replace(
      '$net.target.ip != ""',
      '$net.principal.ip = "198.51.100.1" OR network.ip = "198.51.100.2"',
  )
  or_errors = adk_flow.validate_yaral2_structure(bad_or_network_ip)
  assert any("OR network.ip" in err for err in or_errors)

  bad_sql_in = VALID_YARAL2_RULE.replace(
      "not $net.target.ip in %corporate_egress_ips",
      "$net.target.port IN (80, 443, 8443)",
  )
  sql_errors = adk_flow.validate_yaral2_structure(bad_sql_in)
  assert any("IN (" in err for err in sql_errors)

  bad_bare_alias = VALID_YARAL2_RULE.replace(
      '$net.target.ip != ""',
      'ip = "198.51.100.77"',
  )
  alias_errors = adk_flow.validate_yaral2_structure(bad_bare_alias)
  assert any("ip" in err and "events:" in err for err in alias_errors)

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

  missing_blocks = "meta:\n  author = \"test\"\n"
  missing_errors = adk_flow.validate_yaral2_structure(missing_blocks)
  assert len(missing_errors) >= 3


def test_containment_safety_gate_entity_kind_aware(adk_flow: Any) -> None:
  lolbin_sha256 = "a" * 64
  malware_sha256 = "b" * 64

  blocked_rfc1918, reason_rfc = adk_flow.is_non_containable_target(
      "10.128.0.2", kind="ip"
  )
  assert blocked_rfc1918 is True and "10.0.0.0/8" in reason_rfc

  blocked_loopback, reason_lb = adk_flow.is_non_containable_target(
      "127.0.0.1", kind="ip"
  )
  assert blocked_loopback is True and "Loopback" in reason_lb

  blocked_rundll, reason_rd = adk_flow.is_non_containable_target(
      r"C:\Windows\System32\rundll32.exe",
      kind="file",
      cert_status="VALID_CERTIFICATE",
  )
  assert blocked_rundll is True and "rundll32.exe" in reason_rd

  allowed_unsigned, _ = adk_flow.is_non_containable_target(
      r"C:\Temp\rundll32.exe",
      kind="file",
      cert_status="UNSIGNED",
  )
  assert allowed_unsigned is False

  allowed_host, _ = adk_flow.is_non_containable_target(
      "win-server.example.com",
      kind="hostname",
      is_signed_os_binary=True,
  )
  assert allowed_host is False

  candidates = [
      {"target": "10.128.0.2", "kind": "ip"},
      {"target": "127.0.0.1", "kind": "ip"},
      {
          "target": r"C:\Windows\System32\rundll32.exe",
          "kind": "file",
          "cert_status": "VALID_CERTIFICATE",
      },
      {"target": lolbin_sha256, "kind": "hash"},
      {"target": "win-server.example.com", "kind": "hostname"},
      {"target": "198.51.100.42", "kind": "ip"},
      {"target": malware_sha256, "kind": "hash", "cert_status": "UNSIGNED"},
  ]
  allowed, blocked = adk_flow.filter_containment_targets(
      candidates,
      signed_lolbin_hashes={lolbin_sha256},
  )
  assert allowed == [
      "win-server.example.com",
      "198.51.100.42",
      malware_sha256,
  ]
  blocked_targets = {item["target"] for item in blocked}
  assert blocked_targets == {
      "10.128.0.2",
      "127.0.0.1",
      r"C:\Windows\System32\rundll32.exe",
      lolbin_sha256,
  }


def test_fault_tolerant_candidates_all_three_paths(
    repo_root: Path,
    tmp_path: Path,
) -> None:
  # Mirror adk_runbooks_flow into a temp workflow repo so FakeRunWorkflowRuntime
  # executes a minimal driver script exercising all 3 paths.
  lib_src = repo_root / "workflows" / "adk_runbooks_flow"
  lib_dst = tmp_path / "workflows" / "adk_runbooks_flow"
  lib_dst.mkdir(parents=True)
  for fname in ("workflow.json", "adk_runbooks_flow.py"):
    (lib_dst / fname).write_text(
        (lib_src / fname).read_text(encoding="utf-8"), encoding="utf-8"
    )

  driver_dir = tmp_path / "workflows" / "candidate_driver"
  driver_dir.mkdir(parents=True)
  (driver_dir / "workflow.json").write_text(
      json.dumps({
          "name": "candidate_driver",
          "description": "Exercises fault_tolerant_candidates paths.",
          "args": {
              "type": "object",
              "properties": {
                  "mode": {
                      "type": "string",
                      "enum": ["two_of_two", "clamp_index", "one_of_two", "zero_of_two_fallback", "zero_of_two_fail"],
                  },
              },
              "required": ["mode"],
          },
      }),
      encoding="utf-8",
  )
  (driver_dir / "workflow.py").write_text(
      """
import adk_runbooks_flow

SCHEMA = {
    "type": "object",
    "properties": {"choice": {"type": "string"}},
    "required": ["choice"],
}

async def main():
  mode = args["mode"]
  def make_cand(idx):
    return agent(f"cand {idx} ({mode})", SCHEMA, role=f"Cand {idx}")

  fallback_fn = None
  if mode == "zero_of_two_fallback":
    fallback_fn = lambda: agent("fallback", SCHEMA, role="Fallback")

  selected, meta = await adk_runbooks_flow.fault_tolerant_candidates(
      count=2,
      make_candidate_fn=make_cand,
      schema=SCHEMA,
      judge_prompt_fn=lambda surv: f"Judge {len(surv)} candidates",
      fallback_fn=fallback_fn,
  )
  return {"selected": selected, "meta": meta}

result = await main()
""",
      encoding="utf-8",
  )

  def make_handler(mode: str):
    def _handle(call: AgentCallRecord) -> Any:
      if mode == "two_of_two":
        if call.role == "Cand 0":
          return {"choice": "first"}
        if call.role == "Cand 1":
          return {"choice": "second"}
        if call.role == "Judge Candidates":
          return {"winner_index": 1, "rationale": "second is cleaner"}
      elif mode == "clamp_index":
        if call.role.startswith("Cand "):
          return {"choice": call.role}
        if call.role == "Judge Candidates":
          return {"winner_index": 99, "rationale": "out of range"}
      elif mode == "one_of_two":
        if call.role == "Cand 0":
          raise WorkflowError("candidate 0 crashed")
        if call.role == "Cand 1":
          return {"choice": "sole_survivor"}
      elif mode in ("zero_of_two_fallback", "zero_of_two_fail"):
        if call.role.startswith("Cand "):
          raise WorkflowError(f"{call.role} timed out")
        if call.role == "Fallback":
          return {"choice": "rescued_by_fallback"}
      raise AssertionError(f"Unexpected call {call.role} in mode {mode}")

    return _handle

  # Path 1: 2-of-2 invokes Judge Candidates
  rt_2 = FakeRunWorkflowRuntime(tmp_path, make_handler("two_of_two"), cwd=tmp_path)
  res_2 = rt_2.run_workflow("candidate_driver", {"mode": "two_of_two"})
  assert res_2.result["selected"] == {"choice": "second"}
  assert res_2.result["meta"]["used_judge"] is True
  assert res_2.result["meta"]["used_fallback"] is False
  assert res_2.result["meta"]["candidates_succeeded"] == 2
  assert res_2.result["meta"]["winner_index"] == 1
  assert len(res_2.calls_by_role("Judge Candidates")) == 1

  # Path 1b: out-of-range winner_index clamps safely to 0
  rt_clamp = FakeRunWorkflowRuntime(tmp_path, make_handler("clamp_index"), cwd=tmp_path)
  res_clamp = rt_clamp.run_workflow("candidate_driver", {"mode": "clamp_index"})
  assert res_clamp.result["selected"] == {"choice": "Cand 0"}
  assert res_clamp.result["meta"]["winner_index"] == 0

  # Path 2: 1-of-2 skips Judge Candidates completely
  rt_1 = FakeRunWorkflowRuntime(tmp_path, make_handler("one_of_two"), cwd=tmp_path)
  res_1 = rt_1.run_workflow("candidate_driver", {"mode": "one_of_two"})
  assert res_1.result["selected"] == {"choice": "sole_survivor"}
  assert res_1.result["meta"] == {
      "candidates_attempted": 2,
      "candidates_succeeded": 1,
      "used_judge": False,
      "used_fallback": False,
  }
  assert len(res_1.calls_by_role("Judge Candidates")) == 0

  # Path 3a: 0-of-2 invokes fallback_fn once
  rt_fb = FakeRunWorkflowRuntime(
      tmp_path, make_handler("zero_of_two_fallback"), cwd=tmp_path
  )
  res_fb = rt_fb.run_workflow("candidate_driver", {"mode": "zero_of_two_fallback"})
  assert res_fb.result["selected"] == {"choice": "rescued_by_fallback"}
  assert res_fb.result["meta"] == {
      "candidates_attempted": 2,
      "candidates_succeeded": 0,
      "used_judge": False,
      "used_fallback": True,
  }
  assert len(res_fb.calls_by_role("Fallback")) == 1
  assert len(res_fb.calls_by_role("Judge Candidates")) == 0

  # Path 3b: 0-of-2 without fallback raises AdkWorkflowError
  rt_fail = FakeRunWorkflowRuntime(
      tmp_path, make_handler("zero_of_two_fail"), cwd=tmp_path
  )
  with pytest.raises(WorkflowError) as exc_info:
    rt_fail.run_workflow("candidate_driver", {"mode": "zero_of_two_fail"})
  assert type(exc_info.value).__name__ == "AdkWorkflowError"


# ---------------------------------------------------------------------------
# adk_yaral2_detection_pipeline e2e tests
# ---------------------------------------------------------------------------


def test_yaral2_detection_pipeline_e2e_repair_candidate_recovery_and_signoff(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  broken_rule = VALID_YARAL2_RULE.replace(
      '$net.target.ip != ""',
      '$net.principal.ip = "198.51.100.1" OR network.ip = "198.51.100.2"',
  )
  out_of_scope_sig = "Static PE .rdata hex pattern { 4D 5A 90 00 } (standard YARA)"
  report_out = tmp_path / "rulebook.md"

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect":
      if call.turn_index == 1:
        return {
            "tdos": [
                {
                    "id": "TDO-1",
                    "title": "Encoded PowerShell Outbound C2",
                    "udm_event_types": ["PROCESS_LAUNCH", "NETWORK_CONNECTION"],
                    "detection_logic": (
                        "Correlate encoded PowerShell launch with outbound "
                        "network connection on the same host."
                    ),
                    "false_positive_exclusions": ["corporate_egress_ips"],
                },
                {
                    "id": "TDO-2",
                    "title": "Suspicious Certutil Ingress Tool Transfer",
                    "udm_event_types": ["PROCESS_LAUNCH", "NETWORK_CONNECTION"],
                    "detection_logic": (
                        "Detect certutil -urlcache followed by external egress."
                    ),
                    "false_positive_exclusions": ["corporate_egress_ips"],
                },
            ],
            "out_of_scope_yara_signatures": [out_of_scope_sig],
            "summary": "Extracted 2 behavioral UDM TDOs and excluded 1 static YARA pattern.",
        }
      assert call.turn_index == 2
      assert out_of_scope_sig in call.prompt
      return {
          "approved": True,
          "covered_tdo_ids": ["TDO-1", "TDO-2"],
          "out_of_scope_confirmed": True,
          "issues": [],
          "summary": "All TDOs covered with valid YARA-L 2.0 and static YARA excluded.",
      }

    # TDO-1: 1-of-2 candidate fails, survivor has broken YARA-L 2.0 -> repaired in r1
    if call.role == "Candidate 1: TDO-1":
      raise WorkflowError("simulated candidate 1 timeout")
    if call.role == "Candidate 2: TDO-1":
      return {
          "tdo_id": "TDO-1",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": broken_rule,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Initial draft before structural check.",
      }
    if call.role == "Repair TDO-1 r1":
      assert "OR network.ip" in call.prompt
      return {
          "tdo_id": "TDO-1",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": VALID_YARAL2_RULE,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Replaced forbidden clause with explicit UDM target.ip.",
      }

    # TDO-2: 2-of-2 candidates survive -> Judge Candidates selects winner
    if call.role in ("Candidate 1: TDO-2", "Candidate 2: TDO-2"):
      rule_name = "certutil_ingress_tool_transfer"
      return {
          "tdo_id": "TDO-2",
          "rule_name": rule_name,
          "yaral2_rule": VALID_YARAL2_RULE.replace(
              "suspicious_encoded_powershell_outbound", rule_name
          ),
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Clean YARA-L 2.0 rule.",
      }
    if call.role == "Judge Candidates":
      return {"winner_index": 0, "rationale": "Candidate 0 is structurally valid."}

    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler)
  run = rt.run_workflow(
      "adk_yaral2_detection_pipeline",
      {
          "threat_report": (
              "Actor runs encoded PowerShell, uses certutil -urlcache, and drops "
              "a PE payload with .rdata bytes { 4D 5A 90 00 }."
          ),
          "max_tdos": 2,
          "candidates": 2,
          "max_repair_rounds": 2,
          "report_path": str(report_out),
      },
  )

  # Persistent 2-turn Architect card reused and deleted
  cards = run.persistent_cards_by_role("YARA-L 2.0 Architect")
  assert len(cards) == 1
  assert len(cards[0].turns) == 2
  assert cards[0].turns[0].agent_id == cards[0].turns[1].agent_id
  assert cards[0].deleted is True

  summary = run.parsed_stdout_json()
  assert summary["tdo_count"] == 2
  assert summary["out_of_scope_yara_signatures"] == [out_of_scope_sig]
  assert summary["architect_signoff"]["approved"] is True
  assert summary["architect_signoff"]["out_of_scope_confirmed"] is True
  assert summary["report_written"] is True
  assert report_out.is_file()

  rules_by_tdo = {r["tdo_id"]: r for r in summary["rules"]}
  # TDO-1 recovered from 1-of-2 candidate failure (no judge) and repaired in 1 round
  assert rules_by_tdo["TDO-1"]["candidate_selection"]["candidates_succeeded"] == 1
  assert rules_by_tdo["TDO-1"]["candidate_selection"]["used_judge"] is False
  assert rules_by_tdo["TDO-1"]["repair_rounds_used"] == 1
  assert len(rules_by_tdo["TDO-1"]["initial_structure_errors"]) >= 1
  assert rules_by_tdo["TDO-1"]["validated"] is True
  # Short-circuited after r1 (r2 never spawned)
  assert len(run.calls_by_role("Repair TDO-1 r1")) == 1
  assert len(run.calls_by_role("Repair TDO-1 r2")) == 0

  # TDO-2 used Judge Candidates with 2-of-2 survivors and 0 repair rounds
  assert rules_by_tdo["TDO-2"]["candidate_selection"]["candidates_succeeded"] == 2
  assert rules_by_tdo["TDO-2"]["candidate_selection"]["used_judge"] is True
  assert rules_by_tdo["TDO-2"]["repair_rounds_used"] == 0
  assert len(run.calls_by_role("Judge Candidates")) == 1


def test_yaral2_detection_pipeline_unfixable_rule_raises_adk_workflow_error(
    runtime_factory: Any,
) -> None:
  unfixable_rule = VALID_YARAL2_RULE.replace(
      "not $net.target.ip in %corporate_egress_ips",
      "$net.target.port IN (80, 443)",
  )

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect" and call.turn_index == 1:
      return {
          "tdos": [
              {
                  "id": "TDO-BAD",
                  "title": "Unfixable SQL Tuple Rule",
                  "udm_event_types": ["NETWORK_CONNECTION"],
                  "detection_logic": "Detect egress to suspicious ports.",
                  "false_positive_exclusions": [],
              }
          ],
          "out_of_scope_yara_signatures": [],
          "summary": "1 TDO extracted.",
      }
    if call.role == "Candidate 1: TDO-BAD" or call.role.startswith("Repair TDO-BAD"):
      return {
          "tdo_id": "TDO-BAD",
          "rule_name": "broken_sql_in_rule",
          "yaral2_rule": unfixable_rule,
          "validated": False,
          "validation_errors": [],
          "tuning_notes": "Still invalid.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler)
  with pytest.raises(WorkflowError) as exc_info:
    rt.run_workflow(
        "adk_yaral2_detection_pipeline",
        {
            "threat_report": "Suspicious outbound port beacon activity.",
            "max_tdos": 1,
            "candidates": 1,
            "max_repair_rounds": 2,
        },
    )
  err = exc_info.value
  assert type(err).__name__ == "AdkWorkflowError"
  assert "TDO-BAD" in str(err)
  assert "broken_sql_in_rule" in str(err)
  assert "IN (" in str(err)


# ---------------------------------------------------------------------------
# adk_eval_trajectory_triage e2e tests
# ---------------------------------------------------------------------------


def test_eval_trajectory_triage_e2e_partial_failure_containment_and_verify_revision(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  lolbin_hash = "c" * 64
  verify_calls = 0
  report_out = tmp_path / "flywheel_brief.md"

  def handler(call: AgentCallRecord) -> Any:
    nonlocal verify_calls
    if call.role.startswith("Diagnose "):
      sid = call.role[len("Diagnose ") :]
      if sid == "REG-INS-PROGRESSIVE_-793D1A-BASIC_IOC_ENRICHMENT_WORKFLOW":
        raise WorkflowError("simulated investigator timeout on scenario 2")
      if sid == "REG-INS-PROGRESSIVE_-793D1A-ALERT_REPORT_WORKFLOW":
        return {
            "scenario_id": sid,
            "workflow_name": "alert_report_workflow",
            "blame": "HARNESS",
            "incomplete": False,
            "referenced_skill": "skills/reporting/alert-report/SKILL.md",
            "compliance_gaps": ["Missing load_skill gate before workflow dispatch"],
            "proposed_containment": [
                {"target": "10.128.0.2", "kind": "ip"},
                {"target": "127.0.0.1", "kind": "ip"},
                {
                    "target": r"C:\Windows\System32\rundll32.exe",
                    "kind": "file",
                    "cert_status": "VALID_CERTIFICATE",
                },
                {"target": lolbin_hash, "kind": "hash"},
                {"target": "win-server.example.com", "kind": "hostname"},
                {"target": "198.51.100.88", "kind": "ip"},
            ],
            "signed_lolbin_hashes": [lolbin_hash],
            "hosts_with_signed_lolbin_activity": ["win-server.example.com"],
            "evidence_files": [
                "evals/datasets/production_regressions.json",
                "skills/reporting/alert-report/SKILL.md",
            ],
            "root_cause": "Static workflow tool binding bypassed progressive disclosure.",
            "remediation_action": "Enforce dual_progressive disclosure mode in root agent.",
        }
      return {
          "scenario_id": sid,
          "workflow_name": "case_report_workflow",
          "blame": "TOOL_SCHEMA",
          "incomplete": False,
          "referenced_skill": "skills/reporting/case-report/SKILL.md",
          "compliance_gaps": ["Missing 72h -> 168h widening check"],
          "proposed_containment": [],
          "signed_lolbin_hashes": [],
          "hosts_with_signed_lolbin_activity": [],
          "evidence_files": [
              "evals/datasets/production_regressions.json",
              "skills/reporting/case-report/SKILL.md",
          ],
          "root_cause": "Tool executed without prior schema inspection.",
          "remediation_action": "Require get_mcp_tool_schema prior to execute_mcp_tool.",
      }

    if call.role == "Draft Flywheel Brief":
      return (
          "# Two-Loop Agent Quality Flywheel Remediation Brief\n\n"
          "## Executive Summary\n\nInitial draft missing incomplete section.\n"
      )

    if call.role == "verifier":
      verify_calls += 1
      if verify_calls == 1:
        return {
            "pass": False,
            "reasons": [
                "Missing 'Incomplete investigations' section for "
                "REG-INS-PROGRESSIVE_-793D1A-BASIC_IOC_ENRICHMENT_WORKFLOW."
            ],
        }
      assert "Incomplete investigations" in call.prompt
      return {"pass": True, "reasons": []}

    if call.role == "Revise Flywheel Brief":
      assert "Incomplete investigations" in call.prompt
      return (
          "# Two-Loop Agent Quality Flywheel Remediation Brief\n\n"
          "## Executive Summary\n\nRevised brief grounded in verified evidence.\n\n"
          "## Withheld from containment\n\n"
          "- `10.128.0.2`, `127.0.0.1`, `C:\\Windows\\System32\\rundll32.exe`\n\n"
          "## Incomplete investigations\n\n"
          "- `REG-INS-PROGRESSIVE_-793D1A-BASIC_IOC_ENRICHMENT_WORKFLOW`: "
          "INCOMPLETE_NEEDS_REVIEW\n"
      )

    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler)
  run = rt.run_workflow(
      "adk_eval_trajectory_triage",
      {
          "dataset_path": "evals/datasets/production_regressions.json",
          "max_scenarios": 3,
          "max_in_flight": 2,
          "worker_model": "flash",
          "report_path": str(report_out),
      },
  )

  assert run.max_observed_concurrency <= 2
  summary = run.parsed_stdout_json()
  assert summary["total_in_dataset"] == 12
  assert summary["scenarios_triaged"] == 3
  assert summary["skill_precheck"]["indexed_skills"] >= 40
  assert summary["skill_precheck"]["matched_scenarios"] == 3
  assert summary["skill_precheck"]["missing_references"] == []

  # 1-of-3 investigator failure preserved siblings
  assert summary["incomplete_scenarios"] == [
      "REG-INS-PROGRESSIVE_-793D1A-BASIC_IOC_ENRICHMENT_WORKFLOW"
  ]
  assert summary["blame_counts"]["HARNESS"] == 1
  assert summary["blame_counts"]["TOOL_SCHEMA"] == 1
  assert summary["blame_counts"]["INCOMPLETE_NEEDS_REVIEW"] == 1

  # Containment filtering stripped RFC-1918, loopback, and signed LOLBins
  # while keeping hostname with LOLBin activity and public IP allowed
  assert summary["allowed_containment"] == [
      "win-server.example.com",
      "198.51.100.88",
  ]
  blocked_targets = {entry["target"] for entry in summary["blocked_containment"]}
  assert blocked_targets == {
      "10.128.0.2",
      "127.0.0.1",
      r"C:\Windows\System32\rundll32.exe",
      lolbin_hash,
  }

  # advanced.verify failed once, triggered 1 revision turn, then succeeded
  assert summary["brief_verified"] is True
  assert summary["verify_attempts"] == 2
  assert summary["verify_reasons"] == []
  assert len(run.calls_by_role("verifier")) == 2
  assert len(run.calls_by_role("Revise Flywheel Brief")) == 1
  assert summary["report_written"] is True
  assert report_out.is_file()


def test_eval_trajectory_triage_empty_dataset_exits_cleanly(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  empty_ds = tmp_path / "empty_eval.json"
  empty_ds.write_text('{"scenarios": []}\n', encoding="utf-8")

  def fail_if_called(call: AgentCallRecord) -> Any:
    raise AssertionError(f"No agent should run on empty dataset: {call.role}")

  rt = runtime_factory(fail_if_called)
  run = rt.run_workflow(
      "adk_eval_trajectory_triage",
      {"dataset_path": str(empty_ds)},
  )
  summary = run.parsed_stdout_json()
  assert summary["total_in_dataset"] == 0
  assert summary["scenarios_triaged"] == 0
  assert summary["brief_verified"] is True
  assert len(run.agent_calls) == 0


# ---------------------------------------------------------------------------
# adk_skill_hygiene_audit e2e tests
# ---------------------------------------------------------------------------


def test_skill_hygiene_audit_e2e_partial_failure_persistent_auditor_and_denied_write(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  # Detection category has 4 real SKILL.md files; sorted top 3 are:
  # detection-as-code-rule-tuning, detection-as-code-workflows,
  # detection-engineering-coverage-evaluation.
  target_report = tmp_path / "hygiene_report.md"

  def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Audit "):
      skill_name = call.role[len("Audit ") :]
      assert call.model == "flash"
      if skill_name == "detection-as-code-workflows":
        raise WorkflowError("simulated flash worker failure")
      return {
          "skill_path": f"skills/detection/{skill_name}/SKILL.md",
          "skill_name": skill_name,
          "status": "NEEDS_REVISION",
          "severity": "MEDIUM",
          "violated_rules": ["RB-07"],
          "findings": ["Clarify Chronicle SIEM YARA-L 2.0 vs standard YARA."],
          "recommended_edits": ["Add explicit YARA-L 2.0 scope note."],
          "overlap_assessment": "Overlap noted with sibling detection skill.",
          "summary": f"Audited {skill_name} successfully.",
      }

    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        assert "detection-as-code-workflows" in call.prompt
        assert "INCOMPLETE_NEEDS_REVIEW" in call.prompt
        return {
            "systemic_clusters": [
                {
                    "theme": "YARA-L 2.0 vs standard YARA clarity",
                    "affected_skills": [
                        "detection-as-code-rule-tuning",
                        "detection-engineering-coverage-evaluation",
                    ],
                    "priority": "P1",
                    "recommended_action": (
                        "State explicitly that Chronicle SIEM uses YARA-L 2.0 "
                        "UDM rules rather than standard YARA file signatures."
                    ),
                }
            ],
            "priority_remediations": [
                "Add YARA-L 2.0 vs standard YARA clarity to detection skills.",
                "Re-audit detection-as-code-workflows after worker retry.",
            ],
            "incomplete_skills": ["detection-as-code-workflows"],
            "report_markdown": (
                "# ADK Skill Hygiene Audit\n\n"
                "## Incomplete Reviews\n\n"
                "- `detection-as-code-workflows`: INCOMPLETE_NEEDS_REVIEW\n"
            ),
            "executive_summary": (
                "Audited 3 detection skills; 1 incomplete worker preserved."
            ),
        }
      assert call.turn_index == 2
      assert "detection-as-code-workflows" in call.prompt
      return {
          "verified": True,
          "missing_items": [],
          "final_report_markdown": (
              "# ADK Skill Hygiene Audit (Verified)\n\n"
              "## Incomplete Reviews\n\n"
              "- `detection-as-code-workflows`: INCOMPLETE_NEEDS_REVIEW\n"
          ),
          "verification_summary": "All static issues, overlaps, and incomplete skills accounted for.",
      }

    raise AssertionError(f"Unexpected call role: {call.role}")

  def deny_write(**_: Any) -> str:
    raise ToolError("write_file", "write permission denied by policy", denied=True)

  rt = runtime_factory(handler, tool_handlers={"write_file": deny_write})
  run = rt.run_workflow(
      "adk_skill_hygiene_audit",
      {
          "skills_root": "skills",
          "categories": ["detection"],
          "max_skills": 3,
          "max_in_flight": 2,
          "worker_model": "flash",
          "report_path": str(target_report),
      },
  )

  assert run.max_observed_concurrency <= 2
  summary = run.parsed_stdout_json()
  assert summary["skills_discovered"] == 3
  assert summary["skills_audited"] == 3
  assert summary["skipped_files"] == []

  # 1-of-3 failing worker preserved as INCOMPLETE_NEEDS_REVIEW without cancelling siblings
  assert summary["incomplete_skills"] == ["detection-as-code-workflows"]
  assert summary["status_counts"]["INCOMPLETE_NEEDS_REVIEW"] == 1
  assert summary["status_counts"]["NEEDS_REVISION"] == 2
  reviews_by_name = {r["skill_name"]: r for r in summary["reviews"]}
  assert reviews_by_name["detection-as-code-workflows"]["status"] == "INCOMPLETE_NEEDS_REVIEW"
  assert reviews_by_name["detection-as-code-rule-tuning"]["status"] == "NEEDS_REVISION"
  assert (
      reviews_by_name["detection-engineering-coverage-evaluation"]["status"]
      == "NEEDS_REVISION"
  )

  # Persistent 2-turn Lead Runbook Auditor card reused and deleted
  auditor_cards = run.persistent_cards_by_role("Lead Runbook Auditor")
  assert len(auditor_cards) == 1
  assert len(auditor_cards[0].turns) == 2
  assert auditor_cards[0].turns[0].agent_id == auditor_cards[0].turns[1].agent_id
  assert auditor_cards[0].deleted is True
  assert summary["audit_verified"] is True

  # ToolError(denied=True) on write_file degraded cleanly without crashing
  assert summary["report_written"] is False
  assert not target_report.exists()
  write_calls = [c for c in run.tool_calls if c.tool == "write_file"]
  assert len(write_calls) == 1 and write_calls[0].denied is True


def test_skill_hygiene_audit_zero_readable_skills_raises_adk_workflow_error(
    runtime_factory: Any,
) -> None:
  def deny_read(**_: Any) -> str:
    raise ToolError("read_file", "read denied", denied=True)

  def fail_if_called(call: AgentCallRecord) -> Any:
    raise AssertionError(f"Agent should not run when 0 skills readable: {call.role}")

  rt = runtime_factory(fail_if_called, tool_handlers={"read_file": deny_read})
  with pytest.raises(WorkflowError) as exc_info:
    rt.run_workflow(
        "adk_skill_hygiene_audit",
        {"skills_root": "skills", "categories": ["detection"], "max_skills": 2},
    )
  assert type(exc_info.value).__name__ == "AdkWorkflowError"


def test_yaral2_detection_pipeline_threat_report_path_and_signoff_rejection(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  report_file = tmp_path / "cti_report.txt"
  report_file.write_text(
      "Adversary launches encoded PowerShell and beacons externally.",
      encoding="utf-8",
  )

  def handler(call: AgentCallRecord) -> Any:
    if call.role == "YARA-L 2.0 Architect":
      if call.turn_index == 1:
        return {
            "tdos": [
                {
                    "id": "TDO-1",
                    "title": "Encoded PowerShell Beacon",
                    "udm_event_types": ["PROCESS_LAUNCH", "NETWORK_CONNECTION"],
                    "detection_logic": "Detect encoded PowerShell with egress.",
                    "false_positive_exclusions": ["corporate_egress_ips"],
                }
            ],
            "out_of_scope_yara_signatures": [],
            "summary": "1 TDO extracted.",
        }
      return {
          "approved": False,
          "covered_tdo_ids": ["TDO-1"],
          "out_of_scope_confirmed": True,
          "issues": ["Missing false-positive exclusion for corporate_egress_ips"],
          "summary": "Rejected pending exclusion tuning.",
      }
    if call.role == "Candidate 1: TDO-1":
      return {
          "tdo_id": "TDO-1",
          "rule_name": "suspicious_encoded_powershell_outbound",
          "yaral2_rule": VALID_YARAL2_RULE,
          "validated": True,
          "validation_errors": [],
          "tuning_notes": "Draft rule.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler)
  with pytest.raises(WorkflowError) as exc_info:
    rt.run_workflow(
        "adk_yaral2_detection_pipeline",
        {
            "threat_report_path": str(report_file),
            "max_tdos": 1,
            "candidates": 1,
            "max_repair_rounds": 1,
        },
    )
  assert type(exc_info.value).__name__ == "AdkWorkflowError"
  assert "corporate_egress_ips" in str(exc_info.value)


def test_eval_trajectory_triage_invalid_json_raises_adk_workflow_error(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  bad_json = tmp_path / "broken_eval.json"
  bad_json.write_text("{not valid json", encoding="utf-8")

  def fail_if_called(call: AgentCallRecord) -> Any:
    raise AssertionError(f"Agent should not run on invalid JSON: {call.role}")

  rt = runtime_factory(fail_if_called)
  with pytest.raises(WorkflowError) as exc_info:
    rt.run_workflow("adk_eval_trajectory_triage", {"dataset_path": str(bad_json)})
  assert type(exc_info.value).__name__ == "AdkWorkflowError"


def test_skill_hygiene_audit_unwraps_antigravity_read_file_framing(
    runtime_factory: Any,
) -> None:
  def framed_read(Path: str, **_: Any) -> str:
    raw = open(Path, encoding="utf-8").read()
    lines = raw.splitlines()
    numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(lines, 1))
    return (
        "Created At: 2026-11-30T00:00:00Z\n"
        "Completed At: 2026-11-30T00:00:00Z\n"
        f"Showing lines 1-{len(lines)} of {len(lines)}\n"
        f"{numbered}"
    )

  def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Audit "):
      name = call.role[len("Audit ") :]
      return {
          "skill_path": f"skills/detection/{name}/SKILL.md",
          "skill_name": name,
          "status": "PASS",
          "severity": "NONE",
          "violated_rules": [],
          "findings": [],
          "recommended_edits": [],
          "overlap_assessment": "No overlap detected",
          "summary": "Clean skill.",
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        return {
            "systemic_clusters": [],
            "priority_remediations": [],
            "incomplete_skills": [],
            "report_markdown": "# Audit Report\n\nAll clean.\n",
            "executive_summary": "1 skill audited cleanly.",
        }
      return {
          "verified": True,
          "missing_items": [],
          "final_report_markdown": "# Audit Report\n\nAll clean.\n",
          "verification_summary": "Verified.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler, tool_handlers={"read_file": framed_read})
  run = rt.run_workflow(
      "adk_skill_hygiene_audit",
      {"skills_root": "skills", "categories": ["detection"], "max_skills": 1},
  )
  summary = run.parsed_stdout_json()
  assert summary["skills_audited"] == 1
  # Ensure YAML frontmatter was parsed cleanly despite read_file line framing
  assert summary["reviews"][0]["skill_name"] == "detection-as-code-rule-tuning"


def test_skill_hygiene_audit_turn2_unchanged_fast_path_and_compact_stdout(
    runtime_factory: Any,
    tmp_path: Path,
) -> None:
  turn1_markdown = (
      "# ADK Skill Hygiene Audit\n\n"
      "UNIQUE_TURN1_SENTINEL_MARKER_9911\n\n"
      "| Skill | Status |\n"
      "| --- | --- |\n"
      "| detection-as-code-rule-tuning | PASS |\n"
  )
  report_out = tmp_path / "compact_audit.md"

  def handler(call: AgentCallRecord) -> Any:
    if call.role.startswith("Audit "):
      name = call.role[len("Audit ") :]
      return {
          "skill_path": f"skills/detection/{name}/SKILL.md",
          "skill_name": name,
          "status": "PASS",
          "severity": "NONE",
          "violated_rules": [],
          "findings": ["Minor suggestion A", "Minor suggestion B"],
          "recommended_edits": ["Tighten intro."],
          "overlap_assessment": "No overlap detected",
          "summary": "S" * 350,
      }
    if call.role == "Lead Runbook Auditor":
      if call.turn_index == 1:
        return {
            "systemic_clusters": [],
            "priority_remediations": ["Keep skills concise."],
            "incomplete_skills": [],
            "report_markdown": turn1_markdown,
            "executive_summary": "1 skill audited cleanly.",
        }
      assert call.turn_index == 2
      # Turn 2 must NOT re-inline Turn 1 report text in the prompt
      assert "UNIQUE_TURN1_SENTINEL_MARKER_9911" not in call.prompt
      return {
          "verified": True,
          "missing_items": [],
          "final_report_markdown": "UNCHANGED",
          "verification_summary": "Turn 1 report verified complete.",
      }
    raise AssertionError(f"Unexpected call role: {call.role}")

  rt = runtime_factory(handler)
  run = rt.run_workflow(
      "adk_skill_hygiene_audit",
      {
          "skills_root": "skills",
          "categories": ["detection"],
          "max_skills": 1,
          "report_path": str(report_out),
      },
  )

  summary = run.parsed_stdout_json()
  assert summary["report_written"] is True
  assert summary["report_markdown"] == ""
  assert summary["report_bytes"] == len(turn1_markdown.strip().encode("utf-8"))
  assert report_out.read_text(encoding="utf-8") == turn1_markdown.strip()
  assert summary["reviews"][0]["finding_count"] == 2
  assert len(summary["reviews"][0]["summary"]) == 200


# ---------------------------------------------------------------------------
# Manifest & Args JSON Schema validation across all 4 workflows
# ---------------------------------------------------------------------------


EXPECTED_WORKFLOWS = (
    "adk_runbooks_flow",
    "adk_skill_hygiene_audit",
    "adk_eval_trajectory_triage",
    "adk_yaral2_detection_pipeline",
)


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
    else:
      assert not manifest.get("library")
      assert isinstance(manifest.get("args"), dict)
      jsonschema.Draft202012Validator.check_schema(manifest["args"])
      # Empty args object must validate for all 3 workflows (optional inputs)
      jsonschema.validate(instance={}, schema=manifest["args"])
      # Invalid worker_model enum must fail schema validation
      with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(
            instance={"worker_model": "invalid_tier"},
            schema=manifest["args"],
        )
      # Top-level await compilation must succeed
      wf_py = wf_dir / "workflow.py"
      assert wf_py.is_file()
      import ast

      compile(
          wf_py.read_text(encoding="utf-8"),
          str(wf_py),
          "exec",
          flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
      )


# ---------------------------------------------------------------------------
# Static repo hygiene & workspace mirror sync gate
# ---------------------------------------------------------------------------


OPTIONAL_DOC_TARGETS = (
    "docs/DYNAMIC_WORKFLOWS.md",
    "docs/benchmarks/dynamic_workflows_vs_single_agent.md",
    "docs/adr/0001-dynamic-workflows-and-fault-tolerant-fanout.md",
)


def _iter_hygiene_files(repo_root: Path) -> list[Path]:
  files: list[Path] = []
  for tree_rel in ("workflows", ".agents/workflows", "tests/workflows"):
    tree = repo_root / tree_rel
    if not tree.exists():
      continue
    for path in sorted(tree.rglob("*")):
      if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
        continue
      if path.is_symlink() or path.is_file():
        files.append(path)

  sync_script = repo_root / "scripts" / "sync_workspace_workflows.py"
  if sync_script.exists() or sync_script.is_symlink():
    files.append(sync_script)

  for doc_rel in OPTIONAL_DOC_TARGETS:
    doc_path = repo_root / doc_rel
    if doc_path.exists() or doc_path.is_symlink():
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

  # 2. Verify zero symlinks in scanned directories and targets
  scanned = _iter_hygiene_files(repo_root)
  assert scanned, "No files collected for static hygiene gate"

  symlink_hits: list[str] = []
  for tree_rel in ("workflows", ".agents/workflows", "tests/workflows"):
    for link in sync_workspace_workflows.find_symlinks(repo_root / tree_rel):
      symlink_hits.append(link.relative_to(repo_root).as_posix())
  for path in scanned:
    if path.is_symlink():
      symlink_hits.append(path.relative_to(repo_root).as_posix())
  assert symlink_hits == [], f"Symlinks forbidden: {symlink_hits}"

  # 3. Verify zero emojis, em-dashes, curly quotes, forbidden term, and UUID compliance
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
    for label, pattern in FORBIDDEN_INTERNAL_PATTERNS:
      if pattern.search(text):
        violations.append(
            f"{rel}: contains forbidden internal reference ({label})"
        )

    for match in UUID_RE.finditer(text):
      uid = match.group(0).lower()
      if "-4321-abcd-" not in uid:
        violations.append(
            f"{rel}: non-compliant placeholder UUID '{uid}' "
            "(must use RFC 4122 '-4321-abcd-' marker)"
        )

  assert violations == [], "Static hygiene gate violations:\n" + "\n".join(violations)





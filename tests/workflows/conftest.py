"""Pytest fixtures for offline dynamic workflow tests."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType
from typing import Any, Callable

import pytest

from tests.workflows.fake_run_workflow_runtime import (
    AgentCallRecord,
    FakeRunWorkflowRuntime,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="session")
def repo_root() -> Path:
  """Return the absolute repository root."""
  return REPO_ROOT


@pytest.fixture(scope="session")
def workflows_root(repo_root: Path) -> Path:
  """Return the repository ``workflows/`` directory."""
  return repo_root / "workflows"


@pytest.fixture
def adk_flow(repo_root: Path) -> ModuleType:
  """Load ``workflows/adk_runbooks_flow/adk_runbooks_flow.py`` cleanly."""
  module_path = (
      repo_root / "workflows" / "adk_runbooks_flow" / "adk_runbooks_flow.py"
  )
  assert module_path.is_file(), f"Missing workflow library: {module_path}"

  saved_advanced = sys.modules.pop("advanced", None)
  saved_dont_write_bytecode = sys.dont_write_bytecode
  spec = importlib.util.spec_from_file_location(
      "adk_runbooks_flow_unit", module_path
  )
  assert spec is not None and spec.loader is not None
  module = importlib.util.module_from_spec(spec)
  sys.modules["adk_runbooks_flow_unit"] = module
  try:
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
  finally:
    sys.dont_write_bytecode = saved_dont_write_bytecode
    sys.modules.pop("adk_runbooks_flow_unit", None)
    if saved_advanced is not None:
      sys.modules["advanced"] = saved_advanced
  return module


@pytest.fixture
def runtime_factory(repo_root: Path) -> Callable[..., FakeRunWorkflowRuntime]:
  """Factory producing isolated ``FakeRunWorkflowRuntime`` instances."""

  def _make(
      agent_handler: Callable[[AgentCallRecord], Any],
      *,
      tool_handlers: dict[str, Callable[..., Any]] | None = None,
      trajectory_steps: list[dict[str, Any]] | None = None,
      strict_unawaited: bool = True,
      cwd: Path | None = None,
      workspaces: tuple[Path | str, ...] | list[Path | str] | None = None,
  ) -> FakeRunWorkflowRuntime:
    return FakeRunWorkflowRuntime(
        repo_root=repo_root,
        agent_handler=agent_handler,
        tool_handlers=tool_handlers,
        trajectory_steps=trajectory_steps,
        strict_unawaited=strict_unawaited,
        cwd=cwd,
        workspaces=workspaces,
    )

  return _make

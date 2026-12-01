"""Deterministic zero-network harness modeled on Antigravity's run_workflow runtime.

Executes ``workflows/<name>/workflow.py`` with ``ast.PyCF_ALLOW_TOP_LEVEL_AWAIT``,
validates ``args`` against ``workflow.json`` via ``jsonschema``, enforces strict
``finish`` schema checks on every single-use and persistent multi-turn agent
turn, provides local ``call_tool`` handlers (``read_file``, ``write_file``, or
custom overrides), and exposes faithful ``advanced`` and library workflow shims.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import importlib.abc
import importlib.util
import inspect
import io
import itertools
import json
import math
import os
from pathlib import Path
import random
import sys
import types
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable

import jsonschema

_WORKSPACES = ("inherit", "branch", "share")


class WorkflowError(Exception):
  """Base exception raised by workflow scripts and primitives."""


class BudgetExceeded(WorkflowError):
  """Raised when a workflow token, agent, or wall-clock budget is exceeded."""


class ToolError(WorkflowError):
  """A failed or denied ``call_tool`` invocation."""

  def __init__(self, tool: str, message: str, denied: bool = False) -> None:
    super().__init__(f"{tool}: {message}")
    self.tool = tool
    self.message = message
    self.denied = bool(denied)


class Step(dict):
  """Trajectory step dict supporting attribute access."""

  def __getattr__(self, name: str) -> Any:
    if name.startswith("__"):
      raise AttributeError(name)
    return self.get(name)


@dataclass
class AgentCallRecord:
  """Recorded invocation of a single-use agent or a persistent agent turn."""

  agent_id: int
  mode: str
  turn_index: int
  role: str
  prompt: str
  standing_prompt: str | None
  schema: dict[str, Any]
  type_name: str
  workspace: str
  model: str | None
  phase: str | None
  result: Any = None
  error: BaseException | None = None


@dataclass
class PersistentAgentRecord:
  """Lifecycle record for a persistent multi-turn ``agent()`` card."""

  agent_id: int
  role: str
  standing_prompt: str | None
  type_name: str
  workspace: str
  model: str | None
  turns: list[AgentCallRecord] = field(default_factory=list)
  deleted: bool = False


@dataclass
class ToolCallRecord:
  """Recorded ``call_tool`` invocation."""

  tool: str
  kwargs: dict[str, Any]
  phase: str | None
  result: Any = None
  error: BaseException | None = None
  denied: bool = False


@dataclass
class WorkflowRunResult:
  """Structured telemetry and output from executing a workflow script."""

  workflow_name: str
  result: Any
  scope: dict[str, Any]
  stdout: str
  logs: list[str]
  phases: list[str]
  agent_calls: list[AgentCallRecord]
  persistent_agents: dict[int, PersistentAgentRecord]
  tool_calls: list[ToolCallRecord]
  max_observed_concurrency: int

  def calls_by_role(self, role: str) -> list[AgentCallRecord]:
    """Return all recorded agent calls matching ``role``."""
    return [call for call in self.agent_calls if call.role == role]

  def persistent_cards_by_role(self, role: str) -> list[PersistentAgentRecord]:
    """Return all persistent multi-turn cards matching ``role``."""
    return [
        card for card in self.persistent_agents.values() if card.role == role
    ]

  def parsed_stdout_json(self) -> Any:
    """Parse JSON printed to stdout by the workflow script."""
    text = self.stdout.strip()
    if not text:
      raise ValueError("Workflow produced empty stdout")
    try:
      return json.loads(text)
    except json.JSONDecodeError:
      # Fallback: parse trailing JSON object/array if preceding print lines exist.
      decoder = json.JSONDecoder()
      for idx in range(len(text)):
        if text[idx] in "{[":
          try:
            parsed, end = decoder.raw_decode(text, idx)
            if not text[end:].strip():
              return parsed
          except json.JSONDecodeError:
            continue
      raise


def _parse_schema(schema: Any) -> dict[str, Any]:
  if schema is None or schema == "":
    raise ValueError("agent: schema is required")
  if isinstance(schema, str):
    parsed = json.loads(schema)
  elif isinstance(schema, dict):
    parsed = schema
  else:
    raise ValueError(
        f"agent: schema must be a dict or JSON string, got {type(schema).__name__}"
    )
  if not isinstance(parsed, dict):
    raise ValueError("agent: parsed schema must be a JSON object")
  return parsed


def _check_prompt(prompt: Any) -> str:
  if not isinstance(prompt, str) or not prompt.strip():
    raise ValueError("agent: prompt must be a non-empty string")
  return prompt


def _snippet(text: str) -> str:
  first = text.strip().splitlines()[0]
  return first[:40] + "..." if len(first) > 40 else first


def _discard_awaitable(awaitable: Any) -> None:
  while hasattr(awaitable, "_target"):
    awaitable = awaitable._target
  if inspect.iscoroutine(awaitable):
    awaitable.close()
  elif hasattr(awaitable, "_awaited"):
    awaitable._awaited = True
  elif getattr(awaitable, "_mode", None) is None and hasattr(
      awaitable, "_spec"
  ):
    awaitable._mode = "single"


def _build_advanced_module(
    runtime: FakeRunWorkflowRuntime,
    core_agent: Callable[..., Any],
    core_parallel: Callable[..., Any],
) -> types.ModuleType:
  """Construct a faithful in-memory ``advanced`` workflow library module."""
  mod = types.ModuleType("advanced")

  class AdvancedError(WorkflowError):
    """A helper failed; ``.errors`` holds each failed attempt's exception."""

    def __init__(self, helper: str, errors: list[BaseException]) -> None:
      summary = "; ".join(f"{i + 1}. {err}" for i, err in enumerate(errors))
      super().__init__(f"{helper}: {len(errors)} attempt(s) failed: {summary}")
      self.errors = list(errors)

  class AdvancedTimeoutError(AdvancedError):
    """Raised when an awaited operation exceeds its timeout."""

    def __init__(
        self,
        message: Any = "agent timed out",
        errors: list[BaseException] | None = None,
    ) -> None:
      if errors is not None:
        super().__init__(str(message), errors)
      elif isinstance(message, list):
        super().__init__("agent", message)
      else:
        super().__init__("agent", [TimeoutError(str(message))])

  class _AgentTimeoutWrapper:

    def __init__(self, target: Any, timeout: float | None) -> None:
      self._target = target
      self._timeout = timeout

    def __await__(self):
      return self._run().__await__()

    async def _run(self) -> Any:
      if self._timeout is None:
        return await self._target
      try:
        return await asyncio.wait_for(self._target, timeout=self._timeout)
      except (asyncio.TimeoutError, TimeoutError):
        raise AdvancedTimeoutError(
            f"agent timed out after {self._timeout} s"
        ) from None

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
      res = self._target(*args, **kwargs)
      if self._timeout is not None:
        return _AgentTimeoutWrapper(res, self._timeout)
      return res

    def __getattr__(self, name: str) -> Any:
      return getattr(self._target, name)

  def adv_agent(*args: Any, timeout: float | None = None, **kwargs: Any) -> Any:
    target = core_agent(*args, **kwargs)
    if timeout is None:
      return target
    return _AgentTimeoutWrapper(target, timeout)

  async def with_timeout(awaitable: Any, seconds: float) -> Any:
    if (
        isinstance(seconds, bool)
        or not isinstance(seconds, (int, float))
        or not math.isfinite(seconds)
        or seconds <= 0
    ):
      _discard_awaitable(awaitable)
      raise ValueError("with_timeout: seconds must be a positive number")
    if not inspect.isawaitable(awaitable):
      raise ValueError(
          f"with_timeout: want an awaitable, got {type(awaitable).__name__}"
      )
    try:
      return await asyncio.wait_for(awaitable, timeout=seconds)
    except (asyncio.TimeoutError, TimeoutError):
      raise AdvancedTimeoutError(
          "with_timeout", [TimeoutError(f"timed out after {seconds} s")]
      ) from None

  def adv_parallel(
      items: Any,
      fn: Callable[[Any], Any],
      max_concurrency: int | None = None,
      return_exceptions: bool = False,
  ) -> Any:
    if not callable(fn):
      raise TypeError("parallel: fn must be callable")
    if max_concurrency is not None and (
        isinstance(max_concurrency, bool)
        or not isinstance(max_concurrency, int)
        or max_concurrency < 1
    ):
      raise ValueError("parallel: max_concurrency must be a positive integer")

    item_list = list(items)
    limit: asyncio.Semaphore | None = None
    failed = [False]
    active = [0]

    async def _one(item: Any) -> Any:
      nonlocal limit
      if limit is None:
        limit = asyncio.Semaphore(max_concurrency or max(len(item_list), 1))
      async with limit:
        if failed[0]:
          raise asyncio.CancelledError()
        active[0] += 1
        if active[0] > runtime._max_observed_concurrency:
          runtime._max_observed_concurrency = active[0]
        try:
          val = fn(item)
          if not inspect.isawaitable(val):
            raise TypeError(
                "parallel: fn must return an awaitable such as agent(...), "
                f"got {type(val).__name__}"
            )
          try:
            return await val
          except Exception as exc:
            if return_exceptions:
              return exc
            raise
        except Exception:
          failed[0] = True
          raise
        finally:
          active[0] -= 1

    return core_parallel(item_list, _one)

  async def retry(fn: Callable[[], Any], attempts: int = 3) -> Any:
    if attempts < 1:
      raise ValueError("retry: attempts must be at least 1")
    errors: list[BaseException] = []
    for _ in range(attempts):
      try:
        return await fn()
      except Exception as exc:
        errors.append(exc)
    raise AdvancedError("retry", errors)

  async def fallback(*fns: Callable[[], Any]) -> Any:
    if not fns:
      raise ValueError("fallback: no fns")
    errors: list[BaseException] = []
    for fn in fns:
      try:
        return await fn()
      except Exception as exc:
        errors.append(exc)
    raise AdvancedError("fallback", errors)

  def _render(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, indent=2)

  verdict_schema = {
      "type": "object",
      "properties": {
          "pass": {"type": "boolean"},
          "reasons": {"type": "array", "items": {"type": "string"}},
      },
      "required": ["pass", "reasons"],
  }

  async def verify(result: Any, criteria: Any) -> dict[str, Any]:
    prompt = (
        "You are an adversarial verifier. Assume the result below is wrong"
        " until you have checked it against every criterion yourself; inspect"
        " files and run checks where that helps. Fail it if any criterion is"
        " unmet or cannot be verified. Give one reason per finding.\n\n"
        f"Criteria:\n{_render(criteria)}\n\nResult:\n{_render(result)}"
    )
    try:
      return await core_agent(prompt, verdict_schema, role="verifier")
    except Exception as exc:
      raise AdvancedError("verify", [exc]) from None

  async def _judge(judge_prompt: str, listing: str, count: int) -> tuple[int, str]:
    verdict = await core_agent(
        f"{judge_prompt}\n\n{listing}\n\nPick the best candidate by number.",
        {
            "type": "object",
            "properties": {
                "best": {"type": "integer", "minimum": 1, "maximum": count},
                "reason": {"type": "string"},
            },
            "required": ["best", "reason"],
        },
        role="judge",
    )
    best = verdict.get("best") if isinstance(verdict, dict) else None
    if not isinstance(best, int) or isinstance(best, bool) or not 1 <= best <= count:
      raise ValueError(f"judge picked {best!r}, want 1..{count}")
    return best, str(verdict.get("reason", ""))

  async def best_of(
      count: int,
      prompt: str,
      schema: Any,
      judge_prompt: str,
  ) -> Any:
    if count < 1:
      raise ValueError("best_of: n must be at least 1")
    try:
      candidates = await adv_parallel(
          range(count),
          lambda idx: core_agent(prompt, schema, role=f"candidate {idx + 1}"),
      )
    except Exception as exc:
      raise AdvancedError("best_of", [exc]) from None
    if count == 1:
      return candidates[0]
    random.shuffle(candidates)
    listing = "\n\n".join(
        f"Candidate {idx + 1}:\n{_render(cand)}"
        for idx, cand in enumerate(candidates)
    )
    try:
      winner, _ = await _judge(judge_prompt, listing, count)
    except Exception as exc:
      raise AdvancedError("best_of", [exc]) from None
    return candidates[winner - 1]

  mod.WorkflowError = WorkflowError
  mod.AdvancedError = AdvancedError
  mod.AdvancedTimeoutError = AdvancedTimeoutError
  mod.MorrisError = AdvancedError
  mod.MorrisTimeoutError = AdvancedTimeoutError
  mod.agent = adv_agent
  mod.parallel = adv_parallel
  mod.with_timeout = with_timeout
  mod.retry = retry
  mod.fallback = fallback
  mod.verify = verify
  mod.best_of = best_of
  return mod


class _LibraryFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
  """Imports ``"library": true`` workflow modules with injected primitives."""

  def __init__(
      self,
      libraries: dict[str, dict[str, str]],
      primitives: dict[str, Any],
  ) -> None:
    self._libraries = libraries
    self._primitives = primitives

  def find_spec(
      self,
      fullname: str,
      path: Any = None,
      target: Any = None,
  ) -> importlib.machinery.ModuleSpec | None:
    name, _, sub = fullname.partition(".")
    files = self._libraries.get(name)
    if files is None:
      return None
    if sub:
      rel = sub.replace(".", "/")
      candidates = [(rel + "/__init__.py", True), (rel + ".py", False)]
    else:
      candidates = [("__init__.py", True), (name + ".py", True)]
    for filename, is_package in candidates:
      if filename in files:
        spec = importlib.util.spec_from_loader(
            fullname, self, origin=filename, is_package=is_package
        )
        assert spec is not None
        spec.loader_state = (name, filename)
        return spec
    return None

  def create_module(self, spec: Any) -> None:
    return None

  def exec_module(self, module: types.ModuleType) -> None:
    name, filename = module.__spec__.loader_state
    module.__dict__.update(self._primitives)
    origin = f"<workflow library {name}/{filename}>"
    exec(compile(self._libraries[name][filename], origin, "exec"), module.__dict__)


class FakeRunWorkflowRuntime:
  """Zero-network Python harness for testing Antigravity ``run_workflow`` scripts."""

  def __init__(
      self,
      repo_root: Path,
      agent_handler: Callable[[AgentCallRecord], Any],
      *,
      tool_handlers: dict[str, Callable[..., Any]] | None = None,
      trajectory_steps: list[dict[str, Any]] | None = None,
      strict_unawaited: bool = True,
      cwd: Path | None = None,
  ) -> None:
    self.repo_root = Path(repo_root).resolve()
    self.cwd = Path(cwd).resolve() if cwd is not None else self.repo_root
    self._agent_handler = agent_handler
    self._custom_tool_handlers = dict(tool_handlers or {})
    self._trajectory_steps = list(trajectory_steps or [])
    self._strict_unawaited = strict_unawaited

    self._logs: list[str] = []
    self._phases: list[str] = []
    self._current_phase: str | None = None
    self._agent_calls: list[AgentCallRecord] = []
    self._persistent_agents: dict[int, PersistentAgentRecord] = {}
    self._tool_calls: list[ToolCallRecord] = []
    self._max_observed_concurrency = 0

    self._agent_ids = itertools.count(1)
    self._tracked: list[Any] = []
    self._agents: list[weakref.ref[Any]] = []
    self._unused: list[str] = []

  def _resolve_path(self, raw_path: str) -> Path:
    path = Path(raw_path)
    if not path.is_absolute():
      path = self.cwd / path
    return path

  def _default_read_file(
      self,
      Path: str,
      StartLine: int | None = None,
      EndLine: int | None = None,
      **_: Any,
  ) -> str:
    target = self._resolve_path(Path)
    try:
      text = target.read_text(encoding="utf-8")
    except OSError as exc:
      raise ToolError("read_file", str(exc), denied=False) from None
    if StartLine is not None or EndLine is not None:
      lines = text.splitlines(keepends=True)
      start_idx = max(0, (StartLine - 1) if StartLine else 0)
      end_idx = EndLine if EndLine is not None else len(lines)
      return "".join(lines[start_idx:end_idx])
    return text

  def _default_write_file(
      self,
      Path: str,
      Content: str,
      Overwrite: bool = False,
      Append: bool = False,
      **_: Any,
  ) -> str:
    target = self._resolve_path(Path)
    if target.exists() and not Overwrite and not Append:
      raise ToolError(
          "write_file", f"file already exists: {target}", denied=False
      )
    try:
      target.parent.mkdir(parents=True, exist_ok=True)
      if Append:
        with target.open("a", encoding="utf-8") as handle:
          handle.write(Content)
      else:
        target.write_text(Content, encoding="utf-8")
    except OSError as exc:
      raise ToolError("write_file", str(exc), denied=False) from None
    return f"Wrote {len(Content)} characters to {target}"

  def _discover_libraries(self) -> dict[str, dict[str, str]]:
    libraries: dict[str, dict[str, str]] = {}
    workflows_dir = self.repo_root / "workflows"
    if not workflows_dir.is_dir():
      return libraries
    for child in sorted(workflows_dir.iterdir()):
      if not child.is_dir():
        continue
      manifest_path = child / "workflow.json"
      if not manifest_path.is_file():
        continue
      manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
      if not manifest.get("library"):
        continue
      lib_name = manifest.get("name") or child.name
      py_files: dict[str, str] = {}
      for py_path in sorted(child.rglob("*.py")):
        if "__pycache__" in py_path.parts:
          continue
        rel = py_path.relative_to(child).as_posix()
        py_files[rel] = py_path.read_text(encoding="utf-8")
      libraries[lib_name] = py_files
    return libraries

  async def _invoke_agent_handler(self, record: AgentCallRecord) -> Any:
    self._agent_calls.append(record)
    try:
      maybe = self._agent_handler(record)
      result = await maybe if inspect.isawaitable(maybe) else maybe
    except BaseException as exc:
      record.error = exc
      raise
    try:
      jsonschema.validate(instance=result, schema=record.schema)
    except jsonschema.ValidationError as exc:
      err = WorkflowError(
          f"finish result failed schema validation for {record.role or 'agent'}: "
          f"{exc.message}"
      )
      record.error = err
      raise err from None
    record.result = result
    return result

  async def _invoke_tool(self, name: str, kwargs: dict[str, Any]) -> str:
    record = ToolCallRecord(
        tool=name, kwargs=dict(kwargs), phase=self._current_phase
    )
    self._tool_calls.append(record)

    handler = self._custom_tool_handlers.get(name)
    if handler is None:
      if name == "read_file":
        handler = self._default_read_file
      elif name == "write_file":
        handler = self._default_write_file
      else:
        err = ToolError(name, f"unsupported tool in fake runtime: {name}", False)
        record.error = err
        raise err

    try:
      maybe = handler(**kwargs)
      output = await maybe if inspect.isawaitable(maybe) else maybe
    except ToolError as exc:
      record.error = exc
      record.denied = exc.denied
      raise
    except Exception as exc:
      err = ToolError(name, str(exc), denied=False)
      record.error = err
      raise err from None

    record.result = output
    return str(output)

  def _build_primitives(self) -> dict[str, Any]:
    runtime = self

    class _Promise:
      _task: asyncio.Task[Any] | None = None
      _awaited: bool = False

      def __await__(self):
        self._awaited = True
        if self._task is None:
          self._task = asyncio.ensure_future(self._run())
        return self._task.__await__()

      async def _run(self) -> Any:
        raise NotImplementedError

    class _ToolPromise(_Promise):

      def __init__(self, name: str, kwargs: dict[str, Any]) -> None:
        self._name = name
        self._kwargs = kwargs
        runtime._tracked.append(self)

      def _label(self) -> str:
        return f"call_tool({self._name!r})"

      async def _run(self) -> str:
        return await runtime._invoke_tool(self._name, self._kwargs)

    class _TurnPromise(_Promise):

      def __init__(
          self,
          owner: _Agent,
          prompt: str,
          schema: dict[str, Any],
          turn_index: int,
      ) -> None:
        self._agent = weakref.ref(owner)
        self._owner = owner._label()
        self._prompt = prompt
        self._schema = schema
        self._turn_index = turn_index
        runtime._tracked.append(self)

      def _label(self) -> str:
        return f"{self._owner}({_snippet(self._prompt)!r})"

      async def _run(self) -> Any:
        owner = self._agent()
        if owner is None:
          raise WorkflowError(f"{self._owner} was deleted")
        card = runtime._persistent_agents[owner._id]
        record = AgentCallRecord(
            agent_id=owner._id,
            mode="multi",
            turn_index=self._turn_index,
            role=owner._spec["role"],
            prompt=self._prompt,
            standing_prompt=owner._spec["prompt"],
            schema=self._schema,
            type_name=owner._spec["type_name"],
            workspace=owner._spec["workspace"],
            model=owner._spec["model"],
            phase=runtime._current_phase,
        )
        card.turns.append(record)
        lock = owner._turn_lock
        del owner
        async with lock:
          return await runtime._invoke_agent_handler(record)

    class _Agent:
      _mode: str | None = None
      _task: asyncio.Task[Any] | None = None
      _id: int = 0

      def __init__(
          self,
          prompt: str | None,
          schema: Any,
          role: str | None,
          type_name: str,
          workspace: str,
          model: str | None,
      ) -> None:
        if prompt is not None:
          _check_prompt(prompt)
        parsed_schema = _parse_schema(schema) if schema is not None else None
        if role is not None and not isinstance(role, str):
          raise ValueError("agent: role must be a string")
        if model is not None and not isinstance(model, str):
          raise ValueError("agent: model must be a string")
        if not isinstance(type_name, str) or not type_name:
          raise ValueError("agent: type_name must be a non-empty string")
        if workspace not in _WORKSPACES:
          raise ValueError(
              "agent: workspace must be 'inherit', 'branch', or 'share', "
              f"got {workspace!r}"
          )
        self._id = next(runtime._agent_ids)
        self._turn_counter = 0
        self._turn_lock = asyncio.Lock()
        self._spec = {
            "prompt": prompt,
            "schema": parsed_schema,
            "role": role or "",
            "type_name": type_name,
            "workspace": workspace,
            "model": model,
        }
        runtime._agents.append(weakref.ref(self))

      def _label(self) -> str:
        if self._spec["prompt"] is not None:
          return f"agent({_snippet(self._spec['prompt'])!r})"
        if self._spec["role"]:
          return f"agent(role={self._spec['role']!r})"
        return "agent()"

      async def _run_single(self) -> Any:
        record = AgentCallRecord(
            agent_id=self._id,
            mode="single",
            turn_index=1,
            role=self._spec["role"],
            prompt=self._spec["prompt"],
            standing_prompt=None,
            schema=self._spec["schema"],
            type_name=self._spec["type_name"],
            workspace=self._spec["workspace"],
            model=self._spec["model"],
            phase=runtime._current_phase,
        )
        return await runtime._invoke_agent_handler(record)

      def __await__(self):
        if self._mode == "multi":
          raise TypeError(
              f"{self._label()} was called for turns, so it cannot be awaited"
          )
        if self._spec["prompt"] is None:
          raise TypeError(
              f"{self._label()} has no prompt to run; call it for a turn"
          )
        if self._spec["schema"] is None:
          raise ValueError("agent: schema is required")
        self._mode = "single"
        if self._task is None:
          self._task = asyncio.ensure_future(self._run_single())
        return self._task.__await__()

      def __call__(self, prompt: str, schema: Any = None) -> _TurnPromise:
        if self._mode == "single":
          raise TypeError(
              f"{self._label()} was awaited and cannot be called for turns"
          )
        checked_prompt = _check_prompt(prompt)
        turn_schema = _parse_schema(
            self._spec["schema"] if schema is None else schema
        )
        if self._mode is None:
          self._mode = "multi"
          runtime._persistent_agents[self._id] = PersistentAgentRecord(
              agent_id=self._id,
              role=self._spec["role"],
              standing_prompt=self._spec["prompt"],
              type_name=self._spec["type_name"],
              workspace=self._spec["workspace"],
              model=self._spec["model"],
          )
        self._turn_counter += 1
        return _TurnPromise(self, checked_prompt, turn_schema, self._turn_counter)

      def __del__(self) -> None:
        if self._mode == "multi":
          card = runtime._persistent_agents.get(self._id)
          if card is not None:
            card.deleted = True
        elif self._mode is None and self._spec["prompt"] is not None:
          runtime._unused.append(self._label())

    class _ParallelPromise(_Promise):

      def __init__(self, items: list[Any], fn: Callable[[Any], Any]) -> None:
        self._items = items
        self._fn = fn

      async def _run(self) -> list[Any]:
        tasks: list[asyncio.Task[Any]] = []
        values: list[Any] = []
        try:
          for item in self._items:
            val = self._fn(item)
            if not inspect.isawaitable(val):
              raise TypeError(
                  "parallel: fn must return an awaitable, "
                  f"got {type(val).__name__}"
              )
            values.append(val)
            tasks.append(asyncio.ensure_future(val))
          return list(await asyncio.gather(*tasks))
        except BaseException:
          for val in values:
            if not inspect.iscoroutine(val):
              _discard_awaitable(val)
          for task in tasks:
            task.cancel()
          raise

    class _PipelinePromise(_Promise):

      def __init__(self, items: list[Any], fn: Callable[[Any], Any]) -> None:
        self._items = items
        self._fn = fn

      async def _run(self) -> list[Any]:
        results: list[Any] = []
        for item in self._items:
          val = self._fn(item)
          if not inspect.isawaitable(val):
            raise TypeError(
                "pipeline: fn must return an awaitable, "
                f"got {type(val).__name__}"
            )
          results.append(await val)
        return results

    def log(*parts: Any) -> None:
      if not parts:
        raise TypeError("log: requires at least 1 argument")
      runtime._logs.append(" ".join(str(part) for part in parts))

    def phase(name: str) -> str:
      phase_name = str(name)
      runtime._current_phase = phase_name
      runtime._phases.append(phase_name)
      return phase_name

    def agent(
        prompt: str | None = None,
        schema: Any = None,
        role: str | None = None,
        type_name: str = "self",
        workspace: str = "inherit",
        model: str | None = None,
    ) -> _Agent:
      return _Agent(prompt, schema, role, type_name, workspace, model)

    def parallel(items: Any, fn: Callable[[Any], Any]) -> _ParallelPromise:
      if not callable(fn):
        raise TypeError("parallel: fn must be callable")
      return _ParallelPromise(list(items), fn)

    def pipeline(items: Any, fn: Callable[[Any], Any]) -> _PipelinePromise:
      if not callable(fn):
        raise TypeError("pipeline: fn must be callable")
      return _PipelinePromise(list(items), fn)

    def call_tool(name: str, **kwargs: Any) -> _ToolPromise:
      if not isinstance(name, str) or not name:
        raise ValueError("call_tool: name must be a non-empty string")
      return _ToolPromise(name, kwargs)

    async def trajectory(
        last: int | None = None,
        types: list[str] | None = None,
        tools: list[str] | None = None,
        min_index: int | None = None,
        max_index: int | None = None,
    ) -> list[Step]:
      steps = [Step(step) for step in runtime._trajectory_steps]
      if min_index is not None:
        steps = [s for s in steps if (s.get("index") or 0) >= min_index]
      if max_index is not None:
        steps = [s for s in steps if (s.get("index") or 0) <= max_index]
      if types is not None:
        allowed_types = set(types)
        steps = [s for s in steps if s.get("type") in allowed_types]
      if tools is not None:
        allowed_tools = set(tools)
        steps = [s for s in steps if s.get("tool") in allowed_tools]
      if last is not None:
        steps = steps[-last:]
      return steps

    def tokens_used(_: Any = None) -> dict[str, int]:
      return {
          "input_tokens": 0,
          "output_tokens": 0,
          "cache_read_tokens": 0,
          "total_tokens": 0,
      }

    async def with_budget(
        awaitable: Any,
        max_tokens: int | None = None,
        max_agents: int | None = None,
        max_seconds: float | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
      del max_tokens, max_agents
      seconds = max_seconds if max_seconds is not None else timeout
      target = awaitable() if callable(awaitable) and not inspect.isawaitable(awaitable) else awaitable
      if seconds is None:
        return await target
      try:
        return await asyncio.wait_for(target, timeout=seconds)
      except (asyncio.TimeoutError, TimeoutError):
        raise BudgetExceeded(f"budget of {seconds} s exceeded") from None

    return {
        "WorkflowError": WorkflowError,
        "BudgetExceeded": BudgetExceeded,
        "ToolError": ToolError,
        "log": log,
        "phase": phase,
        "agent": agent,
        "parallel": parallel,
        "pipeline": pipeline,
        "call_tool": call_tool,
        "trajectory": trajectory,
        "tokens_used": tokens_used,
        "with_budget": with_budget,
        "CONVERSATION_ID": "00000000-0000-4321-abcd-000000000001",
        "STEP_INDEX": 1,
        "WORKSPACES": (str(self.cwd),),
    }

  def run_workflow(
      self,
      workflow: str | Path,
      args: dict[str, Any] | None = None,
  ) -> WorkflowRunResult:
    """Validate ``args``, compile with top-level await, and execute workflow."""
    workflow_dir = Path(workflow)
    if not workflow_dir.is_absolute():
      candidate = self.repo_root / "workflows" / workflow
      workflow_dir = candidate if candidate.exists() else (self.repo_root / workflow)

    manifest_path = workflow_dir / "workflow.json"
    script_path = workflow_dir / "workflow.py"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    workflow_name = manifest.get("name") or workflow_dir.name

    call_args = dict(args or {})
    if "args" in manifest:
      jsonschema.validate(instance=call_args, schema=manifest["args"])

    source = script_path.read_text(encoding="utf-8")
    tree = ast.parse(source, str(script_path))
    trailing_expr = None
    if tree.body and isinstance(tree.body[-1], (ast.Expr, ast.Return)):
      trailing_expr = tree.body.pop().value

    code = compile(
        tree,
        str(script_path),
        "exec",
        flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
    )
    trailing = None
    if trailing_expr is not None:
      trailing = compile(
          ast.Expression(trailing_expr),
          str(script_path),
          "eval",
          flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
      )

    primitives = self._build_primitives()
    advanced_mod = _build_advanced_module(
        self, primitives["agent"], primitives["parallel"]
    )
    libraries = self._discover_libraries()
    finder = _LibraryFinder(libraries, dict(primitives))

    scope: dict[str, Any] = dict(primitives)
    scope["args"] = call_args
    scope["__name__"] = "__workflow__"
    scope["__file__"] = str(script_path)

    main_mod = sys.modules["__main__"]
    saved_main: dict[str, Any] = {}
    missing_sentinel = object()
    for key, val in primitives.items():
      saved_main[key] = getattr(main_mod, key, missing_sentinel)
      setattr(main_mod, key, val)

    saved_modules: dict[str, Any] = {}
    managed_mod_names = {"advanced", *libraries.keys()}
    for mod_name in list(sys.modules.keys()):
      root_name = mod_name.partition(".")[0]
      if root_name in managed_mod_names:
        saved_modules[mod_name] = sys.modules.pop(mod_name)
    sys.modules["advanced"] = advanced_mod

    saved_sys_path = list(sys.path)
    sys.meta_path.append(finder)
    old_cwd = Path.cwd()
    stdout_buf = io.StringIO()

    async def _eval(compiled: Any) -> Any:
      value = eval(compiled, scope)
      if compiled.co_flags & inspect.CO_COROUTINE:
        value = await value
      return value

    async def _execute() -> Any:
      await _eval(code)
      if trailing is not None:
        val = await _eval(trailing)
        if val is not None:
          print(repr(val))
        return val
      return scope.get("result")

    try:
      os.chdir(self.cwd)
      with contextlib.redirect_stdout(stdout_buf):
        returned = asyncio.run(_execute())
    finally:
      os.chdir(old_cwd)
      if finder in sys.meta_path:
        sys.meta_path.remove(finder)
      sys.path[:] = saved_sys_path
      for mod_name in list(sys.modules.keys()):
        root_name = mod_name.partition(".")[0]
        if root_name in managed_mod_names:
          sys.modules.pop(mod_name, None)
      sys.modules.update(saved_modules)
      for key, old_val in saved_main.items():
        if old_val is missing_sentinel:
          if hasattr(main_mod, key):
            delattr(main_mod, key)
        else:
          setattr(main_mod, key, old_val)

    if self._strict_unawaited:
      unused = [p._label() for p in self._tracked if not p._awaited]
      for ref in self._agents:
        obj = ref()
        if obj is not None and obj._mode is None and obj._spec["prompt"] is not None:
          unused.append(obj._label())
      unused.extend(self._unused)
      if unused:
        raise WorkflowError(f"{unused[0]} was never awaited")

    return WorkflowRunResult(
        workflow_name=workflow_name,
        result=scope.get("result", returned),
        scope=scope,
        stdout=stdout_buf.getvalue(),
        logs=list(self._logs),
        phases=list(self._phases),
        agent_calls=list(self._agent_calls),
        persistent_agents=dict(self._persistent_agents),
        tool_calls=list(self._tool_calls),
        max_observed_concurrency=self._max_observed_concurrency,
    )

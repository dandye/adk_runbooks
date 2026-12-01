"""Deterministic zero-network harness modeled on Antigravity's run_workflow runtime.

Executes saved workflow scripts with ``ast.PyCF_ALLOW_TOP_LEVEL_AWAIT``,
validates ``args`` against ``workflow.json`` via ``jsonschema``, loads library
workflows from ``.agents/workflows/``, enforces strict ``finish`` schema checks
on single-use and persistent multi-turn agents, and emulates Antigravity's
absolute-path and paginated ``read_file`` / ``write_file`` framing with no
``advanced`` module in ``sys.modules``.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
from dataclasses import dataclass, field
import importlib.abc
import importlib.util
import inspect
import io
import itertools
import json
import os
from pathlib import Path
import sys
import types
from typing import Any, Callable
import weakref

import jsonschema

_WORKSPACES = ("inherit", "branch", "share")
_VALID_MODELS = ("inherit", "flash_lite", "flash", "pro")
_READ_FILE_MAX_LINES = 800
_READ_FILE_MAX_BYTES = 46080


class WorkflowError(Exception):
  """Base exception raised by workflow scripts and primitives."""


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
  tool: str
  kwargs: dict[str, Any]
  phase: str | None
  result: Any = None
  error: BaseException | None = None
  denied: bool = False


@dataclass
class WorkflowRunResult:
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
    return [call for call in self.agent_calls if call.role == role]

  def persistent_cards_by_role(self, role: str) -> list[PersistentAgentRecord]:
    return [c for c in self.persistent_agents.values() if c.role == role]

  def parsed_stdout_json(self) -> Any:
    text = self.stdout.strip()
    if not text:
      raise ValueError("Workflow produced empty stdout")
    try:
      return json.loads(text)
    except json.JSONDecodeError:
      decoder = json.JSONDecoder()
      for idx, ch in enumerate(text):
        if ch in "{[":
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
  parsed = json.loads(schema) if isinstance(schema, str) else schema
  if not isinstance(parsed, dict):
    raise ValueError(f"agent: schema must be a JSON object, got {type(parsed).__name__}")
  return parsed


def _check_prompt(prompt: Any) -> str:
  if not isinstance(prompt, str) or not prompt.strip():
    raise ValueError("agent: prompt must be a non-empty string")
  return prompt


def _snippet(text: str) -> str:
  first = text.strip().splitlines()[0]
  return first[:40] + "..." if len(first) > 40 else first


def _discard_awaitable(awaitable: Any) -> None:
  if inspect.iscoroutine(awaitable):
    awaitable.close()
  elif hasattr(awaitable, "_awaited"):
    awaitable._awaited = True
  elif getattr(awaitable, "_mode", None) is None and hasattr(awaitable, "_spec"):
    awaitable._mode = "single"


class _LibraryFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
  """Imports ``"library": true`` workflow modules with injected primitives."""

  def __init__(self, libraries: dict[str, dict[str, str]], primitives: dict[str, Any]) -> None:
    self._libraries = libraries
    self._primitives = primitives

  def find_spec(
      self, fullname: str, path: Any = None, target: Any = None
  ) -> importlib.machinery.ModuleSpec | None:
    del path, target
    name, _, sub = fullname.partition(".")
    files = self._libraries.get(name)
    if files is None:
      return None
    candidates = (
        [(sub.replace(".", "/") + "/__init__.py", True), (sub.replace(".", "/") + ".py", False)]
        if sub else [("__init__.py", True), (name + ".py", True)]
    )
    for filename, is_package in candidates:
      if filename in files:
        spec = importlib.util.spec_from_loader(fullname, self, origin=filename, is_package=is_package)
        assert spec is not None
        spec.loader_state = (name, filename)
        return spec
    return None

  def create_module(self, spec: Any) -> None:
    del spec
    return None

  def exec_module(self, module: types.ModuleType) -> None:
    assert module.__spec__ is not None
    name, filename = module.__spec__.loader_state
    module.__dict__.update(self._primitives)
    exec(compile(self._libraries[name][filename], f"<workflow library {name}/{filename}>", "exec"), module.__dict__)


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
      workspaces: tuple[Path | str, ...] | list[Path | str] | None = None,
  ) -> None:
    self.repo_root = Path(repo_root).resolve()
    self.cwd = Path(cwd).resolve() if cwd is not None else self.repo_root
    self.workspaces: tuple[str, ...] = (
        tuple(str(Path(w).resolve()) for w in workspaces)
        if workspaces is not None
        else (str(self.cwd),)
    )
    self._agent_handler = agent_handler
    self._custom_tool_handlers = dict(tool_handlers or {})
    self._trajectory_steps = list(trajectory_steps or [])
    self._strict_unawaited = strict_unawaited
    self._reset_run_state()

  def _reset_run_state(self) -> None:
    self._logs: list[str] = []
    self._phases: list[str] = []
    self._current_phase: str | None = None
    self._agent_calls: list[AgentCallRecord] = []
    self._persistent_agents: dict[int, PersistentAgentRecord] = {}
    self._tool_calls: list[ToolCallRecord] = []
    self._active_agents = 0
    self._max_observed_concurrency = 0
    self._agent_ids = itertools.count(1)
    self._tracked: list[Any] = []
    self._agents: list[weakref.ref[Any]] = []
    self._unused: list[str] = []

  def _require_absolute_path(self, tool: str, raw_path: Any) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
      raise ToolError(tool, f"path must be a non-empty string: {raw_path!r}")
    path = Path(raw_path)
    if not path.is_absolute():
      raise ToolError(tool, f"ErrPathNotAbsolute: path must be absolute: {raw_path!r}")
    return path

  def _default_read_file(
      self,
      Path: str,
      StartLine: int | None = None,
      EndLine: int | None = None,
      ByteOffset: int | None = None,
      **_: Any,
  ) -> str:
    target = self._require_absolute_path("read_file", Path)
    try:
      text = target.read_text(encoding="utf-8")
    except OSError as exc:
      raise ToolError("read_file", str(exc)) from None

    ts_header = "Created At: 2026-12-01T00:00:00Z\nCompleted At: 2026-12-01T00:00:00Z\n"
    if text == "":
      return ts_header + "File is empty"

    all_lines = text.splitlines()
    total_lines = len(all_lines)
    if StartLine is not None:
      if isinstance(StartLine, bool) or not isinstance(StartLine, int) or StartLine < 1:
        raise ToolError("read_file", f"invalid StartLine: {StartLine!r}")
      start_line_1 = min(StartLine, total_lines)
    else:
      start_line_1 = 1
    max_end = min(total_lines, start_line_1 + _READ_FILE_MAX_LINES - 1)
    if EndLine is not None:
      if isinstance(EndLine, bool) or not isinstance(EndLine, int):
        raise ToolError("read_file", f"invalid EndLine: {EndLine!r}")
      end_line_1 = min(max_end, EndLine)
    else:
      end_line_1 = max_end
    if end_line_1 < start_line_1:
      raise ToolError("read_file", f"EndLine {end_line_1} < StartLine {start_line_1}")

    formatted = "\n".join(
        f"{start_line_1 + idx}: {line}"
        for idx, line in enumerate(all_lines[start_line_1 - 1 : end_line_1])
    )
    formatted_bytes = formatted.encode("utf-8")
    total_bytes = len(formatted_bytes)
    offset = 0 if ByteOffset is None else ByteOffset
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 or offset > total_bytes:
      raise ToolError("read_file", f"invalid ByteOffset: {offset!r}")

    end_byte = min(total_bytes, offset + _READ_FILE_MAX_BYTES)
    byte_truncated = end_byte < total_bytes
    if byte_truncated:
      while end_byte > offset and (formatted_bytes[end_byte] & 0xC0) == 0x80:
        end_byte -= 1

    chunk_text = formatted_bytes[offset:end_byte].decode("utf-8")
    if byte_truncated or offset > 0:
      header = (
          f"Partial read (lines {start_line_1}-{end_line_1} of {total_lines}). "
          f"Showing bytes {offset}-{end_byte} of {total_bytes} in this line range."
      )
      if byte_truncated:
        header += (
            f" Truncated at the {_READ_FILE_MAX_BYTES}-byte limit. "
            f"Call read_file again with ByteOffset={end_byte} to continue."
        )
    else:
      header = f"Showing lines {start_line_1}-{end_line_1} of {total_lines}"

    if not byte_truncated and end_line_1 == total_lines and not text.endswith("\n"):
      chunk_text += "\n(no newline at end of file)"
    return f"{ts_header}{header}\n{chunk_text}"

  def _default_write_file(
      self, Path: str, Content: str, Overwrite: bool = False, Append: bool = False, **_: Any
  ) -> str:
    target = self._require_absolute_path("write_file", Path)
    if target.exists() and not Overwrite and not Append:
      raise ToolError("write_file", f"file already exists: {target}")
    try:
      target.parent.mkdir(parents=True, exist_ok=True)
      if Append:
        with target.open("a", encoding="utf-8") as handle:
          handle.write(Content)
      else:
        target.write_text(Content, encoding="utf-8")
    except OSError as exc:
      raise ToolError("write_file", str(exc)) from None
    return f"Wrote {len(Content)} characters to {target}"

  def _discover_libraries(self) -> dict[str, dict[str, str]]:
    """Discover ``"library": true`` workflows from ``.agents/workflows/``."""
    libraries: dict[str, dict[str, str]] = {}
    workflows_dir = self.repo_root / ".agents" / "workflows"
    if not workflows_dir.is_dir():
      return libraries
    for child in sorted(workflows_dir.iterdir()):
      manifest_path = child / "workflow.json"
      if not child.is_dir() or not manifest_path.is_file():
        continue
      manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
      if not manifest.get("library"):
        continue
      lib_name = manifest.get("name") or child.name
      libraries[lib_name] = {
          p.relative_to(child).as_posix(): p.read_text(encoding="utf-8")
          for p in sorted(child.rglob("*.py"))
          if "__pycache__" not in p.parts
      }
    return libraries

  async def _invoke_agent_handler(self, record: AgentCallRecord) -> Any:
    self._agent_calls.append(record)
    self._active_agents += 1
    if self._active_agents > self._max_observed_concurrency:
      self._max_observed_concurrency = self._active_agents
    try:
      maybe = self._agent_handler(record)
      result = await maybe if inspect.isawaitable(maybe) else maybe
    except BaseException as exc:
      record.error = exc
      raise
    finally:
      self._active_agents -= 1
    try:
      jsonschema.validate(instance=result, schema=record.schema)
    except jsonschema.ValidationError as exc:
      err = WorkflowError(
          f"finish result failed schema validation for {record.role or 'agent'}: {exc.message}"
      )
      record.error = err
      raise err from None
    record.result = result
    return result

  async def _invoke_tool(self, name: str, kwargs: dict[str, Any]) -> str:
    record = ToolCallRecord(tool=name, kwargs=dict(kwargs), phase=self._current_phase)
    self._tool_calls.append(record)
    handler = self._custom_tool_handlers.get(name)
    if handler is None:
      handler = (
          self._default_read_file if name == "read_file"
          else self._default_write_file if name == "write_file"
          else None
      )
      if handler is None:
        err = ToolError(name, f"unsupported tool in fake runtime: {name}")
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
      err = ToolError(name, str(exc))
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
        self._name, self._kwargs = name, kwargs
        runtime._tracked.append(self)
      def _label(self) -> str:
        return f"call_tool({self._name!r})"
      async def _run(self) -> str:
        return await runtime._invoke_tool(self._name, self._kwargs)

    class _TurnPromise(_Promise):
      def __init__(self, owner: _Agent, prompt: str, schema: dict[str, Any], turn_index: int) -> None:
        self._agent, self._owner = weakref.ref(owner), owner._label()
        self._prompt, self._schema, self._turn_index = prompt, schema, turn_index
        runtime._tracked.append(self)
      def _label(self) -> str:
        return f"{self._owner}({_snippet(self._prompt)!r})"
      async def _run(self) -> Any:
        owner = self._agent()
        if owner is None:
          raise WorkflowError(f"{self._owner} was deleted")
        card = runtime._persistent_agents[owner._id]
        record = AgentCallRecord(
            agent_id=owner._id, mode="multi", turn_index=self._turn_index,
            role=owner._spec["role"], prompt=self._prompt,
            standing_prompt=owner._spec["prompt"], schema=self._schema,
            type_name=owner._spec["type_name"], workspace=owner._spec["workspace"],
            model=owner._spec["model"], phase=runtime._current_phase,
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
      _spec: dict[str, Any] | None = None

      def __init__(
          self, prompt: str | None, schema: Any, role: str | None,
          type_name: str, workspace: str, model: str | None,
      ) -> None:
        if prompt is not None:
          _check_prompt(prompt)
        parsed_schema = _parse_schema(schema) if schema is not None else None
        if role is not None and not isinstance(role, str):
          raise ValueError("agent: role must be a string")
        if model is not None and (not isinstance(model, str) or model not in _VALID_MODELS):
          raise ValueError(f"agent: model must be one of {_VALID_MODELS}, got {model!r}")
        if not isinstance(type_name, str) or not type_name:
          raise ValueError("agent: type_name must be a non-empty string")
        if workspace not in _WORKSPACES:
          raise ValueError(f"agent: workspace must be one of {_WORKSPACES}, got {workspace!r}")
        self._id = next(runtime._agent_ids)
        self._turn_counter = 0
        self._turn_lock = asyncio.Lock()
        self._spec = {
            "prompt": prompt, "schema": parsed_schema, "role": role or "",
            "type_name": type_name, "workspace": workspace, "model": model,
        }
        runtime._agents.append(weakref.ref(self))

      def _label(self) -> str:
        if self._spec["prompt"] is not None:
          return f"agent({_snippet(self._spec['prompt'])!r})"
        return f"agent(role={self._spec['role']!r})" if self._spec["role"] else "agent()"

      async def _run_single(self) -> Any:
        return await runtime._invoke_agent_handler(
            AgentCallRecord(
                agent_id=self._id, mode="single", turn_index=1,
                role=self._spec["role"], prompt=self._spec["prompt"],
                standing_prompt=None, schema=self._spec["schema"],
                type_name=self._spec["type_name"], workspace=self._spec["workspace"],
                model=self._spec["model"], phase=runtime._current_phase,
            )
        )

      def __await__(self):
        if self._mode == "multi":
          raise TypeError(f"{self._label()} was called for turns, so it cannot be awaited")
        if self._spec["prompt"] is None:
          raise TypeError(f"{self._label()} has no prompt to run; call it for a turn")
        if self._spec["schema"] is None:
          raise ValueError("agent: schema is required")
        self._mode = "single"
        if self._task is None:
          self._task = asyncio.ensure_future(self._run_single())
        return self._task.__await__()

      def __call__(self, prompt: str, schema: Any = None) -> _TurnPromise:
        if self._mode == "single":
          raise TypeError(f"{self._label()} was awaited and cannot be called for turns")
        checked_prompt = _check_prompt(prompt)
        turn_schema = _parse_schema(self._spec["schema"] if schema is None else schema)
        if self._mode is None:
          self._mode = "multi"
          runtime._persistent_agents[self._id] = PersistentAgentRecord(
              agent_id=self._id, role=self._spec["role"],
              standing_prompt=self._spec["prompt"], type_name=self._spec["type_name"],
              workspace=self._spec["workspace"], model=self._spec["model"],
          )
        self._turn_counter += 1
        return _TurnPromise(self, checked_prompt, turn_schema, self._turn_counter)

      def __del__(self) -> None:
        if self._mode == "multi":
          if (card := runtime._persistent_agents.get(self._id)) is not None:
            card.deleted = True
        elif self._mode is None and self._spec is not None and self._spec["prompt"] is not None:
          runtime._unused.append(self._label())

    class _ParallelPromise(_Promise):
      def __init__(self, items: list[Any], fn: Callable[[Any], Any]) -> None:
        self._items, self._fn = items, fn
      async def _run(self) -> list[Any]:
        tasks, values = [], []
        try:
          for item in self._items:
            val = self._fn(item)
            if not inspect.isawaitable(val):
              raise TypeError(f"parallel: fn must return an awaitable, got {type(val).__name__}")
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
        self._items, self._fn = items, fn
      async def _run(self) -> list[Any]:
        results = []
        for item in self._items:
          val = self._fn(item)
          if not inspect.isawaitable(val):
            raise TypeError(f"pipeline: fn must return an awaitable, got {type(val).__name__}")
          results.append(await val)
        return results

    def log(*parts: Any) -> None:
      if not parts:
        raise TypeError("log: requires at least 1 argument")
      runtime._logs.append(" ".join(str(part) for part in parts))

    def phase(name: str) -> str:
      runtime._current_phase = str(name)
      runtime._phases.append(runtime._current_phase)
      return runtime._current_phase

    def agent(
        prompt: str | None = None, schema: Any = None, role: str | None = None,
        type_name: str = "self", workspace: str = "inherit", model: str | None = None,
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
        last: int | None = None, types: list[str] | None = None,
        tools: list[str] | None = None, min_index: int | None = None,
        max_index: int | None = None,
    ) -> list[Step]:
      steps = [Step(step) for step in runtime._trajectory_steps]
      if min_index is not None:
        steps = [s for s in steps if (s.get("index") or 0) >= min_index]
      if max_index is not None:
        steps = [s for s in steps if (s.get("index") or 0) <= max_index]
      if types is not None:
        steps = [s for s in steps if s.get("type") in set(types)]
      if tools is not None:
        steps = [s for s in steps if s.get("tool") in set(tools)]
      return steps[-last:] if last is not None else steps

    return {
        "ToolError": ToolError, "log": log, "phase": phase, "agent": agent,
        "parallel": parallel, "pipeline": pipeline, "call_tool": call_tool,
        "trajectory": trajectory,
        "CONVERSATION_ID": "00000000-0000-4321-abcd-000000000001",
        "STEP_INDEX": 1, "WORKSPACES": self.workspaces,
    }

  def _resolve_workflow_dir(self, workflow: str | Path) -> Path:
    workflow_dir = Path(workflow)
    if workflow_dir.is_absolute():
      return workflow_dir
    for base in (self.repo_root / ".agents" / "workflows", self.repo_root / "workflows", self.repo_root):
      candidate = base / workflow
      if candidate.exists():
        return candidate
    return self.repo_root / ".agents" / "workflows" / workflow

  def run_workflow(self, workflow: str | Path, args: dict[str, Any] | None = None) -> WorkflowRunResult:
    """Validate ``args``, compile with top-level await, and execute workflow."""
    self._reset_run_state()
    workflow_dir = self._resolve_workflow_dir(workflow)
    manifest = json.loads((workflow_dir / "workflow.json").read_text(encoding="utf-8"))
    workflow_name = manifest.get("name") or workflow_dir.name
    call_args = dict(args or {})
    if "args" in manifest:
      jsonschema.validate(instance=call_args, schema=manifest["args"])

    script_path = workflow_dir / "workflow.py"
    tree = ast.parse(script_path.read_text(encoding="utf-8"), str(script_path))
    trailing_expr = tree.body.pop().value if tree.body and isinstance(tree.body[-1], (ast.Expr, ast.Return)) else None
    code = compile(tree, str(script_path), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    trailing = (
        compile(ast.Expression(trailing_expr), str(script_path), "eval", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        if trailing_expr is not None else None
    )

    primitives = self._build_primitives()
    libraries = self._discover_libraries()
    finder = _LibraryFinder(libraries, dict(primitives))

    # Match real run_workflow prelude: no WorkflowError, __name__, or __file__
    # in script scope; WorkflowError lives on __main__ only.
    scope: dict[str, Any] = {**primitives, "args": call_args}

    main_mod = sys.modules["__main__"]
    main_injections = {**primitives, "WorkflowError": WorkflowError}
    missing = object()
    saved_main = {k: getattr(main_mod, k, missing) for k in main_injections}
    for key, val in main_injections.items():
      setattr(main_mod, key, val)

    managed = {"advanced", *libraries.keys()}
    saved_modules = {m: sys.modules.pop(m) for m in list(sys.modules) if m.partition(".")[0] in managed}
    saved_sys_path = list(sys.path)
    sys.meta_path.append(finder)
    old_cwd = Path.cwd()
    stdout_buf = io.StringIO()

    async def _eval(compiled: Any) -> Any:
      value = eval(compiled, scope)
      return await value if (compiled.co_flags & inspect.CO_COROUTINE) else value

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
      for m in list(sys.modules):
        if m.partition(".")[0] in managed:
          sys.modules.pop(m, None)
      sys.modules.update(saved_modules)
      for key, old_val in saved_main.items():
        if old_val is missing:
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
        workflow_name=workflow_name, result=scope.get("result", returned),
        scope=scope, stdout=stdout_buf.getvalue(), logs=list(self._logs),
        phases=list(self._phases), agent_calls=list(self._agent_calls),
        persistent_agents=dict(self._persistent_agents),
        tool_calls=list(self._tool_calls),
        max_observed_concurrency=self._max_observed_concurrency,
    )

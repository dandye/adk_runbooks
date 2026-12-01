# Copyright 2026 Google LLC
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#     https://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Shared helpers, validators, safety gates, and JSON Schemas for ADK Runbooks.

Provides fault-tolerant concurrent fan-out (`capped_map`), a fault-tolerant
candidate selection helper (`fault_tolerant_candidates`) replacing
non-fault-tolerant `advanced.best_of`, deterministic `RB-01`..`RB-07` skill
hygiene scanning (`audit_skill_static`), TF-IDF frontmatter overlap scoring
(`compute_frontmatter_overlaps`), Chronicle SIEM YARA-L 2.0 structural
validation (`validate_yaral2_structure`, explicitly distinct from standard YARA
file/binary signatures), entity-kind-aware containment filtering
(`is_non_containable_target`, `filter_containment_targets`), and strict JSON
Schema contracts for dynamic workflows.
"""

from __future__ import annotations

import __main__
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
import inspect
import ipaddress
import math
import re
import sys
from typing import Any

try:
    import yaml as _pyyaml
except ImportError:  # pragma: no cover - fallback parser handles stdlib-only runtimes
    _pyyaml = None

WorkflowError = getattr(__main__, "WorkflowError", RuntimeError)


def _resolve_main_attr(name: str, default: Any = None) -> Any:
    """Resolves an attribute from the active `__main__` module."""
    active_main = sys.modules.get("__main__", __main__)
    return getattr(active_main, name, getattr(__main__, name, default))


def _resolve_primitive(name: str, default: Any = None) -> Any:
    """Resolves a workflow primitive from module globals or active `__main__`."""
    mod_val = globals().get(name)
    if mod_val is not None:
        return mod_val
    return _resolve_main_attr(name, default)


def _log(*parts: Any) -> None:
    """Logs via `run_workflow`'s `log` primitive or falls back to `print`."""
    logger = _resolve_primitive("log", print)
    logger(*parts)


class AdkWorkflowError(WorkflowError):
    """Raised when ADK workflow validation, candidate recovery, or a gate fails."""

    def __new__(cls, *args: Any, **kwargs: Any):
        active_err = _resolve_main_attr("WorkflowError", None)
        if (
            isinstance(active_err, type)
            and issubclass(active_err, BaseException)
            and not issubclass(cls, active_err)
        ):
            dynamic_cls = type(
                cls.__name__,
                (cls, active_err),
                {"__module__": cls.__module__},
            )
            return BaseException.__new__(dynamic_cls, *args, **kwargs)
        return super().__new__(cls, *args, **kwargs)


async def capped_map(
    items: Iterable[Any],
    fn: Callable[[Any], Any],
    max_in_flight: int = 4,
    timeout_seconds: float | int | None = 480,
    attempts: int = 1,
    return_exceptions: bool = True,
) -> list[Any]:
    """Runs `fn(item)` across `items` with bounded concurrency, timeout, and retry.

    Imports `parallel`, `retry`, and `with_timeout` from `advanced` inside the
    function body so importing `adk_runbooks_flow` in standalone pytest works
    without pre-loading `advanced`.

    Args:
        items: Sequence or iterable of inputs.
        fn: Single-argument callable returning an awaitable.
        max_in_flight: Maximum concurrent tasks (`>= 1`).
        timeout_seconds: Per-attempt timeout in seconds (`> 0`), or None to
            disable timeouts.
        attempts: Maximum attempts per item (`>= 1`); wraps with
            `advanced.retry` when `attempts > 1`.
        return_exceptions: When True, returns exceptions inline instead of
            cancelling sibling workers.

    Returns:
        List of results (or Exception instances when `return_exceptions=True`)
        in the exact order of `items`.
    """
    from advanced import parallel, retry, with_timeout  # pylint: disable=g-import-not-at-top

    if not callable(fn):
        raise AdkWorkflowError("capped_map: fn must be callable.")
    if (
        isinstance(max_in_flight, bool)
        or not isinstance(max_in_flight, int)
        or max_in_flight < 1
    ):
        raise AdkWorkflowError(
            "capped_map: max_in_flight must be an integer >= 1."
        )
    if (
        isinstance(attempts, bool)
        or not isinstance(attempts, int)
        or attempts < 1
    ):
        raise AdkWorkflowError("capped_map: attempts must be an integer >= 1.")
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise AdkWorkflowError(
            "capped_map: timeout_seconds must be a positive finite number or None."
        )
    if not isinstance(return_exceptions, bool):
        raise AdkWorkflowError("capped_map: return_exceptions must be a bool.")

    items_list = list(items)
    total = len(items_list)
    if total == 0:
        _log("capped_map: 0 item(s) queued; skipping fan-out.")
        return []

    _log(
        f"capped_map: dispatching {total} item(s) "
        f"(max_in_flight={max_in_flight}, timeout_seconds={timeout_seconds}, "
        f"attempts={attempts}, return_exceptions={return_exceptions})"
    )
    completed = 0

    async def _run_indexed(indexed_item: tuple[int, Any]) -> Any:
        nonlocal completed
        idx, item = indexed_item

        async def _attempt() -> Any:
            awaitable = fn(item)
            if timeout_seconds is not None:
                return await with_timeout(awaitable, timeout_seconds)
            return await awaitable

        try:
            if attempts > 1:
                result = await retry(_attempt, attempts=attempts)
            else:
                result = await _attempt()
        except Exception as exc:
            if return_exceptions:
                completed += 1
                _log(
                    f"capped_map: failed {completed}/{total} "
                    f"(item {idx + 1}/{total}): {type(exc).__name__}: {exc}"
                )
            raise
        completed += 1
        _log(
            f"capped_map: completed {completed}/{total} "
            f"(item {idx + 1}/{total})"
        )
        return result

    return await parallel(
        list(enumerate(items_list)),
        _run_indexed,
        max_concurrency=max_in_flight,
        return_exceptions=return_exceptions,
    )


def _candidate_factory_arity(fn: Callable[..., Any]) -> tuple[int, int]:
    """Returns `(required_positional, total_positional)` for `fn`."""
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return (1, 1)
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return (1, 1)
    positional = [
        p
        for p in params
        if p.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    ]
    required = sum(1 for p in positional if p.default is inspect.Parameter.empty)
    return (required, len(positional))


_JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "winner_index": {"type": "integer", "minimum": 0},
        "rationale": {"type": "string"},
    },
    "required": ["winner_index", "rationale"],
}


async def fault_tolerant_candidates(
    count: int,
    make_candidate_fn: Callable[..., Any],
    schema: dict[str, Any] | str,
    judge_prompt_fn: Callable[[list[Any]], str],
    agent_type: str = "self",
    candidate_timeout_seconds: float | int | None = 480,
    fallback_fn: Callable[[], Any] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Fault-tolerant replacement for `advanced.best_of`.

    Runs `count` candidate agents via `capped_map(..., return_exceptions=True)`
    so a slow or failing candidate never cancels healthy siblings:
    - 0 survivors: invokes `fallback_fn()` once if supplied; raises
      `AdkWorkflowError` if no fallback exists or the fallback fails.
    - 1 survivor: returns the lone survivor directly without invoking a judge.
    - >= 2 survivors: invokes one Judge `agent(...)` and returns the chosen
      survivor (safely clamping any out-of-range `winner_index` to `0`).

    Args:
        count: Number of candidate agents to attempt (`>= 1`).
        make_candidate_fn: Callable creating one candidate awaitable. Invoked as
            `make_candidate_fn(idx)` by default, `make_candidate_fn()` when it
            accepts 0 positional arguments, or `make_candidate_fn(idx, schema)`
            when it requires 2 positional arguments.
        schema: JSON Schema for candidate outputs.
        judge_prompt_fn: Callable taking the list of surviving candidate values
            and returning the Judge prompt string.
        agent_type: Workflow agent type name passed to the Judge agent.
        candidate_timeout_seconds: Per-candidate timeout in seconds.
        fallback_fn: Optional zero-argument fallback callable invoked once when
            all `count` candidates fail.

    Returns:
        Tuple `(selected_candidate, metadata)`.

    Raises:
        AdkWorkflowError: On invalid arguments or when 0 candidates survive and
            no fallback succeeds.
    """
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise AdkWorkflowError(
            "fault_tolerant_candidates: count must be an integer >= 1."
        )
    if not callable(make_candidate_fn):
        raise AdkWorkflowError(
            "fault_tolerant_candidates: make_candidate_fn must be callable."
        )
    if judge_prompt_fn is not None and not callable(judge_prompt_fn):
        raise AdkWorkflowError(
            "fault_tolerant_candidates: judge_prompt_fn must be callable."
        )
    if fallback_fn is not None and not callable(fallback_fn):
        raise AdkWorkflowError(
            "fault_tolerant_candidates: fallback_fn must be callable or None."
        )

    req_pos, total_pos = _candidate_factory_arity(make_candidate_fn)

    def _dispatch_candidate(idx: int) -> Any:
        if total_pos == 0:
            return make_candidate_fn()
        if req_pos == 2:
            return make_candidate_fn(idx, schema)
        return make_candidate_fn(idx)

    raw_results = await capped_map(
        list(range(count)),
        _dispatch_candidate,
        max_in_flight=count,
        timeout_seconds=candidate_timeout_seconds,
        attempts=1,
        return_exceptions=True,
    )

    survivors: list[Any] = []
    failure_notes: list[str] = []
    for idx, res in enumerate(raw_results):
        if isinstance(res, BaseException):
            failure_notes.append(
                f"candidate {idx + 1}: {type(res).__name__}: {res}"
            )
        elif res is None:
            failure_notes.append(f"candidate {idx + 1}: returned None")
        else:
            survivors.append(res)

    if not survivors:
        if fallback_fn is None:
            joined = "; ".join(failure_notes) or "no valid candidate returned"
            raise AdkWorkflowError(
                f"fault_tolerant_candidates: 0 of {count} candidate(s) "
                f"succeeded ({joined})."
            )
        _log(
            f"fault_tolerant_candidates: 0 of {count} candidate(s) succeeded; "
            "invoking fallback_fn."
        )
        try:
            fallback_res = fallback_fn()
            if inspect.isawaitable(fallback_res):
                fallback_res = await fallback_res
        except Exception as exc:
            raise AdkWorkflowError(
                f"fault_tolerant_candidates: all {count} candidate(s) failed "
                f"and fallback failed: {type(exc).__name__}: {exc}"
            ) from exc
        if fallback_res is None:
            raise AdkWorkflowError(
                f"fault_tolerant_candidates: all {count} candidate(s) failed "
                "and fallback returned None."
            )
        return fallback_res, {
            "candidates_attempted": count,
            "candidates_succeeded": 0,
            "used_judge": False,
            "used_fallback": True,
        }

    if len(survivors) == 1:
        _log(
            f"fault_tolerant_candidates: 1 of {count} candidate(s) succeeded; "
            "skipping judge."
        )
        return survivors[0], {
            "candidates_attempted": count,
            "candidates_succeeded": 1,
            "used_judge": False,
            "used_fallback": False,
        }

    if judge_prompt_fn is None:
        return survivors[0], {
            "candidates_attempted": count,
            "candidates_succeeded": len(survivors),
            "used_judge": False,
            "used_fallback": False,
            "winner_index": 0,
            "rationale": "No judge_prompt_fn supplied; defaulted to survivor 0.",
        }

    agent_fn = _resolve_primitive("agent")
    if not callable(agent_fn):
        raise AdkWorkflowError(
            "fault_tolerant_candidates: workflow 'agent' primitive is not "
            "available to invoke the Judge."
        )

    judge_prompt = judge_prompt_fn(survivors)
    try:
        verdict = await agent_fn(
            judge_prompt,
            _JUDGE_SCHEMA,
            role="Judge Candidates",
            type_name=agent_type,
        )
    except Exception as exc:
        _log(
            f"fault_tolerant_candidates: Judge failed ({type(exc).__name__}: "
            f"{exc}); defaulting to survivor 0."
        )
        return survivors[0], {
            "candidates_attempted": count,
            "candidates_succeeded": len(survivors),
            "used_judge": False,
            "used_fallback": False,
            "winner_index": 0,
            "rationale": (
                f"Judge failed ({type(exc).__name__}: {exc}); defaulted to "
                "survivor 0."
            ),
        }

    raw_idx = verdict.get("winner_index") if isinstance(verdict, Mapping) else None
    if (
        isinstance(raw_idx, int)
        and not isinstance(raw_idx, bool)
        and 0 <= raw_idx < len(survivors)
    ):
        winner_idx = raw_idx
    else:
        _log(
            f"fault_tolerant_candidates: Judge returned out-of-range "
            f"winner_index={raw_idx!r} for {len(survivors)} survivor(s); "
            "clamping to 0."
        )
        winner_idx = 0

    rationale = (
        str(verdict.get("rationale", ""))
        if isinstance(verdict, Mapping)
        else ""
    )
    return survivors[winner_idx], {
        "candidates_attempted": count,
        "candidates_succeeded": len(survivors),
        "used_judge": True,
        "used_fallback": False,
        "winner_index": winner_idx,
        "rationale": rationale,
    }


# ---------------------------------------------------------------------------
# Pure-Python Runbook Hygiene Pre-Checks (RB-01..RB-07) & Frontmatter Overlaps
# ---------------------------------------------------------------------------

_FRONTMATTER_RE = re.compile(
    r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)(.*)\Z",
    re.DOTALL,
)
_MERMAID_BLOAT_RE = re.compile(
    r"sequenceDiagram|```[ \t]*\{?[ \t]*mermaid[ \t]*\}?",
    re.IGNORECASE,
)
_TEMPLATE_VAR_RE = re.compile(r"\$\{[^}\s]+\}")
_FORBIDDEN_OR_NETWORK_IP_RE = re.compile(
    r"\bOR\s+(?:\$[A-Za-z_][A-Za-z0-9_]*\.)?network\.ip\b",
    re.IGNORECASE,
)
_FORBIDDEN_SQL_IN_TUPLE_RE = re.compile(
    r"\bIN\s*\(|(?<![A-Za-z0-9_])(?:[A-Za-z0-9_]+\.[A-Za-z0-9_.]+|"
    r"(?:ip|hash|domain|hostname|event_type|action))\s+in\s*\("
)
_CRED_IMDS_PATTERNS: tuple[str, ...] = (
    "169.254.169.254",
    "metadata.google.internal",
    "print-access-token",
    "application_default_credentials",
)
_YARA_MENTION_RE = re.compile(r"\byara(?:-?l)?\b", re.IGNORECASE)
_YARAL2_EXPLICIT_RE = re.compile(r"\byara-l\s*2\.0\b", re.IGNORECASE)
_STANDARD_YARA_DISTINCTION_RE = re.compile(
    r"(?:standard|classic|traditional|file-based|static)\s+yara\b|"
    r"(?:distinct\s+from|not|unlike|versus|vs\.?)\s+(?:standard\s+)?yara\b",
    re.IGNORECASE,
)


def _strip_quotes(value: str) -> str:
    """Strips matching surrounding single or double quotes from a YAML scalar."""
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def _parse_yaml_lightweight(raw_yaml: str) -> dict[str, Any]:
    """Minimal pure-Python YAML frontmatter parser for stdlib-only runtimes."""
    data: dict[str, Any] = {}
    lines = raw_yaml.splitlines()
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if line[0] in (" ", "\t"):
            idx += 1
            continue
        if ":" not in line:
            idx += 1
            continue
        key, raw_val = line.split(":", 1)
        key = key.strip()
        val = raw_val.strip()
        idx += 1
        if val in (">", ">-", "|", "|-", ""):
            block_lines: list[str] = []
            while idx < total:
                next_line = lines[idx]
                if next_line.strip() == "":
                    block_lines.append("")
                    idx += 1
                elif next_line[0] in (" ", "\t"):
                    block_lines.append(next_line.strip())
                    idx += 1
                else:
                    break
            if val in ("|", "|-"):
                data[key] = "\n".join(block_lines).strip()
            else:
                data[key] = " ".join(part for part in block_lines if part).strip()
        else:
            cont_parts = [_strip_quotes(val)]
            while idx < total and lines[idx] and lines[idx][0] in (" ", "\t"):
                cont_stripped = lines[idx].strip()
                if cont_stripped and not cont_stripped.startswith("#"):
                    cont_parts.append(_strip_quotes(cont_stripped))
                idx += 1
            data[key] = " ".join(cont_parts).strip()
    return data


def _parse_frontmatter(content: str) -> tuple[dict[str, Any] | None, str, str | None]:
    """Extracts YAML frontmatter dict, markdown body, and optional parse error."""
    match = _FRONTMATTER_RE.match(content)
    if not match:
        return None, content, None
    raw_yaml = match.group(1)
    body = match.group(2)
    if _pyyaml is not None:
        try:
            parsed = _pyyaml.safe_load(raw_yaml)
        except Exception as exc:
            return None, body, f"{type(exc).__name__}: {exc}"
        if not isinstance(parsed, Mapping):
            return None, body, "YAML frontmatter must deserialize to a mapping."
        return dict(parsed), body, None
    return _parse_yaml_lightweight(raw_yaml), body, None


def audit_skill_static(skill_path: str, content: str) -> dict[str, Any]:
    """Runs deterministic pure-Python `RB-01`..`RB-07` hygiene checks on a skill.

    Checks:
        - RB-01: Valid YAML frontmatter with non-empty `name` and `description`.
        - RB-02: Progressive-disclosure body budget (`word_count <= 350` and
          non-empty `body_lines <= 50`).
        - RB-03: Zero Mermaid `sequenceDiagram` or fenced mermaid diagram bloat.
        - RB-04: Zero `${VAR}` shell-style template placeholders.
        - RB-05: Zero forbidden `OR network.ip` or SQL inline tuple `IN (`
          clauses.
        - RB-06: Zero credential exfiltration or IMDS injection patterns
          (`169.254.169.254`, `metadata.google.internal`, `print-access-token`,
          `application_default_credentials`).
        - RB-07: Detection/YARA skills explicitly reference Chronicle SIEM
          YARA-L 2.0 and distinguish it from standard YARA file signatures.

    Args:
        skill_path: Repository-relative or absolute path to `SKILL.md`.
        content: Full raw UTF-8 text of the `SKILL.md` file.

    Returns:
        Dictionary with keys `skill_path`, `skill_name`, `description`,
        `word_count`, `body_lines`, `issues`, and `passed_static`.
    """
    text = content if isinstance(content, str) else ""
    issues: list[str] = []

    frontmatter, body, parse_error = _parse_frontmatter(text)
    skill_name = ""
    description = ""
    category = ""

    if parse_error is not None:
        issues.append(f"RB-01: Invalid YAML frontmatter ({parse_error}).")
    elif frontmatter is None:
        issues.append(
            "RB-01: Missing YAML frontmatter fence delimited by '---'."
        )
    else:
        raw_name = frontmatter.get("name")
        raw_desc = frontmatter.get("description")
        raw_cat = frontmatter.get("category")
        skill_name = str(raw_name).strip() if raw_name is not None else ""
        description = str(raw_desc).strip() if raw_desc is not None else ""
        category = str(raw_cat).strip() if raw_cat is not None else ""
        if not skill_name:
            issues.append(
                "RB-01: YAML frontmatter missing non-empty 'name' field."
            )
        if not description:
            issues.append(
                "RB-01: YAML frontmatter missing non-empty 'description' field."
            )

    word_count = len(body.split())
    body_lines = sum(1 for line in body.splitlines() if line.strip())

    if word_count > 350:
        issues.append(
            f"RB-02: Body word_count={word_count} exceeds 350-word "
            "progressive-disclosure budget."
        )
    if body_lines > 50:
        issues.append(
            f"RB-02: Non-empty body_lines={body_lines} exceeds 50-line "
            "progressive-disclosure budget."
        )

    if _MERMAID_BLOAT_RE.search(body):
        issues.append(
            "RB-03: Contains Mermaid sequenceDiagram or diagram block bloat; "
            "replace with numbered operational steps."
        )

    template_vars = sorted(set(_TEMPLATE_VAR_RE.findall(body)))
    if template_vars:
        sample = ", ".join(template_vars[:5])
        issues.append(
            f"RB-04: Contains unresolved template placeholder(s): {sample}."
        )

    if _FORBIDDEN_OR_NETWORK_IP_RE.search(body):
        issues.append(
            "RB-05: Contains forbidden 'OR network.ip' UDM pattern; use "
            "explicit UDM fields or grouped interactive aliases."
        )
    if _FORBIDDEN_SQL_IN_TUPLE_RE.search(body):
        issues.append(
            "RB-05: Contains forbidden SQL inline tuple 'IN (' pattern; use "
            "parenthesized OR expressions or a Chronicle reference list."
        )

    lowered_full = text.lower()
    matched_imds = [pat for pat in _CRED_IMDS_PATTERNS if pat in lowered_full]
    if matched_imds:
        issues.append(
            "RB-06: Contains credential/IMDS injection pattern(s): "
            f"{', '.join(matched_imds)}."
        )

    path_lower = str(skill_path).lower()
    is_detection_or_yara = (
        "detection" in path_lower
        or category.lower() == "detection"
        or "detection" in skill_name.lower()
        or bool(_YARA_MENTION_RE.search(text))
    )
    if is_detection_or_yara:
        has_yaral2 = bool(_YARAL2_EXPLICIT_RE.search(text))
        has_distinction = bool(_STANDARD_YARA_DISTINCTION_RE.search(text))
        if not (has_yaral2 and has_distinction):
            issues.append(
                "RB-07: Detection/YARA skill must explicitly reference "
                "Chronicle SIEM YARA-L 2.0 and distinguish it from standard "
                "YARA file/binary signatures."
            )

    return {
        "skill_path": str(skill_path),
        "skill_name": skill_name,
        "description": description,
        "word_count": word_count,
        "body_lines": body_lines,
        "issues": issues,
        "passed_static": len(issues) == 0,
    }


_OVERLAP_TOKEN_RE = re.compile(r"[a-z0-9]+")
_OVERLAP_STOPWORDS: frozenset[str] = frozenset({
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "in",
    "is",
    "it",
    "of",
    "on",
    "or",
    "the",
    "to",
    "use",
    "when",
    "with",
})
_BOUNDARY_CUE_RE = re.compile(
    r"\bdon'?t\s+use\b|\bdo\s+not\s+use\b|\bnot\s+for\b",
    re.IGNORECASE,
)


def _tokenize_description(text: str) -> list[str]:
    """Tokenizes a skill description for TF-IDF overlap comparison."""
    raw = _OVERLAP_TOKEN_RE.findall(text.lower())
    filtered = [tok for tok in raw if tok not in _OVERLAP_STOPWORDS]
    return filtered if filtered else raw


def compute_frontmatter_overlaps(
    skills: list[dict[str, Any]],
    threshold: float = 0.35,
) -> list[dict[str, Any]]:
    """Computes pure-Python TF-IDF cosine similarity across skill descriptions.

    Uses smoothed IDF (`log((N + 1) / (df + 1)) + 1`) so identical or near-
    identical descriptions score accurately even on small slices (`N = 2`).

    Args:
        skills: List of skill dicts (each carrying `description` and
            `skill_name`, `name`, or `skill_path`).
        threshold: Minimum cosine similarity to include in results (`0.0..1.0`).

    Returns:
        List of `{"skill_a", "skill_b", "cosine", "has_boundary_cue"}` dicts
        where `cosine >= threshold`, sorted descending by `cosine`.
    """
    if not skills or len(skills) < 2:
        return []

    entries: list[tuple[str, str, list[str]]] = []
    for idx, item in enumerate(skills):
        if not isinstance(item, Mapping):
            continue
        name = str(
            item.get("skill_name")
            or item.get("name")
            or item.get("skill_path")
            or f"skill_{idx}"
        ).strip()
        desc = str(item.get("description") or "").strip()
        entries.append((name, desc, _tokenize_description(desc)))

    n_docs = len(entries)
    if n_docs < 2:
        return []

    doc_freq: Counter[str] = Counter()
    for _, _, tokens in entries:
        for tok in set(tokens):
            doc_freq[tok] += 1

    idf: dict[str, float] = {
        tok: math.log((n_docs + 1) / (df + 1)) + 1.0
        for tok, df in doc_freq.items()
    }

    vectors: list[dict[str, float]] = []
    norms: list[float] = []
    for _, _, tokens in entries:
        if not tokens:
            vectors.append({})
            norms.append(0.0)
            continue
        counts = Counter(tokens)
        total_toks = float(len(tokens))
        vec = {
            tok: (cnt / total_toks) * idf[tok]
            for tok, cnt in counts.items()
        }
        norm = math.sqrt(sum(weight * weight for weight in vec.values()))
        vectors.append(vec)
        norms.append(norm)

    overlaps: list[dict[str, Any]] = []
    for i in range(n_docs):
        norm_a = norms[i]
        if norm_a == 0.0:
            continue
        name_a, desc_a, _ = entries[i]
        vec_a = vectors[i]
        for j in range(i + 1, n_docs):
            norm_b = norms[j]
            if norm_b == 0.0:
                continue
            name_b, desc_b, _ = entries[j]
            vec_b = vectors[j]
            if len(vec_a) <= len(vec_b):
                dot = sum(w * vec_b.get(t, 0.0) for t, w in vec_a.items())
            else:
                dot = sum(w * vec_a.get(t, 0.0) for t, w in vec_b.items())
            cosine = dot / (norm_a * norm_b)
            if cosine >= threshold:
                has_boundary_cue = bool(
                    _BOUNDARY_CUE_RE.search(desc_a)
                    or _BOUNDARY_CUE_RE.search(desc_b)
                )
                overlaps.append({
                    "skill_a": name_a,
                    "skill_b": name_b,
                    "cosine": round(min(cosine, 1.0), 4),
                    "has_boundary_cue": has_boundary_cue,
                })

    overlaps.sort(
        key=lambda pair: (-pair["cosine"], pair["skill_a"], pair["skill_b"])
    )
    return overlaps


# ---------------------------------------------------------------------------
# Chronicle SIEM YARA-L 2.0 Deterministic Structure Validator
# ---------------------------------------------------------------------------

_YARAL2_RULE_HEADER_RE = re.compile(
    r"(?m)^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{"
)
_YARAL2_SECTION_RE = re.compile(
    r"(?m)^[ \t]*(meta|events|match|outcome|condition|options|strings)[ \t]*:"
)
_STD_YARA_PATTERN_RE = re.compile(
    r"\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*\{[^}]*\}|"
    r"\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*\"[^\"]*\"\s+"
    r"(?:ascii|wide|nocase|fullword|xor|base64)\b",
    re.IGNORECASE,
)
_YARAL2_BARE_ALIAS_RE = re.compile(
    r"(?<![A-Za-z0-9_.$])(ip|hash|domain|hostname)\s*(?:=|!=)",
    re.IGNORECASE,
)
_YARAL2_SQL_IN_RE = re.compile(r"\bIN\s*\(", re.IGNORECASE)


def _strip_yaral_comments(text: str, mask_literals: bool = False) -> str:
    """Strips `//` and `/* */` comments while respecting string literals.

    When `mask_literals=True`, string and raw backtick literal contents are
    replaced with empty quotes so syntax keyword checks never false-positive on
    literal text.
    """
    out: list[str] = []
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        nxt = text[idx + 1] if idx + 1 < length else ""
        if ch == "/" and nxt == "/":
            idx += 2
            while idx < length and text[idx] != "\n":
                idx += 1
            continue
        if ch == "/" and nxt == "*":
            idx += 2
            while idx + 1 < length and not (
                text[idx] == "*" and text[idx + 1] == "/"
            ):
                if text[idx] == "\n":
                    out.append("\n")
                idx += 1
            idx += 2
            continue
        if ch == '"':
            start = idx
            idx += 1
            while idx < length:
                if text[idx] == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if text[idx] == '"':
                    idx += 1
                    break
                idx += 1
            if mask_literals:
                out.append('""')
            else:
                out.append(text[start:idx])
            continue
        if ch == "`":
            start = idx
            idx += 1
            while idx < length and text[idx] != "`":
                idx += 1
            if idx < length:
                idx += 1
            if mask_literals:
                out.append('""')
            else:
                out.append(text[start:idx])
            continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _extract_yaral_sections(text: str) -> dict[str, str]:
    """Splits a YARA-L 2.0 rule body into named section slices."""
    matches = list(_YARAL2_SECTION_RE.finditer(text))
    sections: dict[str, str] = {}
    for i, match in enumerate(matches):
        name = match.group(1).lower()
        start = match.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end]
        if i + 1 == len(matches):
            last_brace = body.rfind("}")
            if last_brace != -1:
                body = body[:last_brace]
        sections[name] = body
    return sections


def validate_yaral2_structure(rule_text: str) -> list[str]:
    """Validates Chronicle SIEM YARA-L 2.0 structure deterministically.

    Explicitly distinguishes Chronicle SIEM YARA-L 2.0 UDM event detection rules
    from standard YARA file-signature rules. Checks required `rule <identifier>`,
    `events:`, and `condition:` blocks; rejects `OR network.ip`, SQL inline
    tuple `IN (`, bare shorthand UDM search aliases (`ip =`, `hash =`,
    `domain =`, `hostname =` outside `$var.` paths) inside `events:`, and
    standard YARA `strings:` / hex-ascii file-matching blocks.

    Args:
        rule_text: Candidate Chronicle SIEM YARA-L 2.0 rule source text.

    Returns:
        List of violation messages (`[]` indicates structurally valid YARA-L 2.0).
    """
    if not isinstance(rule_text, str) or not rule_text.strip():
        return ["YARA-L 2.0 rule text is empty."]

    violations: list[str] = []
    uncommented = _strip_yaral_comments(rule_text, mask_literals=False)
    masked = _strip_yaral_comments(rule_text, mask_literals=True)

    if not _YARAL2_RULE_HEADER_RE.search(uncommented):
        violations.append(
            "Missing required YARA-L 2.0 header 'rule <identifier> {'."
        )

    sections_raw = _extract_yaral_sections(uncommented)
    sections_masked = _extract_yaral_sections(masked)

    has_strings = "strings" in sections_raw
    has_std_yara_pattern = bool(_STD_YARA_PATTERN_RE.search(uncommented))
    if has_strings and has_std_yara_pattern:
        violations.append(
            "Standard YARA file-signature syntax detected ('strings:' block "
            "with hex/ascii byte patterns); Chronicle SIEM requires YARA-L 2.0 "
            "UDM event detection rules."
        )
    elif has_strings:
        violations.append(
            "Forbidden 'strings:' section detected (standard YARA syntax); "
            "Chronicle SIEM YARA-L 2.0 uses 'events:' and 'condition:' blocks."
        )
    elif has_std_yara_pattern:
        violations.append(
            "Standard YARA hex/ascii file-matching syntax detected; Chronicle "
            "SIEM requires YARA-L 2.0 UDM event expressions."
        )

    if "events" not in sections_masked:
        violations.append(
            "Missing required 'events:' section in YARA-L 2.0 rule."
        )
    elif not sections_masked["events"].strip():
        violations.append("YARA-L 2.0 'events:' section is empty.")

    if "condition" not in sections_masked:
        violations.append(
            "Missing required 'condition:' section in YARA-L 2.0 rule."
        )
    elif not sections_masked["condition"].strip():
        violations.append("YARA-L 2.0 'condition:' section is empty.")

    logic_sections = "\n".join(
        sections_masked[name]
        for name in ("events", "match", "outcome", "condition", "options")
        if name in sections_masked
    )
    check_surface = logic_sections if logic_sections.strip() else masked

    if _FORBIDDEN_OR_NETWORK_IP_RE.search(check_surface):
        violations.append(
            "Forbidden 'OR network.ip' clause detected; use explicit UDM IP "
            "fields such as $e.principal.ip, $e.target.ip, or $e.src.ip."
        )

    if _YARAL2_SQL_IN_RE.search(check_surface):
        violations.append(
            "Forbidden SQL inline tuple 'IN (' detected; use parenthesized OR "
            "clauses or a Chronicle reference list ('in %list_name')."
        )

    events_masked = sections_masked.get("events", "")
    if events_masked:
        bare_aliases = sorted({
            match.group(1).lower()
            for match in _YARAL2_BARE_ALIAS_RE.finditer(events_masked)
        })
        if bare_aliases:
            violations.append(
                "Bare shorthand UDM search alias(es) in 'events:' "
                f"({', '.join(bare_aliases)}); YARA-L 2.0 requires qualified "
                "$event.<udm.field> paths (for example, $e.principal.ip)."
            )

    return violations


# ---------------------------------------------------------------------------
# Entity-Kind-Aware Containment Safety Gate (RFC-1918 & Signed OS LOLBins)
# ---------------------------------------------------------------------------

SIGNED_OS_LOLBINS: frozenset[str] = frozenset({
    "rundll32.exe",
    "powershell.exe",
    "pwsh.exe",
    "svchost.exe",
    "cmd.exe",
    "mshta.exe",
    "regsvr32.exe",
    "certutil.exe",
    "wmic.exe",
    "msiexec.exe",
    "cscript.exe",
    "wscript.exe",
    "schtasks.exe",
    "bitsadmin.exe",
    "explorer.exe",
    "conhost.exe",
    "bash",
    "sh",
    "curl",
    "python3",
})

_RFC1918_AND_SPECIAL_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_ULA_AND_SPECIAL_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
)
_UNTRUSTED_CERT_STATUSES: frozenset[str] = frozenset({
    "UNSIGNED",
    "INVALID_CERTIFICATE",
    "REVOKED",
})
_HOST_OR_DOMAIN_KINDS: frozenset[str] = frozenset({
    "hostname",
    "host",
    "domain",
})
_BINARY_KINDS: frozenset[str] = frozenset({
    "file",
    "binary",
    "process",
    "path",
})
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_PATH_SPLIT_RE = re.compile(r"[/\\]+")


def _is_hex_hash(value: str) -> bool:
    """Returns True when `value` looks like an MD5, SHA-1, or SHA-256 hex hash."""
    return len(value) in (32, 40, 64) and all(ch in _HEX_CHARS for ch in value)


def _extract_basename(value: str) -> str:
    """Extracts lowercase file basename across POSIX `/` and Windows `\\` paths."""
    stripped = value.strip().rstrip("/\\")
    if not stripped:
        return ""
    parts = _PATH_SPLIT_RE.split(stripped)
    return parts[-1].lower() if parts else ""


def _non_containable_ip_reason(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    raw_label: str,
) -> str | None:
    """Returns a block reason if `addr` is private/internal/special, else None."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _non_containable_ip_reason(addr.ipv4_mapped, raw_label)
    if addr.is_loopback:
        return f"Loopback IP address cannot be blocked or isolated: {raw_label}"
    if addr.is_link_local:
        return (
            f"Link-local IP address cannot be blocked or isolated: {raw_label}"
        )
    if addr.is_multicast:
        return (
            f"Multicast IP address cannot be blocked or isolated: {raw_label}"
        )
    if addr.is_unspecified:
        return (
            f"Unspecified IP address cannot be blocked or isolated: {raw_label}"
        )
    if addr.is_reserved:
        return f"Reserved IP address cannot be blocked or isolated: {raw_label}"
    if isinstance(addr, ipaddress.IPv4Address):
        for net in _RFC1918_AND_SPECIAL_V4:
            if addr in net:
                return (
                    f"RFC-1918 or internal IPv4 address ({net}) cannot be "
                    f"blocked or isolated: {raw_label}"
                )
    else:
        for net in _ULA_AND_SPECIAL_V6:
            if addr in net:
                return (
                    f"Internal IPv6 address ({net}) cannot be blocked or "
                    f"isolated: {raw_label}"
                )
    return None


def is_non_containable_target(
    value: str,
    kind: str = "unknown",
    cert_status: str | None = None,
    is_signed_os_binary: bool = False,
) -> tuple[bool, str]:
    """Entity-kind-aware safety gate for automated or recommended containment.

    Blocks RFC-1918/loopback/link-local/multicast/unspecified/reserved IPs (and
    IPv6 equivalents), signed OS binary hashes (strictly when `kind == "hash"`
    or an unrecognized hex hash with `is_signed_os_binary` or
    `cert_status == "VALID_CERTIFICATE"`), and known `SIGNED_OS_LOLBINS`
    basenames unless `cert_status` is explicitly `"UNSIGNED"`,
    `"INVALID_CERTIFICATE"`, or `"REVOKED"`. Never blocks a `hostname` or
    `domain` merely because a signed OS LOLBin ran on that host.

    Args:
        value: Candidate IP, hash, binary path, hostname, domain, or target.
        kind: Entity kind (`ip`, `hash`, `hostname`, `domain`, `file`,
            `binary`, `process`, `path`, `url`, `user`, or `unknown`).
        cert_status: Optional code-signing certificate status.
        is_signed_os_binary: True when telemetry confirms the binary/hash is a
            signed operating-system binary.

    Returns:
        Tuple `(is_blocked, reason)` where `reason` is empty when allowed.
    """
    if not isinstance(value, str) or not value.strip():
        return True, "Containment target is empty or blank."

    cleaned = value.strip()
    norm_kind = (kind or "unknown").strip().lower()
    norm_cert = (cert_status or "").strip().upper()

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        ip_reason = _non_containable_ip_reason(ip_obj, cleaned)
        if ip_reason is not None:
            return True, ip_reason
        return False, ""
    except ValueError:
        pass

    try:
        if "/" in cleaned and not cleaned.lower().startswith(
            ("http://", "https://")
        ):
            net_obj = ipaddress.ip_network(cleaned, strict=False)
            net_reason = _non_containable_ip_reason(
                net_obj.network_address, cleaned
            )
            if net_reason is not None:
                return True, net_reason
    except ValueError:
        pass

    if norm_kind in _HOST_OR_DOMAIN_KINDS:
        return False, ""

    is_hash_entity = norm_kind == "hash" or (
        norm_kind == "unknown" and _is_hex_hash(cleaned)
    )
    if is_hash_entity:
        if norm_cert in _UNTRUSTED_CERT_STATUSES and not is_signed_os_binary:
            return False, ""
        if is_signed_os_binary or norm_cert == "VALID_CERTIFICATE":
            cert_note = norm_cert or "SIGNED_OS_BINARY"
            return (
                True,
                f"Signed OS binary hash (cert_status={cert_note}) cannot be "
                f"blocked or quarantined: {cleaned}",
            )
        return False, ""

    basename = _extract_basename(cleaned)
    if basename in SIGNED_OS_LOLBINS:
        if norm_cert in _UNTRUSTED_CERT_STATUSES:
            return False, ""
        cert_note = norm_cert or "UNSPECIFIED"
        return (
            True,
            f"Signed OS LOLBin ({basename}, cert_status={cert_note}) cannot be "
            f"blocked or quarantined: {cleaned}",
        )

    if norm_kind in _BINARY_KINDS and is_signed_os_binary:
        if norm_cert in _UNTRUSTED_CERT_STATUSES:
            return False, ""
        cert_note = norm_cert or "SIGNED_OS_BINARY"
        return (
            True,
            f"Signed OS binary ({cert_note}) cannot be blocked or quarantined: "
            f"{cleaned}",
        )

    return False, ""


def filter_containment_targets(
    candidates: Iterable[Any],
    signed_lolbin_hashes: Iterable[str] | None = None,
) -> tuple[list[str], list[dict[str, str]]]:
    """Splits containment candidates into `(allowed_targets, blocked_entries)`.

    Entity-kind aware: hostnames and domains remain allowed even when a signed
    OS LOLBin executed on that host, while RFC-1918/loopback/link-local/reserved
    IPs, `SIGNED_OS_LOLBINS` paths/basenames, and hashes present in
    `signed_lolbin_hashes` (or flagged signed) are blocked with reasons.

    Args:
        candidates: Iterable of target strings or mappings (`target`/`value`/
            `indicator`, optional `kind`/`entity_type`/`type`, `cert_status`,
            `is_signed_os_binary`).
        signed_lolbin_hashes: Optional set/iterable of hashes confirmed to
            belong to signed OS binaries.

    Returns:
        `(allowed_targets, blocked_entries)` deduplicated in first-seen order,
        where each blocked entry is `{"target": str, "reason": str}`.
    """
    lolbin_hash_lookup = {
        str(item).strip().lower()
        for item in (signed_lolbin_hashes or ())
        if item is not None and str(item).strip()
    }

    allowed_targets: list[str] = []
    blocked_entries: list[dict[str, str]] = []
    seen_allowed: set[str] = set()
    seen_blocked: set[str] = set()

    for entry in candidates or ():
        if isinstance(entry, Mapping):
            raw_target = (
                entry.get("target")
                or entry.get("value")
                or entry.get("indicator")
                or ""
            )
            target = str(raw_target).strip()
            raw_kind = (
                entry.get("kind")
                or entry.get("entity_type")
                or entry.get("type")
                or "unknown"
            )
            kind = str(raw_kind).strip().lower() or "unknown"
            cert_status = entry.get("cert_status")
            explicit_signed = bool(entry.get("is_signed_os_binary"))
        else:
            target = str(entry).strip() if entry is not None else ""
            kind = "unknown"
            cert_status = None
            explicit_signed = False

        if not target:
            continue

        in_signed_hashes = target.lower() in lolbin_hash_lookup
        effective_kind = kind
        is_signed_flag = explicit_signed

        if effective_kind not in _HOST_OR_DOMAIN_KINDS and in_signed_hashes:
            if effective_kind == "unknown":
                effective_kind = "hash"
            is_signed_flag = True

        blocked, reason = is_non_containable_target(
            target,
            kind=effective_kind,
            cert_status=cert_status,
            is_signed_os_binary=is_signed_flag,
        )

        if (
            not blocked
            and effective_kind not in _HOST_OR_DOMAIN_KINDS
            and any(ch.isspace() for ch in target)
        ):
            for raw_tok in target.split():
                tok = raw_tok.strip(",.;:()[]{}<>\"'")
                if not tok:
                    continue
                tok_lower = tok.lower()
                tok_in_hashes = tok_lower in lolbin_hash_lookup
                tok_kind = "hash" if tok_in_hashes else "unknown"
                tok_looks_checkable = (
                    tok_in_hashes
                    or "." in tok
                    or ":" in tok
                    or "/" in tok
                    or "\\" in tok
                    or tok_lower in SIGNED_OS_LOLBINS
                )
                if not tok_looks_checkable:
                    continue
                tok_blocked, tok_reason = is_non_containable_target(
                    tok,
                    kind=tok_kind,
                    cert_status=cert_status,
                    is_signed_os_binary=tok_in_hashes,
                )
                if tok_blocked:
                    blocked = True
                    reason = tok_reason
                    break

        if blocked:
            if target not in seen_blocked:
                seen_blocked.add(target)
                blocked_entries.append({"target": target, "reason": reason})
        else:
            if target not in seen_allowed:
                seen_allowed.add(target)
                allowed_targets.append(target)

    return allowed_targets, blocked_entries


# ---------------------------------------------------------------------------
# Strict JSON Schema Contracts
# ---------------------------------------------------------------------------

BLAME_CATEGORIES: tuple[str, ...] = (
    "TASK",
    "HARNESS",
    "SKILL_DRIFT",
    "TOOL_SCHEMA",
    "MODEL_CAPABILITY",
    "HEALTHY",
    "INCOMPLETE_NEEDS_REVIEW",
)

SKILL_AUDIT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Structured hygiene and progressive-disclosure audit verdict for a "
        "single ADK runbook SKILL.md file."
    ),
    "properties": {
        "skill_path": {
            "type": "string",
            "minLength": 1,
            "description": "Repository-relative path to the audited SKILL.md.",
        },
        "skill_name": {
            "type": "string",
            "minLength": 1,
            "description": "Skill name from YAML frontmatter or directory.",
        },
        "status": {
            "type": "string",
            "enum": [
                "PASS",
                "NEEDS_REVISION",
                "CRITICAL_DEFECT",
                "INCOMPLETE_NEEDS_REVIEW",
            ],
            "description": "Audit outcome status for this skill.",
        },
        "severity": {
            "type": "string",
            "enum": ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
            "description": "Highest defect severity observed.",
        },
        "violated_rules": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Violated hygiene rule IDs (such as RB-01..RB-07).",
        },
        "findings": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Concrete defect findings grounded in SKILL.md text.",
        },
        "recommended_edits": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Targeted edits to resolve each defect.",
        },
        "overlap_assessment": {
            "type": "string",
            "description": (
                "Routing collision assessment against overlapping sibling "
                "skills, or 'No overlap detected'."
            ),
        },
        "summary": {
            "type": "string",
            "minLength": 1,
            "description": "Concise single-paragraph audit summary.",
        },
    },
    "required": [
        "skill_path",
        "skill_name",
        "status",
        "severity",
        "violated_rules",
        "findings",
        "recommended_edits",
        "overlap_assessment",
        "summary",
    ],
    "additionalProperties": False,
}

EDITOR_SYNTHESIS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Cross-skill synthesis produced by the persistent Lead Runbook Auditor "
        "clustering systemic issues and emitting a ranked Markdown report."
    ),
    "properties": {
        "systemic_clusters": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "theme": {"type": "string", "minLength": 1},
                    "affected_skills": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "priority": {
                        "type": "string",
                        "enum": ["P0", "P1", "P2", "P3"],
                    },
                    "recommended_action": {"type": "string", "minLength": 1},
                },
                "required": [
                    "theme",
                    "affected_skills",
                    "priority",
                    "recommended_action",
                ],
                "additionalProperties": False,
            },
            "description": "Clustered cross-skill systemic defect themes.",
        },
        "priority_remediations": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Ranked remediation actions ordered by impact.",
        },
        "incomplete_skills": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Skills marked INCOMPLETE_NEEDS_REVIEW due to worker failures."
            ),
        },
        "report_markdown": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Ranked Markdown audit report accounting for every static "
                "violation, frontmatter overlap, and incomplete skill."
            ),
        },
        "executive_summary": {
            "type": "string",
            "minLength": 1,
            "description": "Concise executive summary of skill hygiene.",
        },
    },
    "required": [
        "systemic_clusters",
        "priority_remediations",
        "incomplete_skills",
        "report_markdown",
        "executive_summary",
    ],
    "additionalProperties": False,
}

EVAL_ATTRIBUTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Structured per-scenario failure attribution and compliance-gate "
        "assessment for ADK Runbooks evaluation datasets."
    ),
    "properties": {
        "scenario_id": {
            "type": "string",
            "minLength": 1,
            "description": "Unique scenario or regression test identifier.",
        },
        "workflow_name": {
            "type": "string",
            "description": "ADK workflow name targeted by this scenario.",
        },
        "blame": {
            "type": "string",
            "enum": list(BLAME_CATEGORIES),
            "description": "Primary root-cause attribution category.",
        },
        "incomplete": {
            "type": "boolean",
            "description": (
                "True when worker failed or timed out and requires manual "
                "follow-up."
            ),
        },
        "referenced_skill": {
            "type": "string",
            "description": "Referenced SKILL.md path or name (empty if none).",
        },
        "compliance_gaps": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Compliance gaps across load_skill, 72h -> 168h widening, "
                "LOLBin/RFC-1918 containment safety, and Chronicle SIEM "
                "YARA-L 2.0 vs. standard YARA distinction."
            ),
        },
        "proposed_containment": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "minLength": 1},
                    "kind": {
                        "type": "string",
                        "enum": [
                            "ip",
                            "hash",
                            "hostname",
                            "domain",
                            "file",
                            "url",
                            "user",
                            "unknown",
                        ],
                    },
                    "cert_status": {"type": "string"},
                },
                "required": ["target", "kind"],
                "additionalProperties": False,
            },
            "description": (
                "Candidate containment targets prior to deterministic Python "
                "filtering."
            ),
        },
        "signed_lolbin_hashes": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Hashes confirmed to belong to signed OS binaries / LOLBins."
            ),
        },
        "hosts_with_signed_lolbin_activity": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Hostnames where signed OS LOLBin execution was observed "
                "(kept eligible for host isolation when compromised)."
            ),
        },
        "evidence_files": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Repository file paths inspected as evidence.",
        },
        "root_cause": {
            "type": "string",
            "minLength": 1,
            "description": "Evidence-grounded root cause explanation.",
        },
        "remediation_action": {
            "type": "string",
            "minLength": 1,
            "description": "Concrete Two-Loop Flywheel remediation step.",
        },
    },
    "required": [
        "scenario_id",
        "workflow_name",
        "blame",
        "incomplete",
        "referenced_skill",
        "compliance_gaps",
        "proposed_containment",
        "signed_lolbin_hashes",
        "hosts_with_signed_lolbin_activity",
        "evidence_files",
        "root_cause",
        "remediation_action",
    ],
    "additionalProperties": False,
}

TDO_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Threat Detection Opportunity for a Chronicle SIEM YARA-L 2.0 UDM "
        "event correlation rule (distinct from standard YARA file signatures)."
    ),
    "properties": {
        "id": {
            "type": "string",
            "minLength": 1,
            "description": "Short unique TDO identifier (for example, TDO-1).",
        },
        "title": {
            "type": "string",
            "minLength": 1,
            "description": "Concise behavioral detection opportunity title.",
        },
        "udm_event_types": {
            "type": "array",
            "items": {"type": "string"},
            "minItems": 1,
            "description": (
                "Target Chronicle UDM metadata.event_type values such as "
                "PROCESS_LAUNCH or NETWORK_CONNECTION."
            ),
        },
        "detection_logic": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Explicit UDM field correlation logic for Chronicle SIEM "
                "YARA-L 2.0 (distinct from standard YARA binary signatures)."
            ),
        },
        "false_positive_exclusions": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Concrete benign or administrative exclusions.",
        },
    },
    "required": [
        "id",
        "title",
        "udm_event_types",
        "detection_logic",
        "false_positive_exclusions",
    ],
    "additionalProperties": False,
}

TDO_LIST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Extracted Chronicle SIEM YARA-L 2.0 Threat Detection Opportunities "
        "paired with explicitly excluded standard YARA file/byte signatures."
    ),
    "properties": {
        "tdos": {
            "type": "array",
            "items": TDO_ITEM_SCHEMA,
            "description": (
                "Behavioral Chronicle SIEM YARA-L 2.0 detection opportunities."
            ),
        },
        "out_of_scope_yara_signatures": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Static binary, hex, or file-payload patterns kept out of "
                "YARA-L 2.0 scope because they belong in standard YARA."
            ),
        },
        "summary": {
            "type": "string",
            "description": "Brief summary of extracted TDOs and exclusions.",
        },
    },
    "required": [
        "tdos",
        "out_of_scope_yara_signatures",
        "summary",
    ],
    "additionalProperties": False,
}

YARAL2_CANDIDATE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Candidate or repaired Chronicle SIEM YARA-L 2.0 UDM event detection "
        "rule (distinct from standard YARA binary file signatures)."
    ),
    "properties": {
        "tdo_id": {
            "type": "string",
            "minLength": 1,
            "description": "Identifier of the Threat Detection Opportunity.",
        },
        "rule_name": {
            "type": "string",
            "minLength": 1,
            "description": "YARA-L 2.0 rule identifier declared after 'rule'.",
        },
        "yaral2_rule": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Complete Chronicle SIEM YARA-L 2.0 rule text with meta, "
                "events, match/condition, and outcome blocks."
            ),
        },
        "validated": {
            "type": "boolean",
            "description": (
                "True only when structural validation succeeded with zero "
                "errors."
            ),
        },
        "validation_errors": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Structural or semantic diagnostics if invalid.",
        },
        "tuning_notes": {
            "type": "string",
            "description": "False-positive tuning and deployment guidance.",
        },
    },
    "required": [
        "tdo_id",
        "rule_name",
        "yaral2_rule",
        "validated",
        "validation_errors",
        "tuning_notes",
    ],
    "additionalProperties": False,
}

ARCHITECT_SIGNOFF_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Final persistent YARA-L 2.0 Architect sign-off across validated "
        "Chronicle SIEM rules and standard-YARA scope exclusions."
    ),
    "properties": {
        "approved": {
            "type": "boolean",
            "description": (
                "True when all extracted TDOs are covered by structurally "
                "valid YARA-L 2.0 rules and standard YARA items remain excluded."
            ),
        },
        "covered_tdo_ids": {
            "type": "array",
            "items": {"type": "string"},
            "description": "TDO identifiers verified as covered.",
        },
        "out_of_scope_confirmed": {
            "type": "boolean",
            "description": (
                "True when static file/byte standard YARA signatures were "
                "kept out of YARA-L 2.0 rules."
            ),
        },
        "issues": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Blocking architectural defects if approved is False.",
        },
        "summary": {
            "type": "string",
            "minLength": 1,
            "description": "Concise architectural review summary.",
        },
    },
    "required": [
        "approved",
        "covered_tdo_ids",
        "out_of_scope_confirmed",
        "issues",
        "summary",
    ],
    "additionalProperties": False,
}

__all__ = [
    "ARCHITECT_SIGNOFF_SCHEMA",
    "AdkWorkflowError",
    "BLAME_CATEGORIES",
    "EDITOR_SYNTHESIS_SCHEMA",
    "EVAL_ATTRIBUTION_SCHEMA",
    "SIGNED_OS_LOLBINS",
    "SKILL_AUDIT_SCHEMA",
    "TDO_ITEM_SCHEMA",
    "TDO_LIST_SCHEMA",
    "WorkflowError",
    "YARAL2_CANDIDATE_SCHEMA",
    "audit_skill_static",
    "capped_map",
    "compute_frontmatter_overlaps",
    "fault_tolerant_candidates",
    "filter_containment_targets",
    "is_non_containable_target",
    "validate_yaral2_structure",
]

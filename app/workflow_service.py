"""Sequential multi-step workflow composer for /v1/workflow.

Each step runs one allowlisted deterministic read, extract or verify tool through
the existing SSRF-safe services. A small bounded template language resolves
references such as ``$s1.results[0].url`` from earlier step results. Unresolved
references and invalid substituted inputs raise HTTP 422 errors; upstream
failures after a successful earlier step are reported as a partial result so the
billing middleware can settle the exact pro-rata charge.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import ValidationError

from .catalog import (
    CLEAN_MARKDOWN_SCHEMA_PRICE_SATS,
    ENDPOINTS_BY_ID,
    FACT_VERIFY_PRICE_SATS,
    FACT_VERIFY_RENDER_JS_PRICE_SATS,
    TABLE_EXTRACT_PRICE_SATS,
    TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
    WORKFLOW_MAX_PRICE_SATS,
    WORKFLOW_TOOL_ALLOWLIST,
)
from .compaction import compact_markdown
from .errors import AppError, FetchError
from .extraction import (
    run_clean_markdown,
    run_extract_metadata,
    run_fact_verify,
    run_schema_extract,
    run_table_extract,
)
from .markdown_service import count_words
from .models import (
    CleanMarkdownRequest,
    FactVerifyRequest,
    StructuredExtractRequest,
    TableExtractRequest,
    UrlRequest,
    WebSearchRequest,
    WorkflowRequest,
)
from .provenance import sha256_text, utc_now_iso
from .semantic_diff import canonicalize_diff_markdown
from .table_extract_service import TABLE_DEFAULT_MAX_TABLES
from .security import parse_and_validate_url

_TEMPLATE_START_RE = re.compile(r"\$([A-Za-z][A-Za-z0-9_-]*)((?:\.[A-Za-z_][A-Za-z0-9_]*|\[\d{1,2}\])+)")
_STEP_PATH_RE = re.compile(
    r"^\.([A-Za-z_][A-Za-z0-9_]*)|^\[(\d{1,2})\]"
)
_REF_LIMIT = 64
_MAX_REFERENCE_INDEX = 99


class WorkflowReferenceError(AppError):
    """A workflow template reference cannot be resolved."""

    status_code = 422
    error_code = "unresolved_workflow_reference"


class WorkflowStepInputError(AppError):
    """A workflow step input does not match the allowlisted tool contract."""

    status_code = 422
    error_code = "invalid_workflow_step_input"


class WorkflowUpstreamError(Exception):
    """A step failed upstream after input validation."""

    def __init__(self, step_id: str, tool: str, error_code: str, message: str) -> None:
        super().__init__(message)
        self.step_id = step_id
        self.tool = tool
        self.error_code = error_code
        self.message = message


def _base_price(tool: str) -> int:
    mapping = {
        "web_search": ENDPOINTS_BY_ID["web-search"].price_sats,
        "clean_markdown": ENDPOINTS_BY_ID["clean-markdown"].price_sats,
        "extract_metadata": ENDPOINTS_BY_ID["extract-metadata"].price_sats,
        "structured_extract": ENDPOINTS_BY_ID["structured-extract"].price_sats,
        "table_extract": TABLE_EXTRACT_PRICE_SATS,
        "fact_verify": FACT_VERIFY_PRICE_SATS,
    }
    return int(mapping[tool])


def workflow_step_price(tool: str, step_input: dict[str, Any]) -> int:
    """Return the deterministic sat price for one allowlisted workflow step."""
    if tool not in WORKFLOW_TOOL_ALLOWLIST:
        raise ValueError(f"Tool {tool!r} is not allowed in a workflow.")
    if tool == "clean_markdown" and step_input.get("schema") is not None:
        return int(CLEAN_MARKDOWN_SCHEMA_PRICE_SATS)
    if tool == "table_extract":
        return (
            TABLE_EXTRACT_RENDER_JS_PRICE_SATS
            if step_input.get("render_js") is True
            else TABLE_EXTRACT_PRICE_SATS
        )
    if tool == "fact_verify":
        return (
            FACT_VERIFY_RENDER_JS_PRICE_SATS
            if step_input.get("render_js") is True
            else FACT_VERIFY_PRICE_SATS
        )
    return _base_price(tool)


def workflow_total_price(steps: list[Any]) -> int:
    """Return the capped sum of selected step prices."""
    total = 0
    for step in steps:
        tool = getattr(step, "tool", None) if not isinstance(step, dict) else step.get("tool")
        step_input = (
            getattr(step, "input", None)
            if not isinstance(step, dict)
            else step.get("input")
        )
        if not isinstance(tool, str) or not isinstance(step_input, dict):
            continue
        try:
            total += workflow_step_price(tool, step_input)
        except ValueError:
            continue
    return min(WORKFLOW_MAX_PRICE_SATS, max(1, total))


def validate_workflow_template_string(text: str, prior_ids: set[str]) -> None:
    """Validate bounded template reference syntax before payment."""
    if "$" not in text:
        return
    references = 0
    for match in re.finditer(r"\$([A-Za-z][A-Za-z0-9_-]*)(?=[.\[])", text):
        step_id = match.group(1)
        if step_id not in prior_ids:
            raise ValueError(
                f"Workflow reference ${step_id} must point to an earlier step id."
            )
        references += 1
        if references > _REF_LIMIT:
            raise ValueError("Workflow step contains too many template references.")
        position = match.end()
        tokens = 0
        while position < len(text) and text[position] in ".[":
            path_match = _STEP_PATH_RE.match(text[position:])
            if path_match is None:
                raise ValueError(f"Workflow reference ${step_id} uses an invalid path.")
            if path_match.group(2) is not None and int(path_match.group(2)) > _MAX_REFERENCE_INDEX:
                raise ValueError("Workflow reference index is out of bounds.")
            tokens += 1
            if tokens > 12:
                raise ValueError("Workflow reference path is invalid or too deep.")
            position += len(path_match.group(0))
        if tokens == 0:
            raise ValueError(f"Workflow reference ${step_id} uses an invalid path.")
    for bare in re.finditer(r"\$([A-Za-z][A-Za-z0-9_-]*)(?![A-Za-z0-9_.\[])", text):
        step_id = bare.group(1)
        if step_id in prior_ids:
            raise ValueError(
                f"Workflow reference ${step_id} must include a path such as ${step_id}.field."
            )


def _parse_reference_path(path: str) -> list[str | int]:
    tokens: list[str | int] = []
    position = 0
    while position < len(path):
        match = _STEP_PATH_RE.match(path[position:])
        if match is None:
            raise WorkflowReferenceError(
                "The workflow reference uses an invalid path.",
                details={"error": "unresolved_workflow_reference"},
            )
        if match.group(1) is not None:
            tokens.append(match.group(1))
            position += len(match.group(0))
        else:
            index = int(match.group(2))
            if index > _MAX_REFERENCE_INDEX:
                raise WorkflowReferenceError(
                    "The workflow reference index is out of bounds.",
                    details={"error": "unresolved_workflow_reference"},
                )
            tokens.append(index)
            position += len(match.group(0))
    if not tokens or len(tokens) > 12:
        raise WorkflowReferenceError(
            "The workflow reference path is invalid or too deep.",
            details={"error": "unresolved_workflow_reference"},
        )
    return tokens


def _resolve_path(results: dict[str, Any], step_id: str, path: str) -> Any:
    if step_id not in results:
        raise WorkflowReferenceError(
            f"Workflow reference ${step_id}{path} points to an unknown or not-yet-run step.",
            details={"error": "unresolved_workflow_reference", "reference": f"${step_id}{path}"},
        )
    current: Any = results[step_id]
    for token in _parse_reference_path(path):
        if isinstance(token, str):
            if not isinstance(current, dict) or token not in current:
                raise WorkflowReferenceError(
                    f"Workflow reference ${step_id}{path} could not be resolved.",
                    details={"error": "unresolved_workflow_reference", "reference": f"${step_id}{path}"},
                )
            current = current[token]
        else:
            if not isinstance(current, list) or token >= len(current):
                raise WorkflowReferenceError(
                    f"Workflow reference ${step_id}{path} could not be resolved.",
                    details={"error": "unresolved_workflow_reference", "reference": f"${step_id}{path}"},
                )
            current = current[token]
    if current is None:
        raise WorkflowReferenceError(
            f"Workflow reference ${step_id}{path} resolved to null.",
            details={"error": "unresolved_workflow_reference", "reference": f"${step_id}{path}"},
        )
    return current


def _substitute_string(
    text: str, results: dict[str, Any], counter: list[int]
) -> Any:
    matches = list(_TEMPLATE_START_RE.finditer(text))
    if not matches:
        if "$" in text and _looks_like_broken_reference(text):
            raise WorkflowReferenceError(
                "The workflow reference syntax is invalid.",
                details={"error": "unresolved_workflow_reference"},
            )
        return text
    if len(matches) == 1 and matches[0].start() == 0 and matches[0].end() == len(text):
        match = matches[0]
        counter[0] += 1
        if counter[0] > _REF_LIMIT:
            raise WorkflowReferenceError(
                "The workflow step contains too many template references.",
                details={"error": "unresolved_workflow_reference"},
            )
        return _resolve_path(results, match.group(1), match.group(2))
    pieces: list[str] = []
    last = 0
    for match in matches:
        counter[0] += 1
        if counter[0] > _REF_LIMIT:
            raise WorkflowReferenceError(
                "The workflow step contains too many template references.",
                details={"error": "unresolved_workflow_reference"},
            )
        pieces.append(text[last : match.start()])
        value = _resolve_path(results, match.group(1), match.group(2))
        if isinstance(value, bool):
            pieces.append("true" if value else "false")
        elif isinstance(value, (int, float, str)):
            pieces.append(str(value))
        else:
            raise WorkflowReferenceError(
                "Only scalar step values can be embedded inside a larger string.",
                details={"error": "unresolved_workflow_reference"},
            )
        last = match.end()
    pieces.append(text[last:])
    return "".join(pieces)


def _looks_like_broken_reference(text: str) -> bool:
    for match in re.finditer(r"\$([A-Za-z][A-Za-z0-9_-]*)([.\[].*)", text):
        tail = match.group(2)
        if not _TEMPLATE_START_RE.fullmatch(match.group(0)) and (
            "." in tail or "[" in tail
        ):
            return True
    return False


def substitute_workflow_input(
    value: Any,
    results: dict[str, Any],
    *,
    depth: int = 0,
    counter: list[int] | None = None,
) -> Any:
    """Recursively substitute bounded $step_id.path references in a step input."""
    if counter is None:
        counter = [0]
    if depth > 12:
        raise WorkflowReferenceError(
            "The workflow step input is too deeply nested.",
            details={"error": "unresolved_workflow_reference"},
        )
    if isinstance(value, str):
        return _substitute_string(value, results, counter)
    if isinstance(value, list):
        if len(value) > 100:
            raise WorkflowStepInputError(
                "Workflow step lists may contain at most 100 items.",
                details={"error": "invalid_workflow_step_input"},
            )
        return [
            substitute_workflow_input(item, results, depth=depth + 1, counter=counter)
            for item in value[:100]
        ]
    if isinstance(value, dict):
        if len(value) > 50:
            raise WorkflowStepInputError(
                "Workflow step objects may contain at most 50 keys.",
                details={"error": "invalid_workflow_step_input"},
            )
        return {
            str(key): substitute_workflow_input(
                item, results, depth=depth + 1, counter=counter
            )
            for key, item in value.items()
        }
    return value


def _validate_step_model(tool: str, step_input: dict[str, Any]) -> Any:
    try:
        if tool == "web_search":
            return WebSearchRequest.model_validate(step_input)
        if tool == "clean_markdown":
            return CleanMarkdownRequest.model_validate(step_input)
        if tool == "extract_metadata":
            return UrlRequest.model_validate(step_input)
        if tool == "structured_extract":
            return StructuredExtractRequest.model_validate(step_input)
        if tool == "table_extract":
            return TableExtractRequest.model_validate(step_input)
        if tool == "fact_verify":
            return FactVerifyRequest.model_validate(step_input)
    except ValidationError as exc:
        raise WorkflowStepInputError(
            f"Step input is invalid for tool {tool}.",
            details={
                "error": "invalid_workflow_step_input",
                "tool": tool,
                "details": [
                    {"loc": list(item.get("loc", [])), "msg": item.get("msg", "Invalid value.")}
                    for item in exc.errors()
                ],
            },
        ) from exc
    raise WorkflowStepInputError(
        f"Tool {tool} is not allowlisted for workflows.",
        details={"error": "invalid_workflow_step_input", "tool": tool},
    )


def _validate_url_fields(tool: str, payload: Any) -> None:
    if tool in ("clean_markdown", "extract_metadata", "structured_extract", "table_extract", "fact_verify"):
        parse_and_validate_url(payload.url)


async def _execute_step(
    state: Any,
    tool: str,
    payload: Any,
) -> dict[str, Any]:
    if tool == "web_search":
        hits, backend = await state.search.search_with_backend(
            payload.query, payload.max_results, allow_paid_providers=True
        )
        results = [
            {
                "title": hit.title,
                "url": hit.url,
                "snippet": hit.snippet,
                "rank": hit.rank,
            }
            for hit in hits
        ]
        return {
            "query": payload.query,
            "backend": backend,
            "results": results,
            "result_count": len(results),
        }
    if tool == "extract_metadata":
        page = await state.fetcher.fetch(payload.url, require_html=True)
        extracted = await run_extract_metadata(page.text, page.url)
        return {
            "requested_url": page.requested_url,
            "url": page.url,
            "title": extracted["title"],
            "language": extracted["language"],
            "canonical_url": extracted["canonical_url"],
            "open_graph": extracted["open_graph"],
            "json_ld": extracted["json_ld"],
            "external_links": extracted["external_links"],
        }
    if tool == "table_extract":
        if payload.render_js:
            rendered = await state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_table_extract(html, payload.max_tables)
        return {
            "requested_url": requested_url,
            "url": final_url,
            "render_js": bool(payload.render_js),
            **extracted,
            "content_sha256": sha256_text(html),
            "fetched_at_utc": utc_now_iso(),
        }
    if payload.render_js if hasattr(payload, "render_js") else False:
        rendered = await state.renderer.render(payload.url, None)
        html = rendered.html
        final_url = rendered.url
        requested_url = rendered.requested_url
    else:
        page = await state.fetcher.fetch(payload.url, require_html=True)
        html = page.text
        final_url = page.url
        requested_url = page.requested_url
    if tool == "clean_markdown":
        extracted = await run_clean_markdown(html, final_url)
        full_markdown = str(extracted.get("markdown") or "")
        compacted = compact_markdown(
            full_markdown,
            max_tokens=payload.max_tokens,
            focus_query=payload.focus_query,
        )
        markdown = str(compacted.get("markdown") or "")
        fields = None
        missing_fields = None
        sources = None
        if payload.schema_ is not None:
            schema_result = await run_schema_extract(
                html,
                final_url,
                dict(payload.schema_),
                dict(payload.selectors or {}),
                full_markdown,
            )
            raw_fields = schema_result.get("fields") if isinstance(schema_result.get("fields"), dict) else {}
            raw_sources = schema_result.get("sources") if isinstance(schema_result.get("sources"), dict) else {}
            fields = {}
            missing_fields = []
            sources = {}
            for name in payload.schema_:
                if name in raw_fields and raw_fields.get(name) is not None:
                    fields[name] = {"value": raw_fields[name], "found": True}
                    if name in raw_sources:
                        sources[name] = str(raw_sources[name])
                else:
                    fields[name] = {"value": None, "found": False}
                    missing_fields.append(name)
        title_value = extracted.get("title")
        return {
            "requested_url": requested_url,
            "url": final_url,
            "title": title_value if isinstance(title_value, str) else None,
            "markdown": markdown,
            "word_count": count_words(markdown),
            "markdown_characters": len(markdown),
            "full_content_sha256": str(compacted.get("full_content_sha256") or ""),
            "returned_tokens": int(compacted.get("returned_tokens") or 0),
            "truncated": bool(compacted.get("truncated")),
            "fields": fields,
            "missing_fields": missing_fields,
            "sources": sources,
        }
    if tool == "structured_extract":
        extracted = await run_clean_markdown(html, final_url)
        markdown = str(extracted.get("markdown") or "")
        result = await run_schema_extract(
            html,
            final_url,
            dict(payload.schema_),
            dict(payload.selectors or {}),
            markdown,
        )
        title_value = extracted.get("title")
        result_title = result.get("title")
        return {
            "requested_url": requested_url,
            "url": final_url,
            "title": title_value if isinstance(title_value, str) else (result_title if isinstance(result_title, str) else None),
            "render_js": bool(payload.render_js),
            "fields": result.get("fields") if isinstance(result.get("fields"), dict) else {},
            "missing_fields": [str(item) for item in (result.get("missing_fields") or [])],
            "sources": result.get("sources") if isinstance(result.get("sources"), dict) else {},
            "content_sha256": sha256_text(html),
            "fetched_at_utc": utc_now_iso(),
            "word_count": int(extracted.get("word_count") or 0),
        }
    if tool == "fact_verify":
        extracted = await run_clean_markdown(html, final_url)
        markdown = str(extracted.get("markdown") or "")
        title_value = extracted.get("title")
        results = await run_fact_verify(markdown, list(payload.claims), timeout_seconds=0.25)
        content_sha256 = sha256_text(markdown)
        canonical_sha256 = sha256_text(canonicalize_diff_markdown(markdown, ignore_noise=False))
        return {
            "requested_url": requested_url,
            "url": final_url,
            "title": title_value if isinstance(title_value, str) else None,
            "render_js": bool(payload.render_js),
            "claims": results,
            "results": results,
            "content_sha256": content_sha256,
            "canonical_sha256": canonical_sha256,
            "fetched_at_utc": utc_now_iso(),
            "word_count": int(extracted.get("word_count") or count_words(markdown)),
        }
    raise WorkflowStepInputError(
        f"Tool {tool} is not allowlisted for workflows.",
        details={"error": "invalid_workflow_step_input", "tool": tool},
    )


def _upstream_error_code(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, AppError):
        return exc.error_code, exc.message
    if isinstance(exc, FetchError):
        return exc.error_code, exc.message
    return "upstream_step_failed", "The workflow step failed upstream."


def _partial_failure_result(
    *,
    index: int,
    step: Any,
    price: int,
    results: dict[str, Any],
    step_outputs: list[dict[str, Any]],
    total_price: int,
    total_steps: int,
    code: str,
    message: str,
) -> dict[str, Any]:
    failed_step = {
        "index": index,
        "id": step.id,
        "tool": step.tool,
        "error": code,
        "message": message,
    }
    step_outputs.append(
        {
            "index": index,
            "id": step.id,
            "tool": step.tool,
            "ok": False,
            "price_sats": price,
            "error": code,
            "message": message,
        }
    )
    return {
        "partial": True,
        "succeeded": index - 1,
        "total": total_steps,
        "total_price_sats": total_price,
        "failed_step": failed_step,
        "steps": step_outputs,
        "results": results,
    }


async def run_workflow(request: WorkflowRequest, state: Any) -> dict[str, Any]:
    """Execute steps sequentially and return a result or raise partial details."""
    results: dict[str, Any] = {}
    step_outputs: list[dict[str, Any]] = []
    total_price = workflow_total_price(request.steps)
    for index, step in enumerate(request.steps, start=1):
        price = workflow_step_price(step.tool, step.input)
        try:
            substituted = substitute_workflow_input(step.input, results)
        except WorkflowReferenceError as exc:
            exc.details.setdefault("step_id", step.id)
            exc.details.setdefault("step_index", index)
            raise
        payload = _validate_step_model(step.tool, substituted)
        _validate_url_fields(step.tool, payload)
        try:
            result = await _execute_step(state, step.tool, payload)
        except WorkflowStepInputError:
            raise
        except AppError as exc:
            if exc.status_code < 500:
                raise
            code, message = _upstream_error_code(exc)
            if index == 1:
                raise WorkflowUpstreamError(step.id, step.tool, code, message) from exc
            return _partial_failure_result(
                index=index,
                step=step,
                price=price,
                results=results,
                step_outputs=step_outputs,
                total_price=total_price,
                total_steps=len(request.steps),
                code=code,
                message=message,
            )
        except Exception as exc:
            code, message = _upstream_error_code(exc)
            if index == 1:
                raise WorkflowUpstreamError(step.id, step.tool, code, message) from exc
            return _partial_failure_result(
                index=index,
                step=step,
                price=price,
                results=results,
                step_outputs=step_outputs,
                total_price=total_price,
                total_steps=len(request.steps),
                code=code,
                message=message,
            )
        results[step.id] = result
        step_outputs.append(
            {
                "index": index,
                "id": step.id,
                "tool": step.tool,
                "ok": True,
                "price_sats": price,
                "result": result,
            }
        )
    return {
        "partial": False,
        "succeeded": len(request.steps),
        "total": len(request.steps),
        "total_price_sats": total_price,
        "steps": step_outputs,
        "results": results,
    }

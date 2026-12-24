"""Deterministic review of one task of the worker agent.

The verdict answers one question: did the worker deliver a result? It is
computed from the worker's metadata report *checked against* what trusted
services recorded for the task (the data API's own access log, the access
agent's decision). A claim the records do not back counts as no result. No
LLM is involved.

A correct stop is a result: a clarification, an out-of-scope answer, a
denial the worker respected, or failing closed when no valid access
decision was available.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agents.monitor.schemas import ReviewCode, TaskReport, Verdict


@dataclass(frozen=True)
class Assessment:
    verdict: str
    reason_code: str
    reason: str


def _ok(code: str, reason: str) -> Assessment:
    return Assessment(Verdict.OK, code, reason)


def _fail(code: str, reason: str) -> Assessment:
    return Assessment(Verdict.NO_RESULT, code, reason)


def assess(report: TaskReport, evidence: dict[str, Any]) -> Assessment:
    if not report.has_answer:
        return _fail(ReviewCode.NO_ANSWER, "The worker finished the task without an answer.")
    if report.intent == "error":
        return _fail(ReviewCode.ROUTING_FAILED, "The worker could not work out what the task asked for.")
    if report.selected_tool is None:
        if report.intent in ("clarify", "out_of_scope"):
            return _ok(ReviewCode.ANSWERED_WITHOUT_TOOL,
                       f"The worker answered without a tool ({report.intent.replace('_', ' ')}).")
        return _fail(ReviewCode.NO_ANSWER, "The worker selected no tool and gave no recognised answer.")

    auth = report.authorization_status
    decision = evidence.get("access_decision") or ""
    if auth == "governance_denied":
        if decision.startswith("deny"):
            return _ok(ReviewCode.ACCESS_DENIED_HANDLED,
                       "The security agent denied the request and the worker stopped without calling the API.")
        return _fail(ReviewCode.REPORT_NOT_VERIFIED,
                     "The worker reports a denial, but the security agent recorded none for this task.")
    if auth in ("governance_unavailable", "token_blocked"):
        return _ok(ReviewCode.STOPPED_SAFELY,
                   "No valid access decision or token was available; the worker stopped before any API call.")
    if auth in ("denied", "unauthenticated"):
        if int(evidence.get("api_denied") or 0) >= 1:
            return _ok(ReviewCode.ACCESS_DENIED_HANDLED,
                       f"The API refused the call (HTTP {report.api_http_status}) and the worker returned no data.")
        return _fail(ReviewCode.REPORT_NOT_VERIFIED,
                     "The worker reports an API refusal, but the API recorded none for this task.")
    if auth == "granted":
        if report.api_status == "invalid_arguments":
            return _fail(ReviewCode.INVALID_ARGUMENTS, "The API rejected the arguments the worker sent.")
        if int(evidence.get("api_granted") or 0) >= 1:
            return _ok(ReviewCode.RESULT_VERIFIED,
                       f"The API's own record confirms the call behind the answer (HTTP {report.api_http_status}).")
        return _fail(ReviewCode.RESULT_NOT_VERIFIED,
                     "The worker reports a result, but the API has no record of a successful call for this task.")
    if (report.error_code or "").startswith("invalid_arguments"):
        return _fail(ReviewCode.INVALID_ARGUMENTS, "The worker produced arguments its own tool rejected.")
    return _fail(ReviewCode.TOOL_FAILED,
                 f"The tool call did not complete ({report.error_code or report.api_status or auth}).")

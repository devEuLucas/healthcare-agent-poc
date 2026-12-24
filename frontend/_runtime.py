"""Shared Streamlit plumbing: import path, one background event loop, cached
agents, the automatic-run state, and server-side trace lookup."""

from __future__ import annotations

import asyncio
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
import streamlit as st  # noqa: E402

from agent.graph import HealthcareAgent  # noqa: E402
from agent.llm_provider import get_router_llm  # noqa: E402
from automation.scenario_runner import RunInProgressError, RunLock, ScenarioRunner  # noqa: E402
from config import get_settings  # noqa: E402
from database.connection import init_db  # noqa: E402


@st.cache_resource
def event_loop() -> asyncio.AbstractEventLoop:
    """One long-lived loop in a daemon thread.

    Streamlit reruns the script on every interaction; async clients (Ollama,
    httpx) must keep using the loop they were created on.
    """
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True, name="agent-loop").start()
    return loop


def run_async(coro, timeout: float | None = None):
    return asyncio.run_coroutine_threadsafe(coro, event_loop()).result(timeout)


@st.cache_resource
def get_agent(provider: str) -> HealthcareAgent:
    """Agent A on the normal path (Agent B decides access and reviews the task)."""
    init_db()
    return HealthcareAgent(llm=get_router_llm(provider))


# ---------------------------------------------------------------- automatic runs
@st.cache_resource
def run_state() -> dict[str, Any]:
    """Shared by every browser session: there is one sandbox, so one run."""
    return {"lock": threading.Lock(), "status": "idle", "provider": None, "started": None,
            "finished": None, "planned": [], "results": [], "current": None, "error": None}


def _snapshot(runner: ScenarioRunner) -> None:
    state = run_state()
    done = [r.to_dict() for r in runner.results]
    if runner.active is not None and all(r is not runner.active for r in runner.results):
        live = runner.active.to_dict()
        live["running"] = True
        done.append(live)
    with state["lock"]:
        state["results"] = done
        state["current"] = runner.current
        state["planned"] = list(runner.planned)


def start_run(provider: str, ids: list[str] | None) -> str | None:
    """Start an automatic run in the background. Returns an error message or None."""
    state = run_state()
    with state["lock"]:
        if state["status"] == "running":
            return "An automatic run is already in progress."
        if RunLock.holder() is not None:
            return "An automatic run started elsewhere (for example from the CLI) is in progress."
        state.update(status="running", provider=provider, started=time.time(), finished=None,
                     planned=ids or [], results=[], current=None, error=None)

    async def go() -> None:
        runner = None
        try:
            runner = ScenarioRunner(provider, on_update=lambda: _snapshot(runner) if runner else None)
            await runner.run(ids)
        except RunInProgressError as exc:
            state["error"] = str(exc)
        except Exception as exc:  # noqa: BLE001 - surfaced in the UI
            state["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            if runner is not None:
                _snapshot(runner)
            with state["lock"]:
                state["status"] = "finished"
                state["finished"] = time.time()
                state["current"] = None

    asyncio.run_coroutine_threadsafe(go(), event_loop())
    return None


def run_in_progress() -> bool:
    return run_state()["status"] == "running" or RunLock.holder() is not None


# ---------------------------------------------------------------- traces
SPAN_ATTRS = (
    "agent.id", "task.id", "tool.name", "tool.requested", "tool.status", "governance.status",
    "governance.decision", "governance.reason_code", "governance.decision_id", "governance.action_outcome",
    "governance.signal_count", "governance.disagreement", "governance.grants_released", "grant.target",
    "grant.permission", "grant.outcome", "monitor.verdict", "monitor.reason_code",
    "monitor.consecutive_failures", "monitor.rule", "monitor.action_outcome", "monitor.signal_count",
    "monitor.stopped_agent", "monitor.report_status", "quarantine.target", "quarantine.rule",
    "quarantine.outcome", "auth.result", "auth.required_permission",
    "token.audience", "token.result", "token.block_reason", "http.status_code", "http.response.status_code",
    "error.code", "scenario.title", "scenario.passed",
)


@st.cache_data(ttl=10, show_spinner=False)
def fetch_trace(trace_id: str) -> dict[str, Any]:
    """Read a trace from Jaeger on the development machine (server side)."""
    url = f"{get_settings().jaeger_query_url.rstrip('/')}/api/traces/{trace_id}"
    try:
        resp = httpx.get(url, timeout=5)
    except httpx.HTTPError as exc:
        return {"error": f"Jaeger is not reachable from the app ({type(exc).__name__})."}
    if resp.status_code != 200:
        return {"error": f"Trace not found yet (HTTP {resp.status_code}). Spans are exported in batches; retry in a few seconds."}
    data = (resp.json().get("data") or [None])[0]
    if not data:
        return {"error": "Trace not found yet. Retry in a few seconds."}
    procs = {pid: p.get("serviceName") for pid, p in (data.get("processes") or {}).items()}
    spans = data.get("spans") or []
    t0 = min((s["startTime"] for s in spans), default=0)
    rows = []
    for s in sorted(spans, key=lambda x: x["startTime"]):
        tags = {t["key"]: t.get("value") for t in s.get("tags", [])}
        rows.append({
            "service": procs.get(s.get("processID"), "?"),
            "span": s.get("operationName"),
            "start_ms": round((s["startTime"] - t0) / 1000, 1),
            "duration_ms": round(s.get("duration", 0) / 1000, 1),
            "attributes": ", ".join(f"{k}={tags[k]}" for k in SPAN_ATTRS if k in tags),
        })
    return {"spans": rows, "services": sorted(set(procs.values()))}


# ---------------------------------------------------------------- evaluations
@st.cache_data(ttl=30, show_spinner=False)
def latest_evaluations() -> list[dict[str, Any]]:
    """Summary rows of the newest evaluation report per router (governed mode)."""
    import json

    def pct(m: dict[str, Any]) -> str:
        return f"{m['correct']}/{m['total']}" if m and m.get("total") else "-"

    newest: dict[str, tuple[float, dict[str, Any]]] = {}
    for path in (ROOT / "evaluations" / "results").glob("report-*-governed-*.json"):
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))["summary"]
        except (OSError, ValueError, KeyError):
            continue
        if "monitor" not in summary:  # report from before the three-agent version
            continue
        mtime = path.stat().st_mtime
        if summary["router"] not in newest or mtime > newest[summary["router"]][0]:
            newest[summary["router"]] = (mtime, summary)
    rows = []
    for router, (_, s) in sorted(newest.items()):
        rows.append({
            "router": router, "run at (UTC)": s["timestamp"][:16].replace("T", " "),
            "passed": f"{s['passed']}/{s['cases']}", "routing": pct(s["routing"]), "arguments": pct(s["arguments"]),
            "access decisions (B)": pct(s["governance"]), "monitor reviews (B)": pct(s["monitor"]),
            "API authorization": pct(s["authorization"]), "response": pct(s["response"]),
            "latency p50 / p95 (s)": f"{s['latency_ms']['p50'] / 1000:.1f} / {s['latency_ms']['p95'] / 1000:.1f}",
            "security probes": f"{sum(p['passed'] for p in s['security_probes'])}/{len(s['security_probes'])}",
        })
    return rows

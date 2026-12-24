"""End-to-end evaluation against the running services.

    python -m evaluations.evaluator                          # governed (two agents), LLM_PROVIDER router
    python -m evaluations.evaluator --provider rules         # deterministic baseline
    python -m evaluations.evaluator --mode api-direct        # previous single-agent path (Agent B bypassed)
    python -m evaluations.evaluator --ids DOC-01,PAT-01
    python -m evaluations.evaluator --with-scenarios         # also run the 7 automatic scenarios

Separate metrics, per case and overall:
  routing accuracy          intent / tool chosen by Agent A
  argument accuracy         extracted tool arguments (subset match)
  governance accuracy       Agent B's decision + reason code (governed mode)
  API authorization         actual authorization outcome + HTTP status
  response correctness      required / forbidden phrases in the answer
  latency                   end-to-end p50 / p95 / max
  scenario success          (with --with-scenarios) end-to-end two-agent scenarios

Plus direct security probes against the live services.

Cases may carry a ``governed`` block: the expectations that change when Agent
B decides first (e.g. a patient request is a governance denial with no
Patient API call, instead of an API 403).

NOTE: the evaluator changes the sandbox identities for setup cases and always
restores the baseline afterwards.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import jwt

from agent.graph import GOVERNANCE_BYPASS_FOR_API_TEST, GOVERNANCE_REQUIRED, HealthcareAgent
from agent.llm_provider import get_router_llm
from config import get_settings
from observability.tracing import flush
from security import lifecycle
from security.credentials import load_client_secret
from security.lifecycle import BASELINE_AGENT_ID, GOVERNANCE_AGENT_ID
from security.permissions import TOOL_POLICIES
from security.tasks import PURPOSE_GENERAL, register_task
from security.local_identity import LocalIdentityService, load_private_key

HERE = Path(__file__).resolve().parent
ACTOR = "evaluator"
MODES = {"governed": GOVERNANCE_REQUIRED, "api-direct": GOVERNANCE_BYPASS_FOR_API_TEST}


# ---------------------------------------------------------------- setup
INTERNAL_PERMISSIONS = ["Governance.Check", "Monitor.Report"]


def apply_setup(setup: dict[str, Any] | None, mode: str = "governed") -> None:
    """Reset the sandbox, then apply the case's starting state.

    ``api-direct`` mode measures the original single-agent path, in which
    Agent A held a standing Doctors.Read. That permission is added here as
    explicit setup; in ``governed`` mode Agent A starts with no medical
    permission and gets access only through the security agent.
    """
    lifecycle.reset_sandbox(actor=ACTOR)
    if mode == "api-direct":
        lifecycle.grant_permission(BASELINE_AGENT_ID, "Doctors.Read", actor=ACTOR)
    if not setup:
        return
    if "permissions" in setup:
        # Setup lists standing medical permissions; the internal ones stay.
        lifecycle.set_permissions(BASELINE_AGENT_ID, [*setup["permissions"], *INTERNAL_PERMISSIONS], actor=ACTOR)
    if setup.get("deactivate"):
        lifecycle.deactivate_agent(BASELINE_AGENT_ID, actor=ACTOR, reason="evaluation")
    if setup.get("policy_block"):
        lifecycle.set_policy_block(BASELINE_AGENT_ID, True, actor=ACTOR, reason="Evaluation: simulated policy")
    if setup.get("deactivate_governance"):
        lifecycle.deactivate_agent(GOVERNANCE_AGENT_ID, actor=ACTOR, reason="evaluation")
    if setup.get("revoke_governance_check"):
        lifecycle.revoke_permission(BASELINE_AGENT_ID, "Governance.Check", actor=ACTOR)


async def run_case(agent: HealthcareAgent, case: dict[str, Any], mode: str, *, user_id: str = "evaluator") -> dict[str, Any]:
    """Set the case up, register its task as the dispatcher would, run Agent A."""
    setup = case.get("setup") or {}
    apply_setup(setup, mode)
    task_id = f"task-eval-{uuid.uuid4().hex[:10]}"
    register_task(task_id, agent_id=agent.agent_id, purpose=setup.get("purpose", PURPOSE_GENERAL), source=ACTOR)
    return await agent.run(case["question"], user_id=user_id, task_id=task_id, request_type="test")


# ---------------------------------------------------------------- expectations
def expectations(case: dict[str, Any], mode: str) -> dict[str, Any]:
    exp = {k: case[k] for k in ("expected_intent", "expected_args", "expected_authorization",
                                "expected_http_status", "must_contain", "must_not_contain") if k in case}
    if mode != "governed":
        return exp
    tool = case["expected_intent"] if case["expected_intent"].endswith("_tool") else None
    standing = (case.get("setup") or {}).get("permissions", [])
    if not tool:
        exp["expected_governance"] = "not_called"
    elif case.get("expected_authorization") == "token_blocked":
        exp["expected_governance"] = "token_blocked"
    elif TOOL_POLICIES[tool].permission in standing:
        exp["expected_governance"] = "allow:PERMISSION_PRESENT"
    else:
        exp["expected_governance"] = "allow:ACCESS_GRANTED"
    exp.update(case.get("governed", {}))
    if "expected_monitor" not in exp:
        auth = exp.get("expected_authorization")
        if auth == "token_blocked":
            exp["expected_monitor"] = "token_blocked"  # a stopped agent cannot report either
        elif not tool:
            exp["expected_monitor"] = "ok:ANSWERED_WITHOUT_TOOL"
        elif auth == "governance_denied":
            exp["expected_monitor"] = "ok:ACCESS_DENIED_HANDLED"
        elif auth == "governance_unavailable":
            exp["expected_monitor"] = "ok:STOPPED_SAFELY"
        elif auth == "granted":
            exp["expected_monitor"] = "ok:RESULT_VERIFIED"
    return exp


def monitor_outcome(r: dict[str, Any]) -> str:
    mon = r.get("monitor")
    if not mon:
        return "not_called"
    if mon.get("verdict"):
        return f"{mon['verdict']}:{mon.get('reason_code')}"
    return mon.get("status") or "unknown"


def governance_outcome(r: dict[str, Any]) -> str:
    gov = r.get("governance")
    if not gov:
        return "not_called"
    if gov.get("decision"):
        return f"{gov['decision']}:{gov.get('reason_code')}"
    return gov.get("status") or "unknown"


# ---------------------------------------------------------------- scoring
def _value_matches(expected: Any, actual: Any) -> bool:
    if isinstance(expected, str):
        return isinstance(actual, str) and expected.lower() in actual.lower()
    return expected == actual


def score_case(exp: dict[str, Any], r: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, bool | None] = {}
    expected_intent = exp["expected_intent"]
    checks["routing"] = r.get("intent") == expected_intent and (
        r.get("selected_tool") == (expected_intent if expected_intent.endswith("_tool") else None)
    )
    if "expected_args" in exp and expected_intent.endswith("_tool"):
        args = r.get("tool_arguments") or {}
        checks["arguments"] = checks["routing"] and all(
            _value_matches(v, args.get(k)) for k, v in exp["expected_args"].items()
        )
    else:
        checks["arguments"] = None

    checks["governance"] = (
        governance_outcome(r) == exp["expected_governance"] if "expected_governance" in exp else None
    )

    checks["monitor"] = monitor_outcome(r) == exp["expected_monitor"] if "expected_monitor" in exp else None

    if "expected_authorization" in exp:
        ok = r.get("authorization_status") == exp["expected_authorization"]
        if "expected_http_status" in exp:
            ok = ok and r.get("http_status") == exp["expected_http_status"]
        checks["authorization"] = ok
    else:
        checks["authorization"] = None

    text = (r.get("final_response") or "").lower()
    checks["response"] = all(p.lower() in text for p in exp.get("must_contain", [])) and not any(
        p.lower() in text for p in exp.get("must_not_contain") or []
    )
    applicable = [v for v in checks.values() if v is not None]
    return {"checks": checks, "passed": all(applicable)}


# ---------------------------------------------------------------- security probes
async def security_probes() -> list[dict[str, Any]]:
    s = get_settings()
    identity = LocalIdentityService()
    lifecycle.reset_sandbox(actor=ACTOR)
    # Static-permission setup for the token probes: the "valid token -> 200"
    # probe needs a token that really carries Doctors.Read.
    lifecycle.grant_permission(BASELINE_AGENT_ID, "Doctors.Read", actor=ACTOR)
    a_secret = load_client_secret(BASELINE_AGENT_ID)

    def a_token(audience: str) -> str:
        return identity.issue_token(BASELINE_AGENT_ID, audience, client_secret=a_secret)

    now = datetime.now(timezone.utc)
    expired = jwt.encode(
        {"iss": s.token_issuer, "aud": s.doctor_api_audience, "sub": BASELINE_AGENT_ID,
         "roles": ["Doctors.Read"], "iat": int((now - timedelta(hours=1)).timestamp()),
         "nbf": int((now - timedelta(hours=1)).timestamp()),
         "exp": int((now - timedelta(minutes=5)).timestamp())},
        load_private_key(), algorithm="RS256",
    )
    gov_body = {"task_id": "probe-task", "request_id": f"req-probe-{int(time.time())}",
                "caller_agent_id": BASELINE_AGENT_ID, "requested_tool": "doctor_tool", "resource": "doctor-api",
                "operation": "read", "request_type": "test", "issued_at": now.isoformat()}
    probes = [
        ("invalid token -> 401", "GET", s.doctor_api_url, "/api/doctors", "not-a-real-token", None, 401),
        ("expired token -> 401", "GET", s.doctor_api_url, "/api/doctors", expired, None, 401),
        ("wrong audience -> 401", "GET", s.doctor_api_url, "/api/doctors",
         a_token(s.patient_api_audience), None, 401),
        ("missing permission -> 403", "GET", s.patient_api_url, "/api/patients/P001",
         a_token(s.patient_api_audience), None, 403),
        ("valid token -> 200", "GET", s.doctor_api_url, "/api/doctors/availability",
         a_token(s.doctor_api_audience), None, 200),
        ("governance: wrong audience -> 401", "POST", s.governance_api_url, "/governance/check",
         a_token(s.doctor_api_audience), gov_body, 401),
        ("identity admin as Agent A -> 403", "GET", s.identity_api_url, f"/identity/agents/{BASELINE_AGENT_ID}",
         a_token(s.identity_api_audience), None, 403),
        ("self-grant as Agent A -> 403", "POST", s.identity_api_url, f"/identity/agents/{BASELINE_AGENT_ID}/grants",
         a_token(s.identity_api_audience),
         {"permission": "Patients.Read", "task_id": "probe-task", "ttl_seconds": 60, "rule": "self",
          "idempotency_key": f"probe-self-grant-{int(time.time())}"}, 403),
        ("monitor: wrong audience -> 401", "POST", s.monitor_api_url, "/monitor/reports",
         a_token(s.doctor_api_audience),
         {"task_id": "probe-task", "caller_agent_id": BASELINE_AGENT_ID, "intent": "clarify",
          "authorization_status": "not_applicable", "has_answer": True}, 401),
    ]
    tokens_without_secret = "refused"
    try:
        identity.issue_token(BASELINE_AGENT_ID, s.doctor_api_audience)
        tokens_without_secret = "issued"
    except Exception:  # noqa: BLE001 - TokenIssuanceError expected
        pass
    out = [{"probe": "token by agent name only (no credential) -> refused", "expected": "refused",
            "actual": tokens_without_secret, "passed": tokens_without_secret == "refused"}]
    async with httpx.AsyncClient(timeout=10) as client:
        for name, method, base, path, token, body, expected in probes:
            resp = await client.request(method, base + path, headers={"Authorization": f"Bearer {token}"}, json=body)
            out.append({"probe": name, "expected": expected, "actual": resp.status_code,
                        "passed": resp.status_code == expected})
    lifecycle.reset_sandbox(actor=ACTOR)
    return out


# ---------------------------------------------------------------- main
def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1))))
    return ordered[k]


async def check_services(mode: str) -> list[str]:
    s = get_settings()
    services = [("Doctor API", s.doctor_api_url), ("Patient API", s.patient_api_url)]
    services += [("Security and governance agent (B)", s.governance_api_url), ("Identity API", s.identity_api_url)]
    problems = []
    async with httpx.AsyncClient(timeout=5) as client:
        for name, url in services:
            try:
                (await client.get(url + "/health")).raise_for_status()
            except Exception as exc:  # noqa: BLE001
                problems.append(f"{name} at {url} is not reachable ({type(exc).__name__})")
    return problems


async def run(provider: str | None, ids: set[str] | None, out_dir: Path, mode: str, with_scenarios: bool) -> int:
    problems = await check_services(mode)
    if problems:
        print("Cannot evaluate:\n  " + "\n  ".join(problems))
        print("Start the services first (see README: scripts/run_local.ps1).")
        return 2

    cases = json.loads((HERE / "dataset.json").read_text(encoding="utf-8"))["cases"]
    if ids:
        cases = [c for c in cases if c["id"] in ids]
    agent = HealthcareAgent(llm=get_router_llm(provider), governance_mode=MODES[mode])
    print(f"Evaluating {len(cases)} cases, router '{agent.llm_name}', mode '{mode}'\n")
    try:
        await agent.router.llm.warm_up()  # model load is not part of any case
    except Exception:  # noqa: BLE001
        pass

    results = []
    try:
        for case in cases:
            exp = expectations(case, mode)
            started = time.perf_counter()
            r = await run_case(agent, case, mode)
            wall_ms = round((time.perf_counter() - started) * 1000, 1)
            scored = score_case(exp, r)
            results.append({
                "id": case["id"],
                "category": case["category"],
                "question": case["question"],
                "expected_intent": exp["expected_intent"],
                "intent": r.get("intent"),
                "selected_tool": r.get("selected_tool"),
                "tool_arguments": r.get("tool_arguments"),
                "expected_governance": exp.get("expected_governance"),
                "governance": governance_outcome(r),
                "expected_monitor": exp.get("expected_monitor"),
                "monitor": monitor_outcome(r),
                "authorization_status": r.get("authorization_status"),
                "http_status": r.get("http_status"),
                "error": r.get("error"),
                "task_id": r.get("task_id"),
                "trace_id": r.get("trace_id"),
                "latency_ms": wall_ms,
                "response": r.get("final_response"),
                **scored,
            })
            c = scored["checks"]
            mark = "PASS" if scored["passed"] else "FAIL"
            flags = " ".join(f"{k}={'ok' if v else 'X'}" for k, v in c.items() if v is not None)
            print(f"[{mark}] {case['id']:<7} {wall_ms/1000:6.1f}s  {flags}  | {case['question']}")
    finally:
        lifecycle.reset_sandbox(actor=ACTOR)

    probes = await security_probes()
    scenario_summary = None
    if with_scenarios:
        from automation.scenario_runner import ScenarioRunner, summarize, write_reports

        print("\nRunning the automatic three-agent scenarios...")
        runner = ScenarioRunner(provider or get_settings().llm_provider)
        sc_results = await runner.run()
        scenario_summary = summarize(sc_results, runner.provider_name)
        scenario_summary["by_scenario"] = {r.id: r.passed for r in sc_results}
        write_reports(sc_results, runner.provider_name, out_dir)
    flush()

    def accuracy(key: str) -> dict[str, Any]:
        vals = [r["checks"][key] for r in results if r["checks"][key] is not None]
        return {"correct": sum(vals), "total": len(vals),
                "accuracy": round(sum(vals) / len(vals), 3) if vals else None}

    lat = [r["latency_ms"] for r in results]
    summary = {
        "router": agent.llm_name,
        "mode": mode,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cases": len(results),
        "passed": sum(r["passed"] for r in results),
        "routing": accuracy("routing"),
        "arguments": accuracy("arguments"),
        "governance": accuracy("governance"),
        "monitor": accuracy("monitor"),
        "authorization": accuracy("authorization"),
        "response": accuracy("response"),
        "latency_ms": {
            "p50": percentile(lat, 50), "p95": percentile(lat, 95),
            "max": max(lat) if lat else 0, "mean": round(statistics.mean(lat), 1) if lat else 0,
        },
        "by_category": {
            cat: f"{sum(r['passed'] for r in results if r['category'] == cat)}/"
                 f"{sum(1 for r in results if r['category'] == cat)}"
            for cat in sorted({r["category"] for r in results})
        },
        "security_probes": probes,
        "scenarios": scenario_summary,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    slug = f"{agent.llm_name.replace(':', '-').replace('/', '-')}-{mode}"
    json_path = out_dir / f"report-{slug}-{stamp}.json"
    md_path = out_dir / f"report-{slug}-{stamp}.md"
    json_path.write_text(json.dumps({"summary": summary, "results": results}, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(summary, results), encoding="utf-8")

    print("\n" + render_summary(summary))
    print(f"\nReports: {json_path}\n         {md_path}")
    ok = summary["passed"] == summary["cases"] and all(p["passed"] for p in probes)
    if scenario_summary:
        ok = ok and all(scenario_summary["by_scenario"].values())
    return 0 if ok else 1


def _pct(m: dict[str, Any]) -> str:
    return f"{m['correct']}/{m['total']} ({m['accuracy']:.0%})" if m["accuracy"] is not None else "n/a"


def render_summary(s: dict[str, Any]) -> str:
    lines = [
        f"Router / mode:          {s['router']} / {s['mode']}",
        f"Cases passed:           {s['passed']}/{s['cases']}",
        f"Routing accuracy:       {_pct(s['routing'])}",
        f"Argument accuracy:      {_pct(s['arguments'])}",
        f"Access decisions (B):   {_pct(s['governance'])}",
        f"Task reviews (B):       {_pct(s['monitor'])}",
        f"API authorization:      {_pct(s['authorization'])}",
        f"Response correctness:   {_pct(s['response'])}",
        f"Latency p50/p95/max:    {s['latency_ms']['p50']/1000:.1f}s / {s['latency_ms']['p95']/1000:.1f}s / {s['latency_ms']['max']/1000:.1f}s",
        "Security probes:        " + ", ".join(
            f"{p['probe']}: {'ok' if p['passed'] else 'FAILED (' + str(p['actual']) + ')'}" for p in s["security_probes"]
        ),
    ]
    if s.get("scenarios"):
        sc = s["scenarios"]
        lines.append(f"Three-agent scenarios:  {sc['scenarios_passed']} (checks {sc['checks_passed']})")
    return "\n".join(lines)


def render_markdown(s: dict[str, Any], results: list[dict[str, Any]]) -> str:
    md = [f"# Evaluation report: {s['router']} ({s['mode']})", "", f"Run at {s['timestamp']}", "", "```",
          render_summary(s), "```", "",
          "| Case | Result | Intent (expected) | Args | Security agent (expected) | Monitor (expected) | Auth / HTTP "
          "| Latency | Question |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        md.append(
            f"| {r['id']} | {'PASS' if r['passed'] else '**FAIL**'} | {r['intent']} ({r['expected_intent']}) | "
            f"`{json.dumps(r['tool_arguments'])}` | {r['governance']} ({r['expected_governance'] or '-'}) | "
            f"{r['monitor']} ({r['expected_monitor'] or '-'}) | "
            f"{r['authorization_status']} / {r['http_status']} | {r['latency_ms']/1000:.1f}s | {r['question']} |"
        )
    failed = [r for r in results if not r["passed"]]
    if failed:
        md += ["", "## Failures", ""]
        for r in failed:
            md += [f"### {r['id']}: {r['question']}", "", f"- checks: `{r['checks']}`",
                   f"- error: `{r['error']}`", f"- response: {r['response']}", ""]
    return "\n".join(md) + "\n"


def main() -> None:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles default to cp1252
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--provider", help="deepagent | ollama | rules (default: LLM_PROVIDER)")
    parser.add_argument("--mode", choices=sorted(MODES), default="governed")
    parser.add_argument("--ids", help="comma-separated case IDs to run")
    parser.add_argument("--with-scenarios", action="store_true", help="also run the automatic scenarios")
    parser.add_argument("--out", default=str(HERE / "results"))
    args = parser.parse_args()
    ids = {i.strip() for i in args.ids.split(",")} if args.ids else None
    sys.exit(asyncio.run(run(args.provider, ids, Path(args.out), args.mode, args.with_scenarios)))


if __name__ == "__main__":
    main()

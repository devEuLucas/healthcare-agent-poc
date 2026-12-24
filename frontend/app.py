"""Healthcare Agent POC: two-agent demo (port 8501).

    streamlit run frontend/app.py --server.port 8501

One screen and one view: the two agent identities and the automatic
scenario run with the agent-to-agent conversation.

There is no admin page: no person grants, revokes, stops or approves
anything here. Agent B grants the access and stops Agent A when a rule
fires, and the scenario runner resets the sandbox.
"""

from __future__ import annotations

import time

import _runtime  # noqa: F401  (sets sys.path, event loop)
import streamlit as st

from _runtime import run_in_progress, run_state, start_run
from automation.scenario_runner import SCENARIOS
from config import get_settings
from security.lifecycle import BASELINE_AGENT_ID, GOVERNANCE_AGENT_ID
from security.lifecycle import get_agent as get_identity

settings = get_settings()
st.set_page_config(page_title="Healthcare Agent POC", page_icon="🩺", layout="wide")

# The site always runs Agent A with the deep-agent router (deepagents library).
# The plain Qwen router and the rule-based router remain available from the
# command line (--provider ollama | rules).
DEMO_ROUTER = "deepagent"
ACTOR_COLOR = {
    "Scheduler": "gray", "Runner": "gray", "Agent A": "blue", "Agent B": "orange",
    "Identity": "green",
    "Doctor API": "green", "Patient API": "green",
}
AUTH_LABEL = {
    "granted": "✅ granted", "denied": "⛔ API 403", "unauthenticated": "🔒 API 401",
    "token_blocked": "🚫 token refused", "governance_denied": "🛑 access refused",
    "governance_unavailable": "⚠️ fail closed", "not_applicable": "➖ no tool", "error": "⚠️ error",
}


def actor_md(actor: str) -> str:
    if "→" in actor:
        a, b = [x.strip() for x in actor.split("→", 1)]
        return f":{ACTOR_COLOR.get(a, 'gray')}[**{a}**] → :{ACTOR_COLOR.get(b, 'gray')}[**{b}**]"
    return f":{ACTOR_COLOR.get(actor.split()[0] if actor.startswith('Runner') else actor, 'gray')}[**{actor}**]"


def render_timeline(events: list[dict]) -> None:
    for e in events:
        kind = e.get("kind", "")
        text = e.get("text", "").replace("\n", " ")
        if kind == "check":
            icon = "✅" if e.get("data", {}).get("passed") else "❌"
            st.markdown(f"{icon} {text.split(': ', 1)[-1]}")
            continue
        st.markdown(f"{actor_md(e.get('actor', '?'))} · `{kind}` · {text}")


# ---------------------------------------------------------------- agent cards
def agent_card(col, agent_id: str, role: str, extra: str) -> None:
    a = get_identity(agent_id)
    with col.container(border=True):
        if a is None:
            st.error(f"{agent_id} is not registered. Run `python -m database.seed_data`.")
            return
        status = "🟢 active" if a.is_active else "🔴 disabled"
        st.markdown(f"**{role}**  \n`{a.id}` · {status}" + ("  \n🚫 policy block on" if a.policy_blocked else ""))
        st.caption(f"Sponsor `{a.sponsor_id}` · blueprint `{a.blueprint_id}`")
        st.markdown("Own permissions: " + (", ".join(f"`{p}`" for p in a.permissions) or "_none_"))
        if agent_id == BASELINE_AGENT_ID:
            st.markdown("Granted for a task right now: "
                        + (", ".join(f"`{g['permission']}` ({g['task_id']})" for g in a.grants) or "_nothing_"))
        st.caption(extra)


st.title("🩺 Healthcare POC: two agents, no human in the loop")
st.caption("Fictional data only. Agent A (Healthcare Deep Agent) does the work. Agent B (Security and Governance Agent) "
           "checks permissions, grants access, monitors the work and can stop Agent A. "
           "The Doctor and Patient APIs still check every call on their own. No clinical advice.")
c1, c2 = st.columns(2)
agent_card(c1, BASELINE_AGENT_ID, "Agent A: Healthcare Deep Agent",
           "LangGraph deep agent (deepagents library) as router. Has no data permission of its own: it asks Agent B for each task, calls the "
           "API with its own token, then reports to Agent B.")
agent_card(c2, GOVERNANCE_AGENT_ID, "Agent B: Security and Governance Agent",
           f"LangGraph + fixed policy {settings.policy_version}, no LLM. Access: grants one permission for one "
           f"task (max {settings.grant_ttl_seconds} s): Doctors.Read for any task, Patients.Read only for a "
           f"scheduler-approved care review. Monitoring: reviews every task against the APIs' own records and "
           f"stops Agent A after {settings.monitor_failure_threshold} tasks in a row without a result, one missed "
           f"deadline, or {settings.quarantine_threshold} unauthorized attempts.")
a_now = get_identity(BASELINE_AGENT_ID)
if a_now and not a_now.is_active and not run_in_progress():
    st.warning("Agent A is currently stopped (Agent B stopped it). No person can restart it from this site; "
               "starting the automatic demo resets the sandbox.")

tab_auto = st.container()  # the automatic demo is the only view

# ---------------------------------------------------------------- automatic demo
with tab_auto:
    st.markdown("Run one scenario with its **Run** button, or all of them with **Run all scenarios**. The two "
                "agents finish each scenario on their own: nobody grants, revokes or approves anything during the "
                "run. The sandbox is reset before each scenario and at the end.")
    st.caption(f"Agent A routes with a LangGraph deep agent (deepagents library + {settings.ollama_model}). "
               "On this CPU each task takes about 30 seconds, one scenario about 1 to 2 minutes and all nine "
               "about 10 minutes; the first minutes can be the model loading. One run at a time.")

    def launch(ids: list[str]) -> None:
        err = start_run(DEMO_ROUTER, ids)
        if err:
            st.error(err)
        else:
            time.sleep(0.5)
            st.rerun()

    busy = run_in_progress()
    for s in SCENARIOS:
        col_btn, col_text = st.columns([1, 9], vertical_alignment="center")
        if col_btn.button(f"▶ Run {s.id}", key=f"run-{s.id}", disabled=busy, width="stretch"):
            launch([s.id])
        col_text.markdown(f"**{s.id} {s.title}**: {s.summary}")
    if st.button("▶ Run all scenarios", type="primary", disabled=busy):
        launch([s.id for s in SCENARIOS])

    @st.fragment(run_every=2)
    def live_run() -> None:
        state = run_state()
        with state["lock"]:
            status, results = state["status"], list(state["results"])
            planned, error, prov = list(state["planned"]), state["error"], state["provider"]
            started, finished = state["started"], state["finished"]
        if status == "idle":
            st.info("No run yet in this app session. Press a Run button.")
            return
        done = [r for r in results if not r.get("running")]
        took = (finished or time.time()) - (started or time.time())
        head = (f"**{'Running' if status == 'running' else 'Finished'}** · router `{prov}` · "
                f"{len(done)}/{len(planned) or len(results)} scenarios · {took:.0f} s")
        if done:
            head += f" · passed {sum(r['passed'] for r in done)}/{len(done)}"
        st.markdown(head)
        if error:
            st.error(error)
        if status == "running":
            st.progress(len(done) / max(1, len(planned) or 1))
        for r in results:
            running = r.get("running")
            icon = "⏳" if running else ("✅" if r["passed"] else "❌")
            with st.expander(f"{icon} {r['id']} {r['title']}", expanded=bool(running) or not r["passed"]):
                st.caption(r["summary"])
                if r["tasks"]:
                    rows = [{
                        "task": t["task_id"], "agent": t["agent_id"], "tool": t["selected_tool"] or t["intent"],
                        "Agent B (access)": " ".join(x for x in (
                            (t.get("governance") or {}).get("decision") or
                            (t.get("governance") or {}).get("status") or "-",
                            (t.get("governance") or {}).get("reason_code")) if x),
                        "granted": (t.get("governance") or {}).get("granted_permission") or "-",
                        "API HTTP": str(t["http_status"] or "-"),
                        "result": AUTH_LABEL.get(t["authorization_status"], t["authorization_status"]),
                        "Agent B (review)": " ".join(x for x in (
                            (t.get("monitor") or {}).get("verdict") or (t.get("monitor") or {}).get("status") or "-",
                            (t.get("monitor") or {}).get("reason_code")) if x),
                        "stopped": ("yes: " + t["monitor"]["action"]["rule"]
                                    if ((t.get("monitor") or {}).get("action") or {}).get("triggered") else "-"),
                        "trace ID": t["trace_id"] or "-",
                        "latency s": round((t["latency_ms"] or 0) / 1000, 1),
                    } for t in r["tasks"]]
                    st.dataframe(rows, hide_index=True, width="stretch")
                st.markdown("**Conversation and checks**")
                render_timeline(r["timeline"])
                if r.get("error"):
                    st.error(r["error"])

    live_run()

"""Ask Agent A from the command line (all services must be running; the
security agent decides before any tool call and the security agent reviews the
task afterwards).

    python -m agent.cli "Find an available cardiologist"
    python -m agent.cli --provider rules "Show patient P001's history"
"""

from __future__ import annotations

import argparse
import asyncio
import json
import uuid

from agent.graph import HealthcareAgent
from agent.llm_provider import get_router_llm
from observability.tracing import flush
from security.local_identity import LocalIdentityService
from security.tasks import PURPOSE_MANUAL, register_task
from security.users import get_user


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("query")
    parser.add_argument("--provider", help="deepagent | ollama | rules (default: LLM_PROVIDER)")
    parser.add_argument("--user", default="demo-user-001")
    parser.add_argument("--json", action="store_true", help="print the full public state")
    args = parser.parse_args()

    agent = HealthcareAgent(llm=get_router_llm(args.provider))
    task_id = f"task-cli-{uuid.uuid4().hex[:10]}"
    register_task(task_id, agent_id=agent.agent_id, purpose=PURPOSE_MANUAL, source="cli")
    # A known user: act on that user's behalf. Otherwise the agent acts as itself.
    assertion = LocalIdentityService().issue_user_assertion(args.user) if get_user(args.user) else None
    result = asyncio.run(agent.run(args.query, user_id=args.user, task_id=task_id, user_assertion=assertion))
    flush()
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(result["final_response"])
        gov = result.get("governance") or {}
        mon = result.get("monitor") or {}
        print(
            f"\n[task={result['task_id']} tool={result['selected_tool']} args={result['tool_arguments']} "
            f"access_agent={gov.get('decision') or gov.get('status') or '-'}:{gov.get('reason_code') or '-'} "
            f"decision={gov.get('decision_id') or '-'} "
            f"monitor={mon.get('verdict') or mon.get('status') or '-'}:{mon.get('reason_code') or '-'} "
            f"auth={result['authorization_status']} "
            f"http={result['http_status']} trace={result['trace_id']} latency={result['latency_ms']}ms "
            f"llm={result['llm_provider']}]"
        )


if __name__ == "__main__":
    main()

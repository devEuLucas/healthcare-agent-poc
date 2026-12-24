"""The evaluation dataset's expectations hold for the deterministic router in
both modes (governed two-agent path and the API-direct path). LLM routing
quality itself is measured separately by ``python -m evaluations.evaluator``."""

from __future__ import annotations

import json

import pytest

from agent.graph import GOVERNANCE_BYPASS_FOR_API_TEST, GOVERNANCE_REQUIRED, HealthcareAgent
from agent.llm_provider import RuleBasedRouterLLM
from evaluations.evaluator import HERE, expectations, run_case, score_case

CASES = json.loads((HERE / "dataset.json").read_text(encoding="utf-8"))["cases"]


def test_dataset_size():
    assert 30 <= len(CASES) <= 50
    assert len({c["id"] for c in CASES}) == len(CASES)


@pytest.mark.parametrize("mode,governance_mode", [("governed", GOVERNANCE_REQUIRED),
                                                  ("api-direct", GOVERNANCE_BYPASS_FOR_API_TEST)])
async def test_dataset_expectations_with_rule_router(mode, governance_mode, asgi_client_factory):
    agent = HealthcareAgent(llm=RuleBasedRouterLLM(), client_factory=asgi_client_factory,
                            governance_mode=governance_mode)
    failures = []
    for case in CASES:
        r = await run_case(agent, case, mode, user_id="pytest")
        scored = score_case(expectations(case, mode), r)
        if not scored["passed"]:
            failures.append((case["id"], scored["checks"], r.get("final_response")))
    assert failures == []

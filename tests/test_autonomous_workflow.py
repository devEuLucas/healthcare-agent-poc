"""End-to-end automatic scenarios: both agents, all four services
in-process, no human step during the run."""

from __future__ import annotations

import pytest

from automation.scenario_runner import SCENARIOS, RunInProgressError, RunLock, ScenarioRunner
from security import lifecycle
from security.lifecycle import BASELINE_AGENT_ID, BASELINE_PERMISSIONS

pytestmark = pytest.mark.just_in_time


@pytest.fixture
def runner(asgi_client_factory, tmp_path, monkeypatch, monitor):
    monkeypatch.setattr("automation.scenario_runner.LOCK_PATH", tmp_path / "run.lock")
    # No background loop under ASGI transport: the scenario drives the monitor's sweep.
    return ScenarioRunner("rules", client_factory=asgi_client_factory, sweep=monitor.sweep)


@pytest.mark.parametrize("spec", SCENARIOS, ids=[s.id for s in SCENARIOS])
async def test_scenario_passes_without_human_intervention(runner, spec):
    [result] = await runner.run([spec.id], lock=False)
    failed = [f"{c.name}: {c.detail}" for c in result.checks if not c.passed]
    assert result.error is None, result.error
    assert result.passed, failed
    assert result.timeline and result.checks


async def test_full_run_resets_sandbox_afterwards(runner):
    results = await runner.run(lock=False)
    assert [r.id for r in results] == [s.id for s in SCENARIOS]
    assert all(r.passed for r in results), [(r.id, [c.name for c in r.checks if not c.passed]) for r in results]
    a = lifecycle.get_agent(BASELINE_AGENT_ID)  # S4 and S8 stopped it; the run restores the baseline
    assert a.is_active and a.permissions == sorted(BASELINE_PERMISSIONS) and a.grants == []


async def test_timeline_shows_agent_to_agent_conversation(runner):
    [r] = await runner.run(["S1"], lock=False)
    actors = [e["actor"] for e in r.timeline]
    assert "Scheduler" in actors
    assert "Agent A → Agent B" in actors and "Agent B" in actors and "Agent B → Identity" in actors
    assert "Agent A → Doctor API" in actors and "Doctor API" in actors
    assert "Agent A → Agent B" in actors and "Agent B" in actors
    # ask for access -> decision -> grant -> API call -> report to the monitor -> review
    order = [actors.index(x) for x in ("Scheduler", "Agent A → Agent B", "Agent B", "Agent B → Identity",
                                       "Agent A → Doctor API")]
    assert order == sorted(order)
    # after the API call Agent A reports back and Agent B reviews the task
    api = actors.index("Agent A → Doctor API")
    assert "Agent A → Agent B" in actors[api:] and "Agent B" in actors[api:]
    text = " ".join(e["text"] for e in r.timeline)
    assert "eyJ" not in text  # no token in the timeline


async def test_only_one_run_at_a_time(tmp_path):
    lock = tmp_path / "run.lock"
    with RunLock(lock):
        with pytest.raises(RunInProgressError):
            with RunLock(lock):
                pass
    with RunLock(lock):  # released afterwards
        pass

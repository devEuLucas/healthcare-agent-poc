"""Task registry: who was asked to do what, for which purpose, by when.

Whatever dispatches work to the worker agent (the scheduler, the UI, the
evaluator) registers the task here before the agent starts. The worker agent
has no way to write this registry, which makes two things trusted:

* the *purpose* of a task, which the security agent (Agent B) uses to decide
  whether a permission may be granted for it, and
* the *deadline* of a task, which the security agent (Agent B) uses to notice
  a worker that never delivers.

Agent B read the registry only through the Identity API. It stores
no request text and no medical data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from config import get_settings
from database.connection import session_scope
from database.models import AuditEvent, TaskRecord
from observability.audit_logger import record_event

# Purposes the dispatcher may use. The access policy refers to these names.
PURPOSE_GENERAL = "general"
PURPOSE_MANUAL = "manual-query"
PURPOSE_PATIENT_CARE_REVIEW = "patient-care-review"
KNOWN_PURPOSES = (PURPOSE_GENERAL, PURPOSE_MANUAL, PURPOSE_PATIENT_CARE_REVIEW)

_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class TaskRegistryError(Exception):
    pass


@dataclass(frozen=True)
class TaskInfo:
    task_id: str
    agent_id: str
    purpose: str
    source: str
    created_at: datetime
    deadline_at: datetime


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _info(rec: TaskRecord) -> TaskInfo:
    return TaskInfo(rec.task_id, rec.agent_id, rec.purpose, rec.source, _utc(rec.created_at), _utc(rec.deadline_at))


def register_task(
    task_id: str,
    *,
    agent_id: str,
    purpose: str = PURPOSE_GENERAL,
    source: str,
    deadline_seconds: float | None = None,
) -> TaskInfo:
    """Record a task before the worker agent starts on it."""
    if not _ID.match(task_id):
        raise TaskRegistryError(f"Invalid task id '{task_id}'.")
    if purpose not in KNOWN_PURPOSES:
        raise TaskRegistryError(f"Unknown purpose '{purpose}'. Known: {', '.join(KNOWN_PURPOSES)}")
    now = datetime.now(timezone.utc)
    seconds = get_settings().task_deadline_seconds if deadline_seconds is None else deadline_seconds
    with session_scope() as db:
        if db.get(TaskRecord, task_id) is not None:
            raise TaskRegistryError(f"Task '{task_id}' is already registered.")
        rec = TaskRecord(task_id=task_id, agent_id=agent_id, purpose=purpose, source=source[:40],
                         created_at=now, deadline_at=now + timedelta(seconds=seconds))
        db.add(rec)
        db.flush()
        info = _info(rec)
    record_event("task.registered", source="scheduler", outcome=purpose, task_id=task_id, agent_id=agent_id,
                 actor=source, details={"purpose": purpose, "deadline_s": seconds})
    return info


def get_task(task_id: str) -> TaskInfo | None:
    with session_scope() as db:
        rec = db.get(TaskRecord, task_id)
        return _info(rec) if rec else None


def tasks_past_deadline(agent_id: str, since: datetime) -> list[TaskInfo]:
    """Tasks of ``agent_id`` registered after ``since`` whose deadline has passed."""
    now = datetime.now(timezone.utc)
    with session_scope() as db:
        rows = db.scalars(select(TaskRecord).where(TaskRecord.agent_id == agent_id)
                          .order_by(TaskRecord.created_at)).all()
        return [_info(r) for r in rows if _utc(r.created_at) > since and _utc(r.deadline_at) <= now]


def task_evidence(task_id: str, agent_id: str) -> dict[str, int | str | None]:
    """What trusted services recorded for a task (never what the agent says).

    * data API answers to this agent, by outcome
    * the security agent's decision for the task
    """
    with session_scope() as db:
        rows = db.scalars(select(AuditEvent).where(AuditEvent.task_id == task_id).order_by(AuditEvent.id)).all()
        api = [r for r in rows if r.event_type == "api.access" and r.source in ("doctor-api", "patient-api")
               and r.agent_id == agent_id]
        decisions = [r.outcome for r in rows if r.event_type == "governance.decision"
                     and r.source == "security-agent" and r.agent_id == agent_id]
        return {
            "api_granted": sum(1 for r in api if r.outcome == "granted"),
            "api_denied": sum(1 for r in api if r.outcome == "forbidden" or (r.outcome or "").startswith("unauthenticated")),
            "access_decision": decisions[-1] if decisions else None,
        }

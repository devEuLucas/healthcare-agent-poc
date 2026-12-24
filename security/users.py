"""Fictional human users an agent can act on behalf of.

Two ways an agent gets a data-API token:

* **as itself** (app-only): scheduled work with no user involved;
* **on behalf of a user** (delegated): the user signs in, the agent presents
  the user's signed assertion together with its own credential, and the
  token it gets names both. The delegated token never carries a permission
  the user does not personally hold, nor one the agent does not hold: it is
  the intersection of the two.

The sign-in is simulated (no password): this is a local stand-in for the
Microsoft Entra on-behalf-of flow, not an implementation of it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy import select

from database.connection import session_scope
from database.models import UserAccount


@dataclass(frozen=True)
class User:
    id: str
    display_name: str
    job_title: str
    permissions: list[str]
    active: bool


def _user(rec: UserAccount) -> User:
    return User(rec.id, rec.display_name, rec.job_title, json.loads(rec.permissions), rec.active)


def get_user(user_id: str) -> User | None:
    with session_scope() as s:
        rec = s.get(UserAccount, user_id)
        return _user(rec) if rec else None


def list_users() -> list[User]:
    with session_scope() as s:
        return [_user(r) for r in s.scalars(select(UserAccount).order_by(UserAccount.id))]


def set_user_active(user_id: str, active: bool) -> None:
    with session_scope() as s:
        rec = s.get(UserAccount, user_id)
        if rec is not None:
            rec.active = active

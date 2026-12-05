"""Export/import of the whole node state (for moving the entry node to another VPS)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .models import KV, Client, ExitNode, Monitor, Rule

TABLES = [KV, Client, ExitNode, Rule, Monitor]
FORMAT = 1


def _row(obj) -> dict:
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns}


def dump(s: Session) -> dict:
    out: dict = {"format": FORMAT}
    for t in TABLES:
        out[t.__tablename__] = [_row(o) for o in s.scalars(select(t)).all()]
    return out


def load(s: Session, data: dict) -> None:
    if data.get("format") != FORMAT:
        raise ValueError("неизвестный формат резервной копии")
    for t in reversed(TABLES):
        s.execute(delete(t))
    for t in TABLES:
        cols = {c.name: c for c in t.__table__.columns}
        for row in data.get(t.__tablename__, []):
            vals = {}
            for k, v in row.items():
                if k not in cols:
                    continue
                if v is not None and cols[k].type.python_type is datetime and isinstance(v, str):
                    v = datetime.fromisoformat(v)
                vals[k] = v
            s.add(t(**vals))
    s.flush()

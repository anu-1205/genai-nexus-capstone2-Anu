"""Structured JSON trace writer for every conversation session."""
from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from agent.config import get_traces_dir

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SessionTrace:
    """Collects messages, tool calls, safety decisions, timings, and replies."""

    def __init__(self, session_id: str, model: str) -> None:
        self.session_id = session_id
        self.model = model
        self.started_at = _utc_now()
        safe_sid = _SAFE_NAME_RE.sub("_", session_id).strip("_") or "session"
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path: Path = get_traces_dir() / f"{safe_sid}_{stamp}.json"
        self.turns: list[dict[str, Any]] = []
        self._current_turn: dict[str, Any] | None = None

    def start_turn(self, user: str, message: str) -> dict[str, Any]:
        turn = {
            "turn": len(self.turns) + 1,
            "user": user,
            "message": message,
            "started_at": _utc_now(),
            "finished_at": None,
            "duration_ms": 0.0,
            "steps": 0,
            "events": [],
            "reply": "",
        }
        self.turns.append(turn)
        self._current_turn = turn
        return turn

    def add_event(self, kind: str, **payload: Any) -> None:
        target = self._current_turn
        if target is None:
            return
        event = {"ts": _utc_now(), "kind": kind, **payload}
        target["events"].append(event)

    def finish_turn(self, reply: str, duration_ms: float, steps: int) -> None:
        if self._current_turn is not None:
            self._current_turn["reply"] = reply
            self._current_turn["duration_ms"] = round(duration_ms, 1)
            self._current_turn["steps"] = steps
            self._current_turn["finished_at"] = _utc_now()
            self._current_turn = None
        self.save()

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "model": self.model,
            "started_at": self.started_at,
            "updated_at": _utc_now(),
            "turns": self.turns,
        }

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        return self.path

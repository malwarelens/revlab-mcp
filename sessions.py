"""Analysis sessions.

A session ties together one sample, at most one debugger bridge session,
any number of Frida sessions and a running list of analyst notes, so an
agent can keep state across many tool calls. State is persisted as JSON
under the artifacts directory so it survives server restarts.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_list(session: dict, key: str) -> list:
    """A list field of a persisted session: hand-edited state can carry
    a missing or wrong-shaped value (a string, a dict, ...), which used
    to crash attach_frida / add_note on .append() / KeyError. Reset it
    to a fresh list so the mutation lands; well-shaped lists are
    returned untouched and the repaired field is persisted by _save()."""
    value = session.get(key)
    if not isinstance(value, list):
        value = []
        session[key] = value
    return value


class SessionManager:
    def __init__(self, state_file: Path):
        self.state_file = Path(state_file)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._sessions: dict[str, dict] = self._load()

    def _load(self) -> dict:
        if self.state_file.is_file():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                return {}
            # Valid JSON with the wrong top-level shape (a list, a
            # number, null, ...) is just as corrupt as unparseable
            # JSON: recover empty instead of crashing on .values().
            if not isinstance(data, dict):
                return {}
            # A corrupt entry inside an otherwise valid object is no
            # better: dict(<non-dict>) in list_sessions()/get()
            # would crash, so drop non-dict entries and keep the rest.
            return {k: v for k, v in data.items() if isinstance(v, dict)}
        return {}

    def _save(self) -> None:
        tmp = self.state_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._sessions, indent=2), encoding="utf-8")
        tmp.replace(self.state_file)

    def create(self, sample_id: str | None = None) -> dict:
        session = {
            "session_id": uuid.uuid4().hex,
            "sample_id": sample_id,
            "status": "open",
            "created_at": _now(),
            "closed_at": None,
            "debugger_bridge_session": None,
            "frida_sessions": [],
            "notes": [],
        }
        with self._lock:
            self._sessions[session["session_id"]] = session
            self._save()
        return dict(session)

    def get(self, session_id: str) -> dict:
        # A non-string id (a list / dict from a malformed tool call)
        # is unhashable and used to crash the dict lookup with a bare
        # TypeError, while an unknown string id answers with the
        # named ValueError below -- which is also the only error
        # server._check_analysis_session() catches. Refuse
        # non-strings up front so every wrong-shaped id takes the
        # same ValueError path, mirroring is_valid_sample_id().
        if not isinstance(session_id, str):
            raise ValueError(f"unknown analysis session: {session_id!r}")
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise ValueError(f"unknown analysis session: {session_id}")
        return dict(session)

    def list_sessions(self) -> list[dict]:
        with self._lock:
            return [dict(s) for s in self._sessions.values()]

    def _update(self, session_id: str, mutate) -> dict:
        if not isinstance(session_id, str):  # see get()
            raise ValueError(f"unknown analysis session: {session_id!r}")
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise ValueError(f"unknown analysis session: {session_id}")
            mutate(session)
            self._save()
            return dict(session)

    def attach_debugger(self, session_id: str, bridge_session_id: str) -> dict:
        return self._update(session_id, lambda s: s.update(
            debugger_bridge_session=bridge_session_id))

    def attach_frida(self, session_id: str, frida_session_id: str) -> dict:
        def _add(s):
            frida = _ensure_list(s, "frida_sessions")
            if frida_session_id not in frida:
                frida.append(frida_session_id)
        return self._update(session_id, _add)

    def add_note(self, session_id: str, note: str) -> dict:
        def _append(s):
            _ensure_list(s, "notes").append({"ts": _now(), "note": note})
        return self._update(session_id, _append)

    def close(self, session_id: str) -> dict:
        def _close(s):
            s["status"] = "closed"
            s["closed_at"] = _now()
        return self._update(session_id, _close)

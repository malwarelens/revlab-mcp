"""Frida session management.

Frida is an *optional* dependency on the analysis host. If the `frida`
Python package is not installed, every entry point here reports a
structured "not available" result instead of raising, so the rest of
the platform keeps working.

Events produced by scripts via send() are collected into a bounded
ring buffer per session and read back with get_events(). If the
manager is given an events directory, every event is also appended
to artifacts/frida/<session>.jsonl as it arrives, so the record
survives the ring buffer (and the session) for reporting.
"""

from __future__ import annotations

import itertools
import json
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

try:
    import frida  # type: ignore
    FRIDA_AVAILABLE = True
    FRIDA_VERSION = getattr(frida, "__version__", "unknown")
except Exception:  # noqa: BLE001 - any import failure means unavailable
    frida = None
    FRIDA_AVAILABLE = False
    FRIDA_VERSION = None

SCRIPTS_DIR = Path(__file__).resolve().parent / "frida_scripts"
MAX_EVENTS = 5000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_count(value, what: str) -> int:
    """Coerce a caller-supplied count to a non-negative int.

    A non-numeric limit / recent used to leak a bare ValueError /
    TypeError out of get_events() / events_digest() as an unhandled
    tool error, mirroring debugger/x64dbg.py::_as_int and the size
    check in unpack.dump_memory_region; get_events() also validated
    the limit only after honouring clear=True, so a bad limit with
    clear=True emptied the ring buffer and then crashed. Counts are
    validated up front and clamped at zero, like the limit == 0 /
    negative-limit handling already in place.
    """
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        raise ValueError(f"invalid {what}: {value!r}") from None


def summarize_events(events: list[dict], recent: int = 10) -> dict:
    """Group an event list by API name with counts + the latest events.

    The API name comes from the event payload's "api" field (the
    bundled scripts send() {api: ..., args: ...}); portal events like
    script-load markers live there too. Anything without one falls
    back to the event's "type".

    Events arrive from Frida scripts, so their shape is not fully
    trusted: a non-dict entry, or an "api" / "type" that is not a
    string (a dict or list from a buggy script), used to crash the
    digest with AttributeError / TypeError (unhashable key) and
    surface as an unhandled tool error from frida_events_digest.
    Malformed entries are dropped and non-string names fall back to
    the event type or "unknown", mirroring how the report renderers
    treat wrong-shaped fields; well-shaped events still group. A
    non-numeric `recent` raises a named ValueError (see _as_count)
    instead of leaking int()'s bare error.
    """
    events = [e for e in events if isinstance(e, dict)]
    by_api: dict[str, int] = {}
    for event in events:
        payload = event.get("payload")
        api = payload.get("api") if isinstance(payload, dict) else None
        api = api if isinstance(api, str) and api else None
        event_type = event.get("type")
        event_type = event_type if isinstance(event_type, str) \
            and event_type else None
        key = api or event_type or "unknown"
        by_api[key] = by_api.get(key, 0) + 1
    recent = _as_count(recent, "recent")
    return {
        "total": len(events),
        "by_api": {k: by_api[k] for k in sorted(by_api)},
        "recent": events[-recent:] if recent else [],
    }


class FridaManager:
    def __init__(self, events_dir: Path | None = None):
        self._lock = threading.Lock()
        self._counter = itertools.count(1)
        self._sessions: dict[str, dict] = {}
        self.events_dir = Path(events_dir) if events_dir else None
        if self.events_dir is not None:
            self.events_dir.mkdir(parents=True, exist_ok=True)

    # -- status -------------------------------------------------------------
    def status(self) -> dict:
        return {
            "ok": True,
            "available": FRIDA_AVAILABLE,
            "version": FRIDA_VERSION,
            "active_sessions": sorted(self._sessions.keys()),
            "note": None if FRIDA_AVAILABLE else
                    "frida python package is not installed on the analysis host; "
                    "Frida tools are unavailable (pip install frida frida-tools).",
        }

    def _unavailable(self) -> dict:
        return {"ok": False, "configured": False, "available": False,
                "error": "frida is not installed on the analysis host; "
                         "install it with: pip install frida frida-tools"}

    # -- session lifecycle --------------------------------------------------
    def spawn(self, program: str, argv: list[str] | None = None) -> dict:
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        # A wrong-shaped program / argv used to reach device.spawn()
        # unchecked: a string argv was split into single characters
        # by list(argv) and spawned as garbage arguments while the
        # tool still reported ok, a non-iterable argv leaked
        # TypeError out of the tool, and a non-string argv item was
        # passed through to frida. Validate before spawning, mirroring
        # the pid check in attach(): a value that can never be a valid
        # spawn argument must not reach the device.
        if not isinstance(program, str) or not program:
            return {"ok": False, "error": f"invalid program: {program!r}"}
        if argv is not None and (
                not isinstance(argv, (list, tuple))
                or not all(isinstance(a, str) for a in argv)):
            return {"ok": False, "error": f"invalid argv: {argv!r}"}
        device = frida.get_local_device()
        pid = device.spawn([program] + list(argv or []))
        session = device.attach(pid)
        key = self._register(session, pid=pid, target=program, spawned=True)
        return {"ok": True, "frida_session": key, "pid": pid, "resumed": False,
                "note": "process spawned suspended; load scripts, then frida_resume"}

    def resume(self, frida_session: str) -> dict:
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        entry = self._get(frida_session)
        frida.get_local_device().resume(entry["pid"])
        return {"ok": True, "frida_session": frida_session, "pid": entry["pid"]}

    def attach(self, pid: int) -> dict:
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            # A non-numeric pid used to leak int()'s bare ValueError
            # out of frida_attach as an unhandled tool error -- the
            # same failure shape pe_sieve_scan already guards for
            # its pid (see unpack.py) and _as_count guards for the
            # Frida event limits above. Validate before attaching:
            # a value that can never be a pid must not reach the
            # device.
            return {"ok": False, "error": f"invalid pid: {pid!r}"}
        session = frida.get_local_device().attach(pid)
        key = self._register(session, pid=pid, target=f"pid:{pid}", spawned=False)
        return {"ok": True, "frida_session": key, "pid": pid}

    def _register(self, session, pid: int, target: str, spawned: bool) -> str:
        key = f"frida-{next(self._counter)}"
        entry = {
            "session": session, "pid": pid, "target": target, "spawned": spawned,
            "scripts": {}, "events": deque(maxlen=MAX_EVENTS),
        }
        session.on("detached", lambda reason, _k=key: self._on_detached(_k, reason))
        with self._lock:
            self._sessions[key] = entry
        return key

    def _on_detached(self, key: str, reason) -> None:
        self._record_event(key, {"ts": _now(), "type": "detached",
                                 "payload": {"reason": str(reason)}})

    def _record_event(self, key: str, event: dict) -> None:
        """Append an event to the session ring buffer and, if an
        events directory is configured, to artifacts/frida/<key>.jsonl.

        The file write happens even if the in-memory session is already
        gone (e.g. a detached notification racing stop()): the JSONL
        record is the durable copy used by reports.
        """
        with self._lock:
            entry = self._sessions.get(key)
            if entry is not None:
                entry["events"].append(event)
            if self.events_dir is not None:
                try:
                    with open(self.events_dir / f"{key}.jsonl", "a",
                              encoding="utf-8") as fh:
                        fh.write(json.dumps(event, default=str) + "\n")
                except OSError:
                    pass  # persistence is best-effort; never break a hook

    def _get(self, key: str) -> dict:
        # A non-string session id (a list / dict from a malformed
        # tool call) is unhashable and used to crash the dict lookup
        # with a bare TypeError, while an unknown string id answers
        # with the named ValueError below. Refuse non-strings up
        # front so every wrong-shaped id takes the same ValueError
        # path, mirroring SessionManager.get() in sessions.py.
        if not isinstance(key, str):
            raise ValueError(f"unknown frida session: {key!r}")
        entry = self._sessions.get(key)
        if entry is None:
            raise ValueError(f"unknown frida session: {key}")
        return entry

    # -- scripts ------------------------------------------------------------
    def load_script(self, frida_session: str, source: str, name: str = "script") -> dict:
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        entry = self._get(frida_session)
        script = entry["session"].create_script(source)

        def on_message(message, _data):
            payload = message.get("payload") if isinstance(message, dict) else None
            self._record_event(frida_session, {
                "ts": _now(),
                "type": message.get("type", "message") if isinstance(message, dict) else "message",
                "payload": payload if payload is not None else str(message),
            })

        script.on("message", on_message)
        script.load()
        entry["scripts"][name] = script
        return {"ok": True, "frida_session": frida_session, "script": name}

    def load_bundled_script(self, frida_session: str, name: str) -> dict:
        # The name must stay inside the bundled script library: a
        # "../" segment or an absolute path used to escape
        # SCRIPTS_DIR, so any readable file on the analysis host
        # could be read and loaded as a Frida script, and a
        # non-string name crashed the path join with a bare
        # TypeError. Refuse anything that does not resolve to a
        # file directly inside SCRIPTS_DIR, with the same
        # structured not-found error an unknown bundled name gets.
        if not isinstance(name, str):
            return {"ok": False,
                    "error": f"bundled script not found: {name!r}"}
        path = (SCRIPTS_DIR / name).resolve()
        if path.parent != SCRIPTS_DIR.resolve() or not path.is_file():
            return {"ok": False, "error": f"bundled script not found: {name}"}
        return self.load_script(frida_session, path.read_text(encoding="utf-8"),
                                name=name)

    def get_events(self, frida_session: str, limit: int = 200,
                   clear: bool = False) -> dict:
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        entry = self._get(frida_session)
        # Validate before any side effect: a bad limit used to be
        # coerced only after clear=True had already emptied the
        # buffer, so the events were lost and the caller still got
        # an unhandled error.
        try:
            limit = _as_count(limit, "limit")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        events = list(entry["events"])
        if clear:
            entry["events"].clear()
        # Clamp like summarize_events does for `recent`: a bare
        # events[-limit:] slice would return *everything* for
        # limit == 0 and a shifted window for negative limits.
        selected = events[-limit:] if limit else []
        return {"ok": True, "frida_session": frida_session,
                "count": len(selected), "total_buffered": len(events),
                "events": selected}

    def events_digest(self, frida_session: str, recent: int = 10) -> dict:
        """Per-API event counts for a session plus the latest events.

        Counts come from the in-memory buffer; the same events are on
        disk under artifacts/frida/<session>.jsonl when persistence is
        configured (see the events_file field).
        """
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        entry = self._get(frida_session)
        try:
            digest = summarize_events(list(entry["events"]), recent=recent)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        events_file = None
        if self.events_dir is not None:
            candidate = self.events_dir / f"{frida_session}.jsonl"
            events_file = str(candidate) if candidate.is_file() else None
        return {"ok": True, "frida_session": frida_session,
                "events_file": events_file, **digest}

    def stop(self, frida_session: str) -> dict:
        if not FRIDA_AVAILABLE:
            return self._unavailable()
        # stop() resolves the session with dict.pop() instead of
        # _get(), so it missed the non-string guard there: an
        # unhashable list / dict id crashed pop() with a bare
        # TypeError instead of the named ValueError an unknown
        # string id gets below. Refuse non-strings up front, before
        # any live session is touched.
        if not isinstance(frida_session, str):
            raise ValueError(f"unknown frida session: {frida_session!r}")
        with self._lock:
            entry = self._sessions.pop(frida_session, None)
        if entry is None:
            raise ValueError(f"unknown frida session: {frida_session}")
        for script in entry["scripts"].values():
            try:
                script.unload()
            except Exception:  # noqa: BLE001
                pass
        try:
            entry["session"].detach()
        except Exception:  # noqa: BLE001
            pass
        return {"ok": True, "frida_session": frida_session, "stopped": True}

"""Behavior aggregation over Frida event streams (roadmap item 3).

The bundled Frida scripts buffer one event per hooked API call;
``frida_events_digest`` only counts them. This module is the first
stage of the aggregation layer that turns that pile into named
behavior chains an analyst can agree or disagree with:

* :func:`normalize_events` is the shared event schema (roadmap
  milestone 1): every record is ``{index, ts, api, args, tid}``
  regardless of whether the caller passes the buffered envelope
  (``{ts, type, payload: {api, args, tid}}``) or a flat fixture
  (``{ts, api, args, tid}``). Malformed entries are counted as
  skipped, never guessed at.
* :func:`aggregate_behavior` runs the milestone-2/3 chain
  detectors -- persistence, process injection, and network
  destinations with beacon-interval analysis -- over the
  normalised stream. Every chain carries the concrete evidence
  event indices
  (positions in the caller's original list), first/last
  timestamps, the targets the events name, and a basis sentence
  saying *how* the events were correlated. No chain without
  evidence: a single ambiguous API call (one ``WriteProcessMemory``,
  opening a Run key without setting a value, reading a file in the
  Startup folder) yields nothing, and an empty or benign stream
  yields an empty chain list.

Correlation honesty matters here because the monitors do not all
capture the same fields. ``api_monitor.js`` now reports the key
handle a registry open/create returned and the process handle an
``OpenProcess`` returned, so a ``RegSetValueExW`` can be tied to
its key exactly (high confidence). Events recorded before that --
or by scripts that do not carry handles -- fall back to the most
recent key opened on the same thread, which is reported as medium
confidence with the weaker basis named. The network detector
(milestone 3) follows the same rule: request events tie to their
destination by the connection/request handle the monitors now
report, older handle-less recordings fall back to same-thread
sequence, and a beacon claim needs at least four contacts whose
intervals are actually regular -- the interval statistics are
reported either way so the analyst can disagree. Credential-access
chains are not built yet.
"""

from __future__ import annotations

import re
import statistics
from datetime import datetime, timezone
from urllib.parse import urlsplit

# Handles that mean "this process" (GetCurrentProcess() pseudo-handle
# in its 32/64-bit spellings) or no handle at all. Cross-process
# stages on these are the sample staging its own memory, not
# injection.
_SELF_HANDLES = {"", "0", "0x0", "-1", "0xffffffff",
                 "0xffffffffffffffff", "null", "none"}

_REGISTRY_OPEN_APIS = {"RegCreateKeyExW", "RegCreateKeyExA",
                       "RegOpenKeyExW", "RegOpenKeyExA"}
_REGISTRY_SET_APIS = {"RegSetValueExW", "RegSetValueExA",
                      "RegSetKeyValueW", "RegSetKeyValueA"}

# Registry locations whose value set is a persistence claim. The
# subkey as reported by the monitor usually lacks the hive, so these
# match on the tail of the path.
_RUN_KEY_RE = re.compile(
    r"(?:^|\\)(?:run|runonce|runservices|runservicesonce)$",
    re.IGNORECASE)
_WINLOGON_RE = re.compile(
    r"(?:^|\\)windows nt\\currentversion\\winlogon$",
    re.IGNORECASE)
_STARTUP_RE = re.compile(
    r"\\start menu\\programs\\startup(?:\\|$)", re.IGNORECASE)

# CreateFile access masks that write (GENERIC_WRITE / GENERIC_ALL /
# FILE_WRITE_DATA / FILE_APPEND_DATA). A read-only open of a Startup
# file is inventory, not persistence.
_WRITE_ACCESS_MASK = 0x40000000 | 0x10000000 | 0x0002 | 0x0004

_INJECTION_STAGES = {
    "VirtualAllocEx": "alloc",
    "NtAllocateVirtualMemory": "alloc",
    "WriteProcessMemory": "write",
    "NtWriteVirtualMemory": "write",
    "CreateRemoteThread": "thread",
    "CreateRemoteThreadEx": "thread",
    "NtCreateThreadEx": "thread",
    "RtlCreateUserThread": "thread",
    "QueueUserAPC": "thread",
    "NtQueueApcThread": "thread",
}
_STAGE_ORDER = ("alloc", "write", "thread")


# ---------------------------------------------------------------------------
# Normalisation (milestone 1: shared event schema)
# ---------------------------------------------------------------------------

def normalize_events(events) -> tuple[list[dict], int]:
    """Normalise buffered/flat Frida events to the shared schema.

    Returns ``(records, skipped)``; each record keeps its position
    in the original list as ``index`` so evidence indices always
    point back at the caller's stream. ``__script_loaded__`` markers
    are well-formed but carry no behavior, so they are skipped
    without counting as malformed.
    """
    records: list[dict] = []
    skipped = 0
    for index, event in enumerate(events or []):
        if not isinstance(event, dict):
            skipped += 1
            continue
        payload = event.get("payload")
        source = payload if isinstance(payload, dict) else event
        api = source.get("api")
        if not isinstance(api, str) or not api:
            skipped += 1
            continue
        if api == "__script_loaded__":
            continue
        args = source.get("args")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            skipped += 1
            continue
        ts = event.get("ts", source.get("ts"))
        tid = source.get("tid", event.get("tid"))
        records.append({
            "index": index,
            "ts": ts if isinstance(ts, str) and ts else None,
            "api": api,
            "args": args,
            "tid": tid if isinstance(tid, int)
                   and not isinstance(tid, bool) else None,
        })
    return records, skipped


def _arg_str(args: dict, *names: str) -> str | None:
    for name in names:
        value = args.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _arg_int(args: dict, *names: str) -> int | None:
    for name in names:
        value = args.get(name)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value.strip(), 0)
            except ValueError:
                continue
    return None


def _handle_key(value) -> str | None:
    """Canonical handle spelling for correlation, or None for a
    self/absent handle."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = hex(value)
    if not isinstance(value, str):
        return None
    key = value.strip().lower()
    if key in _SELF_HANDLES:
        return None
    # Normalise 0x00000000000000a4 vs 0xa4 spellings of one handle.
    try:
        return hex(int(key, 0))
    except ValueError:
        return key


def _chain(category: str, technique: str, title: str,
           confidence: str, evidence: list[dict], targets: dict,
           basis: str) -> dict:
    indices = sorted({e["index"] for e in evidence})
    by_index = {e["index"]: e for e in evidence}
    ordered = [by_index[i] for i in indices]
    return {
        "category": category,
        "technique": technique,
        "title": title,
        "confidence": confidence,
        "evidence_event_indices": indices,
        "evidence": [{"index": e["index"], "api": e["api"],
                      "ts": e["ts"]} for e in ordered],
        "first_ts": ordered[0]["ts"] if ordered else None,
        "last_ts": ordered[-1]["ts"] if ordered else None,
        "targets": targets,
        "basis": basis,
    }


# ---------------------------------------------------------------------------
# Persistence detectors
# ---------------------------------------------------------------------------

def _persistence_key_kind(subkey: str | None) -> str | None:
    if not subkey:
        return None
    path = subkey.strip().strip("\\").replace("/", "\\")
    if _RUN_KEY_RE.search(path):
        return "registry Run key"
    if _WINLOGON_RE.search(path):
        return "Winlogon Shell/Userinit key"
    return None


def _detect_registry_persistence(records: list[dict]) -> list[dict]:
    """Run/Winlogon value sets, correlated to their key open.

    Exact handle correlation when the monitor captured handles;
    otherwise the most recent key opened on the same thread (the
    shape older recordings have), at medium confidence. Opening the
    key without setting a value is not persistence and yields no
    chain.
    """
    key_by_handle: dict[str, dict] = {}
    last_open_by_tid: dict[int | None, dict] = {}
    chains: dict[str, dict] = {}

    for record in records:
        api, args = record["api"], record["args"]
        if api in _REGISTRY_OPEN_APIS:
            subkey = _arg_str(args, "subkey", "key", "path")
            opened = {"record": record, "subkey": subkey,
                      "kind": _persistence_key_kind(subkey)}
            handle = _handle_key(args.get(
                "key_handle", args.get("handle", args.get("hkey"))))
            if handle:
                key_by_handle[handle] = opened
            last_open_by_tid[record["tid"]] = opened
            continue
        if api not in _REGISTRY_SET_APIS:
            continue

        # A set that names its own key path needs no correlation.
        own_subkey = _arg_str(args, "subkey", "key", "path")
        opened = None
        correlation = None
        if own_subkey and _persistence_key_kind(own_subkey):
            opened = {"record": None, "subkey": own_subkey,
                      "kind": _persistence_key_kind(own_subkey)}
            correlation = "exact"
        else:
            handle = _handle_key(args.get(
                "key_handle", args.get("handle", args.get("hkey"))))
            if handle and handle in key_by_handle:
                opened = key_by_handle[handle]
                correlation = "exact"
            elif not handle:
                candidate = last_open_by_tid.get(record["tid"])
                if candidate is not None:
                    opened = candidate
                    correlation = "sequence"
        if opened is None or not opened["kind"]:
            continue

        subkey = opened["subkey"]
        group_key = subkey.lower()
        value_name = _arg_str(args, "value_name", "name")
        chain = chains.get(group_key)
        if chain is None:
            evidence = ([opened["record"]] if opened["record"]
                        else []) + [record]
            chain = {
                "kind": opened["kind"], "subkey": subkey,
                "evidence": evidence, "value_names": [],
                "exact": correlation == "exact",
            }
            chains[group_key] = chain
        else:
            if opened["record"] is not None:
                chain["evidence"].append(opened["record"])
            chain["evidence"].append(record)
            chain["exact"] = chain["exact"] \
                or correlation == "exact"
        if value_name and value_name not in chain["value_names"]:
            chain["value_names"].append(value_name)

    out = []
    for chain in chains.values():
        exact = chain["exact"]
        out.append(_chain(
            "persistence", "T1547.001",
            f"Persistence via {chain['kind']}",
            "high" if exact else "medium",
            chain["evidence"],
            {"registry_key": chain["subkey"],
             "value_names": chain["value_names"]},
            "value set correlated to the key open by registry "
            "handle" if exact else
            "value set followed the key open on the same thread; "
            "the recording carries no registry handle, so the "
            "pairing is sequential, not exact"))
    return out


def _detect_startup_folder(records: list[dict]) -> list[dict]:
    chains: dict[str, dict] = {}
    for record in records:
        if record["api"] not in ("CreateFileW", "CreateFileA"):
            continue
        path = _arg_str(record["args"], "path", "file_name", "name")
        if not path or not _STARTUP_RE.search(path.replace("/", "\\")):
            continue
        access = _arg_int(record["args"], "access",
                          "desired_access")
        if access is not None and not access & _WRITE_ACCESS_MASK:
            continue  # read-only open: inventory, not persistence
        group = chains.setdefault(path.lower(), {
            "path": path, "evidence": [],
            "write_access_seen": False})
        group["evidence"].append(record)
        group["write_access_seen"] = group["write_access_seen"] \
            or access is not None
    return [
        _chain("persistence", "T1547.001",
               "Persistence via Startup folder file",
               "high" if group["write_access_seen"] else "medium",
               group["evidence"], {"path": group["path"]},
               "file opened for writing under the Startup folder"
               if group["write_access_seen"] else
               "file opened under the Startup folder; the recording "
               "carries no access mask, so write intent is inferred "
               "from the location alone")
        for group in chains.values()
    ]


_COMMAND_PERSISTENCE = (
    (re.compile(r"\bschtasks(?:\.exe)?\b[^\n]*\s/create\b",
                re.IGNORECASE),
     "T1053.005", "Persistence via scheduled task creation"),
    (re.compile(r"\bsc(?:\.exe)?\s+create\b", re.IGNORECASE),
     "T1543.003", "Persistence via Windows service creation"),
    (re.compile(r"\breg(?:\.exe)?\s+add\b[^\n]*\\(?:run|runonce)\b",
                re.IGNORECASE),
     "T1547.001", "Persistence via registry Run key (reg add)"),
)


def _detect_command_persistence(records: list[dict]) -> list[dict]:
    out = []
    for record in records:
        if record["api"] not in ("CreateProcessW", "CreateProcessA"):
            continue
        command = " ".join(filter(None, (
            _arg_str(record["args"], "application"),
            _arg_str(record["args"], "cmdline", "command_line"),
        )))
        if not command:
            continue
        for pattern, technique, title in _COMMAND_PERSISTENCE:
            if pattern.search(command):
                out.append(_chain(
                    "persistence", technique, title, "medium",
                    [record], {"command_line": command},
                    "process creation observed with a persistence "
                    "command line; the monitor hooks entry, so "
                    "completion of the command is not verified"))
                break
    return out


# ---------------------------------------------------------------------------
# Process-injection detector
# ---------------------------------------------------------------------------

def _detect_injection(records: list[dict]) -> list[dict]:
    """Alloc/write/thread stages grouped by target process handle.

    The full ordered alloc -> write -> remote-thread sequence on
    one foreign handle is high confidence; two stages in a
    plausible order are medium (staged or partially observed). A
    single stage, stages on the self pseudo-handle, or stages in
    an impossible order yield no chain.
    """
    pid_by_handle: dict[str, int] = {}
    open_by_handle: dict[str, dict] = {}
    stages_by_handle: dict[str, dict[str, list[dict]]] = {}

    for record in records:
        api, args = record["api"], record["args"]
        if api == "OpenProcess":
            handle = _handle_key(args.get(
                "handle", args.get("process_handle")))
            pid = _arg_int(args, "pid", "process_id")
            if handle and pid is not None:
                pid_by_handle[handle] = pid
                open_by_handle[handle] = record
            continue
        stage = _INJECTION_STAGES.get(api)
        if stage is None:
            continue
        handle = _handle_key(args.get(
            "process", args.get("target_handle",
                                args.get("process_handle",
                                         args.get("handle")))))
        if handle is None:
            continue  # self or unattributed: not injection evidence
        stages_by_handle.setdefault(handle, {}).setdefault(
            stage, []).append(record)

    out = []
    for handle, stages in stages_by_handle.items():
        first = {stage: min(r["index"] for r in recs)
                 for stage, recs in stages.items()}
        ordered_pairs = [
            (a, b) for i, a in enumerate(_STAGE_ORDER)
            for b in _STAGE_ORDER[i + 1:]
            if a in first and b in first and first[a] < first[b]
        ]
        complete = ("alloc" in first and "write" in first
                    and "thread" in first
                    and first["alloc"] < first["write"]
                    and first["write"] < first["thread"])
        if not complete and not ordered_pairs:
            continue
        evidence = [r for recs in stages.values() for r in recs]
        if handle in open_by_handle:
            evidence.append(open_by_handle[handle])
        targets: dict = {
            "process_handle": handle,
            "target_pid": pid_by_handle.get(handle),
            "stages_observed": [s for s in _STAGE_ORDER
                                if s in stages],
        }
        remote = [_arg_str(r["args"], "address", "start")
                  for stage in ("write", "thread")
                  for r in stages.get(stage, [])]
        remote = [value for value in remote if value]
        if remote:
            targets["remote_addresses"] = sorted(set(remote))
        stage_text = " -> ".join(targets["stages_observed"])
        out.append(_chain(
            "process_injection", "T1055",
            "Process injection (remote alloc/write/thread)"
            if complete else
            "Possible process injection (partial stage sequence)",
            "high" if complete else "medium",
            evidence, targets,
            f"{stage_text} observed in order on one foreign "
            "process handle"
            + (f" opened for pid {pid_by_handle[handle]}"
               if handle in pid_by_handle else
               "; the recording does not tie the handle to a pid")))
    return out


# ---------------------------------------------------------------------------
# Network destination / beacon detector (milestone 3)
# ---------------------------------------------------------------------------

_DNS_APIS = {"getaddrinfo", "GetAddrInfoW", "GetAddrInfoA",
             "DnsQuery_W", "DnsQuery_A", "gethostbyname"}
_HOST_CONNECT_APIS = {"InternetConnectW", "InternetConnectA",
                      "WinHttpConnect"}
_REQUEST_OPEN_APIS = {"HttpOpenRequestW", "HttpOpenRequestA",
                      "WinHttpOpenRequest"}
_REQUEST_SEND_APIS = {"HttpSendRequestW", "HttpSendRequestA",
                      "WinHttpSendRequest"}
_URL_OPEN_APIS = {"InternetOpenUrlW", "InternetOpenUrlA"}
_SERVICE_PORTS = {"http": 80, "https": 443, "dns": 53, "domain": 53}
_HTTP_PORTS = {80, 443, 8080, 8443}
# A beacon claim needs repeated contacts at a plausibly periodic
# cadence. Four contacts (three intervals) is the floor; jitter is
# the coefficient of variation of the intervals, so a nominal 60 s
# beacon with +-20% sleep jitter (CV ~0.12) qualifies while human /
# burst traffic (CV well above 0.3) does not.
_BEACON_MIN_CONTACTS = 4
_BEACON_MAX_CV = 0.30
_BEACON_HIGH_CV = 0.15
_BEACON_MIN_MEAN_SECONDS = 1.0


def _normalise_host(value) -> str | None:
    """Canonical destination host, or None for unreadable/loopback.

    Loopback and the unspecified address are the sample talking to
    itself or binding, not a network destination worth a chain.
    """
    if not isinstance(value, str):
        return None
    host = value.strip().strip("[]").rstrip(".").lower()
    if not host or host in ("<unreadable>", "null", "none",
                            "localhost", "::1", "0.0.0.0", "::"):
        return None
    if host.startswith("127."):
        return None
    return host


def _valid_port(value) -> int | None:
    port = _arg_int({"port": value}, "port")
    return port if port is not None and 1 <= port <= 65535 else None


def _parse_ts(value) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _interval_stats(timestamps: list[float]) -> dict | None:
    """Interval statistics over contact timestamps, or None when
    fewer than two contacts carry a parseable timestamp."""
    ordered = sorted(timestamps)
    intervals = [b - a for a, b in zip(ordered, ordered[1:])]
    if not intervals:
        return None
    mean = statistics.fmean(intervals)
    stdev = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
    return {
        "interval_count": len(intervals),
        "mean_seconds": round(mean, 3),
        "median_seconds": round(statistics.median(intervals), 3),
        "min_seconds": round(min(intervals), 3),
        "max_seconds": round(max(intervals), 3),
        "stdev_seconds": round(stdev, 3),
        "jitter_cv": round(stdev / mean, 4) if mean > 0 else None,
    }


def _detect_network(records: list[dict]) -> list[dict]:
    """Network destinations, with beacon analysis per destination.

    Events group by (host, port): DNS resolutions, host connects
    (WinINet/WinHTTP), socket connects with a decoded sockaddr, and
    HTTP request open/send events correlated to their destination
    by connection/request handle (exact) or, for handle-less older
    recordings, by same-thread sequence (medium, basis named). A
    request that names no destination and correlates to none yields
    nothing -- there is no target to report.

    Contact timing for beacon analysis uses one tier only -- request
    sends if any, else request opens, else connects -- so an
    open+send pair is one contact, not two. Regular repeated
    contacts become a ``c2_communication`` chain carrying the
    interval statistics; anything else is a plain ``network``
    destination chain (DNS-only included, labelled as resolution
    only). The monitors hook entry (connect/request) or completion
    of the call, so success of the contact is not verified.
    """
    groups: dict[tuple, dict] = {}
    group_order: list[tuple] = []
    connect_handle_group: dict[str, tuple] = {}
    request_handle_group: dict[str, tuple] = {}
    last_connect_by_tid: dict[int | None, tuple] = {}
    last_request_by_tid: dict[int | None, tuple] = {}
    pending_dns: list[dict] = []

    def group_for(host: str, port: int | None) -> tuple:
        key = (host, port)
        if key not in groups:
            # A port-less event for a host that already has exactly
            # one destination joins it instead of splitting.
            if port is None:
                same_host = [k for k in group_order if k[0] == host]
                if len(same_host) == 1:
                    return same_host[0]
            groups[key] = {
                "host": host, "port": port, "evidence": [],
                "dns": [], "connects": [], "opens": [], "sends": [],
                "verbs": [], "paths": [], "exact": False,
                "sequence": False,
            }
            group_order.append(key)
        return key

    def note_request(group: dict, record: dict) -> None:
        verb = _arg_str(record["args"], "verb", "method")
        if verb and verb.upper() not in group["verbs"]:
            group["verbs"].append(verb.upper())
        path = _arg_str(record["args"], "object", "path", "url")
        if path and path not in group["paths"] \
                and len(group["paths"]) < 20:
            group["paths"].append(path)

    for record in records:
        api, args = record["api"], record["args"]
        if api in _DNS_APIS:
            host = _normalise_host(_arg_str(
                args, "node", "name", "host", "hostname"))
            if host:
                service = _arg_str(args, "service")
                port = _valid_port(service) if service else None
                if port is None and service:
                    port = _SERVICE_PORTS.get(service.lower())
                pending_dns.append({"record": record, "host": host,
                                    "port": port})
            continue

        if api in _HOST_CONNECT_APIS or api == "connect":
            host = _normalise_host(_arg_str(
                args, "host", "ip", "address", "destination"))
            if not host:
                continue  # old connect recordings carry no sockaddr
            port = _valid_port(args.get("port"))
            key = group_for(host, port)
            group = groups[key]
            group["evidence"].append(record)
            group["connects"].append(record)
            handle = _handle_key(args.get(
                "handle", args.get("connect_handle")))
            if handle:
                connect_handle_group[handle] = key
            last_connect_by_tid[record["tid"]] = key
            continue

        if api in _URL_OPEN_APIS:
            url = _arg_str(args, "url")
            if not url:
                continue
            try:
                parts = urlsplit(url)
                host = _normalise_host(parts.hostname)
                port = _valid_port(parts.port)
            except ValueError:
                continue
            if not host:
                continue
            if port is None:
                port = _SERVICE_PORTS.get(parts.scheme.lower())
            key = group_for(host, port)
            group = groups[key]
            group["evidence"].append(record)
            group["sends"].append(record)
            group["exact"] = True
            if parts.path and parts.path not in group["paths"]:
                group["paths"].append(parts.path)
            continue

        if api in _REQUEST_OPEN_APIS:
            key = None
            handle = _handle_key(args.get(
                "connect_handle", args.get("connection_handle")))
            if handle and handle in connect_handle_group:
                key = connect_handle_group[handle]
                exact = True
            elif not handle and record["tid"] in last_connect_by_tid:
                key = last_connect_by_tid[record["tid"]]
                exact = False
            if key is None:
                continue  # no destination named or correlated
            group = groups[key]
            group["evidence"].append(record)
            group["opens"].append(record)
            group["exact"] = group["exact"] or exact
            group["sequence"] = group["sequence"] or not exact
            note_request(group, record)
            request_handle = _handle_key(args.get(
                "request_handle", args.get("handle")))
            if request_handle:
                request_handle_group[request_handle] = key
            last_request_by_tid[record["tid"]] = key
            continue

        if api in _REQUEST_SEND_APIS:
            key = None
            handle = _handle_key(args.get(
                "request_handle", args.get("handle")))
            if handle and handle in request_handle_group:
                key = request_handle_group[handle]
                exact = True
            elif not handle and record["tid"] in last_request_by_tid:
                key = last_request_by_tid[record["tid"]]
                exact = False
            if key is None:
                continue
            group = groups[key]
            group["evidence"].append(record)
            group["sends"].append(record)
            group["exact"] = group["exact"] or exact
            group["sequence"] = group["sequence"] or not exact
            continue

    # DNS attaches after the fact: a resolution usually precedes the
    # connect it feeds, and the port is often only on the connect.
    for item in pending_dns:
        host, port = item["host"], item["port"]
        same_host = [k for k in group_order if k[0] == host]
        if (host, port) in groups:
            key = (host, port)
        elif len(same_host) == 1:
            key = same_host[0]
        elif same_host and port is None:
            key = same_host[0]
        else:
            key = group_for(host, port)
        group = groups[key]
        group["evidence"].append(item["record"])
        group["dns"].append(item["record"])

    out = []
    for key in group_order:
        group = groups[key]
        host, port = group["host"], group["port"]
        destination = f"{host}:{port}" if port else host
        if group["sends"]:
            contacts, contact_basis = group["sends"], "request sends"
        elif group["opens"]:
            contacts, contact_basis = group["opens"], "request opens"
        else:
            contacts, contact_basis = group["connects"], "connects"
        stats = _interval_stats(
            [ts for ts in (_parse_ts(r["ts"]) for r in contacts)
             if ts is not None])
        httpish = bool(group["opens"] or group["sends"]) \
            or port in _HTTP_PORTS
        targets = {
            "host": host,
            "port": port,
            "destination": destination,
            "dns_resolution_count": len(group["dns"]),
            "connect_count": len(group["connects"]),
            "request_open_count": len(group["opens"]),
            "request_send_count": len(group["sends"]),
            "verbs": group["verbs"],
            "request_paths": group["paths"],
            "contact_count": len(contacts),
            "contact_basis": contact_basis,
            "interval_seconds": stats,
            "correlation": ("handle" if group["exact"] else
                            "sequence" if group["sequence"] else
                            "direct"),
        }
        beacon = (
            len(contacts) >= _BEACON_MIN_CONTACTS
            and stats is not None
            and stats["interval_count"] >= _BEACON_MIN_CONTACTS - 1
            and stats["mean_seconds"] >= _BEACON_MIN_MEAN_SECONDS
            and stats["jitter_cv"] is not None
            and stats["jitter_cv"] <= _BEACON_MAX_CV)
        if beacon:
            high = len(contacts) >= 5 \
                and stats["jitter_cv"] <= _BEACON_HIGH_CV
            out.append(_chain(
                "c2_communication",
                "T1071.001" if httpish else "T1071",
                f"Possible C2 beaconing to {destination}",
                "high" if high else "medium",
                group["evidence"], targets,
                f"{len(contacts)} {contact_basis} to one destination "
                f"at a mean interval of {stats['mean_seconds']}s "
                f"with jitter CV {stats['jitter_cv']} (stdev "
                f"{stats['stdev_seconds']}s over "
                f"{stats['interval_count']} intervals); regular "
                "cadence is a beacon candidate for analyst review, "
                "not proof of C2, and contact success is not "
                "verified by the entry/completion hooks"))
            continue
        dns_only = bool(group["dns"]) and not (
            group["connects"] or group["opens"] or group["sends"])
        if dns_only:
            title = f"DNS resolution observed: {host}"
            technique = "T1071.004"
            confidence = "medium"
            basis = ("name resolution observed with no connect or "
                     "request to the resolved name in the buffered "
                     "stream; resolution success is not verified")
        else:
            title = f"Network destination observed: {destination}"
            technique = "T1071.001" if httpish else "T1071"
            confidence = "high" if (
                group["exact"]
                or (group["dns"] and group["connects"])) else "medium"
            basis = (
                "request events correlated to the destination by "
                "connection/request handle" if group["exact"] else
                "request events followed the connect on the same "
                "thread; the recording carries no connection "
                "handle, so the pairing is sequential, not exact"
                if group["sequence"] else
                "connect/DNS events name the destination directly")
            basis += ("; contact success is not verified by the "
                      "entry/completion hooks")
            if stats is not None and len(contacts) >= 3:
                basis += (f"; {len(contacts)} {contact_basis} at a "
                          f"mean interval of "
                          f"{stats['mean_seconds']}s with jitter CV "
                          f"{stats['jitter_cv']} do not meet the "
                          "beacon regularity bar")
        out.append(_chain("network", technique, title, confidence,
                          group["evidence"], targets, basis))
    return out


# ---------------------------------------------------------------------------
# Aggregation entry point
# ---------------------------------------------------------------------------

def aggregate_behavior(events) -> dict:
    """Aggregate a Frida event stream into behavior chains.

    Pure function over the event list (buffered envelopes or flat
    fixtures); no Frida needed. Chains are ordered by first
    evidence. ``by_category`` counts only categories that fired --
    an absent category means no evidence, not a clean bill.
    """
    records, skipped = normalize_events(events)
    chains = (
        _detect_registry_persistence(records)
        + _detect_startup_folder(records)
        + _detect_command_persistence(records)
        + _detect_injection(records)
        + _detect_network(records)
    )
    chains.sort(key=lambda c: c["evidence_event_indices"][0]
                if c["evidence_event_indices"] else 0)
    by_category: dict[str, int] = {}
    for chain in chains:
        by_category[chain["category"]] = \
            by_category.get(chain["category"], 0) + 1
    return {
        "ok": True,
        "events_seen": len(events) if isinstance(
            events, (list, tuple)) else len(records) + skipped,
        "events_normalized": len(records),
        "events_skipped": skipped,
        "chain_count": len(chains),
        "by_category": by_category,
        "chains": chains,
        "note": "chains are evidence-backed candidates for analyst "
                "review, not a verdict; credential-access "
                "aggregation is not built yet, and network contact "
                "success is not verified by the entry/completion "
                "hooks",
    }

# Changelog

All notable changes to revlab-mcp are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Network destination and beacon chains** (roadmap item 3,
  milestone 3) — the behavior aggregator now answers "then it
  beaconed". DNS resolutions, WinINet/WinHTTP connects,
  sockaddr-decoded socket connects and HTTP request open/send
  events group into one `network` chain per (host, port)
  destination (DNS-only labelled as resolution only, T1071.004;
  HTTP destinations T1071.001), correlated by the
  connection/request handles both monitors now report, with the
  same-thread sequence fallback at medium confidence for
  handle-less recordings; loopback destinations and requests that
  name no destination yield nothing. Repeated contacts carry
  interval statistics (count, mean, median, min/max, stdev,
  jitter CV) computed over one contact tier only — request sends,
  else opens, else connects — so an open+send pair is one contact;
  at least four contacts with jitter CV ≤ 0.30 supersede the plain
  destination chain with a `c2_communication` possible-beaconing
  chain (high at ≥5 contacts and CV ≤ 0.15), while irregular or
  too-few contacts keep the statistics and make no beacon claim.
  `api_monitor.js` and `process_network.js` report
  connection/request handles, decode `connect` sockaddrs
  (AF_INET/AF_INET6) and hook `InternetOpenUrlW`; `api_monitor.js`
  also gained `getaddrinfo`/`DnsQuery_W` hooks. Contact success is
  not verified by the entry/completion hooks and every basis says
  so. Pinned by `tests/test_behavior.py`; report integration
  (milestone 4) and credential-access chains remain. Tool count
  unchanged: 52.

- **Behavior report aggregation, first stage** (roadmap item 3,
  milestones 1–2) — Frida events no longer stop at per-API counts.
  The new pure module `behavior.py` normalises buffered envelopes
  and flat fixtures to one schema (`index`/`ts`/`api`/`args`/`tid`,
  malformed entries counted as skipped) and aggregates them into
  evidence-backed behavior chains, exposed as the
  `frida_behavior_summary` tool: persistence (registry Run/Winlogon
  value sets, Startup-folder file writes, schtasks/sc/reg-add
  command lines) and process injection (remote alloc/write/thread
  stages on one foreign handle). Every chain carries its ATT&CK
  technique, confidence, targets, first/last timestamps, the
  supporting event indices and a basis sentence naming how the
  events were correlated. `api_monitor.js` now reports the key
  handle a registry open/create returns (plus a new `RegOpenKeyExW`
  hook) and the process handle an `OpenProcess` returns, so value
  sets tie to their key exactly and injection stages resolve to a
  pid; handle-less older recordings fall back to same-thread
  sequence at medium confidence. No chain without evidence: opening
  a Run key without setting a value, a read-only Startup open, a
  single injection stage, self-handle stages and stages split
  across handles all yield nothing, and a benign stream returns an
  empty chain list. Pinned by `tests/test_behavior.py`; network/
  beacon and credential-access chains (milestone 3) and report
  integration (milestone 4) remain. Tool count: 51 -> 52.

- **Auto-unpacking closed loop** (roadmap item 2, milestone 4,
  first stage) — the three unpacking stages no longer need agent
  choreography. The new `auto_unpack.py` chains transition
  detection/ranking, dump-at-transition, PE carving and import
  reconstruction into `run_auto_unpack`, exposed as the
  `auto_unpack` tool: one call over a Frida session's buffered
  memory-write-monitor events (plus the loaded-module export list,
  same shape as `rebuild_pe_imports`) returns a single stage
  verdict — `no_transition`, `dump_failed`, `dumped_no_carve`,
  `carved_rebuild_skipped` (no module list supplied; the carved
  image and the missing input are named), `carved_rebuild_refused`
  (per-image refusal reasons carried) or `rebuilt` — with the
  transition evidence, per-candidate outcomes, a named next step,
  and the best image (rebuilt preferred, most imports resolved,
  ties to the higher-ranked transition) as metadata including a
  suggested entry RVA derived from the candidate OEP. Sample bytes
  still never leave the host. Pinned by `tests/test_auto_unpack.py`
  against a fake backend serving a synthetic PE with planted
  resolved IAT slots; the real packed-fixture run on the Windows
  host remains pending. Tool count: 50 -> 51.

- **Import reconstruction for carved dumps** (roadmap item 2,
  milestone 3) — a carved image no longer keeps whatever import
  table the dump happened to contain. The new pure module
  `import_rebuild.py` scans a PE32/PE32+ image for aligned slots
  whose value is exactly a known export address from the
  loaded-module list supplied by the caller (name, base, exports
  by name/ordinal, RVA or absolute address), groups consecutive
  same-DLL slots into IAT runs, and rebuilds a real import
  directory -- descriptors, lookup tables, hint/name and ordinal
  entries -- in an appended `.idata`/`.rimp` section, with each
  descriptor's FirstThunk pointing at the original slot run so a
  disassembler names the slots the code calls through. The new
  `rebuild_pe_imports` tool jails its source to `artifacts/`,
  writes the rebuilt image to `artifacts/rebuilt/` and returns
  metadata plus the scan report only. Isolated pointers (below
  `min_run`, default 2), targets claimed by two exports, and
  in-module pointers matching no export are reported separately,
  never guessed into imports; no candidates, no header slack for
  the new section header, or a certificate table is a structured
  refusal carrying the scan, with nothing overwritten. Pinned by
  `tests/test_import_rebuild.py`, which parses the rebuilt
  descriptors back independently for both PE32 and PE32+; the
  real-host packed-fixture run and the `auto_unpack` integration
  (milestone 4) are still pending. Tool count: 49 -> 50.

- **Candidate-OEP ranking and dump-at-transition for the unpacking
  loop** (roadmap item 2, milestone 2) — detecting a write->execute
  transition no longer leaves the dump/carve choreography to the
  agent. `unpack.plan_transition_dumps` ranks transitions with a
  transparent score (confidence dominates; an actually-executed
  transition outranks a merely-protected one; written-byte coverage,
  repeat count, page alignment, sane size and an in-region candidate
  OEP each add recorded points), de-duplicates overlapping regions
  in favour of the higher-ranked candidate, truncates oversized
  regions to a dump budget from the region base, and explains every
  skip. The new `unpack_dump_transitions` tool runs the plan: it
  dumps the top regions (default at most 3, medium confidence or
  above) through the debugger backend into `artifacts/dumps/` and
  carves embedded PEs into `artifacts/carved/`, returning the ranked
  plan, detection evidence and per-candidate dump/carve metadata —
  never sample bytes. No qualifying transition is a structured
  result carrying what was seen; one candidate's dump failure does
  not abort the rest (`partial` is reported). Pinned by
  `tests/test_unpack_dump_transitions.py` against a fake backend;
  import reconstruction (milestone 3) and the real-host packed
  fixture run are still pending. Tool count: 48 -> 49.

- **Write->execute transition detection for the unpacking loop**
  (roadmap item 2, milestone 1, first stage) — the new bundled
  `frida_scripts/memory_write_monitor.js`
  (`frida_load_memory_write_monitor`) hooks VirtualAlloc[Ex] /
  NtAllocateVirtualMemory, WriteProcessMemory /
  NtWriteVirtualMemory and VirtualProtect[Ex] /
  NtProtectVirtualMemory, emitting alloc/write/protect events with
  target handles for cross-process calls. The new
  `frida_unpack_transitions` tool runs the pure detector
  `unpack.detect_write_execute_transitions` over a session's
  buffered events and returns evidence-backed transitions: an
  observed write made executable (or executed) is high confidence,
  the classic alloc(RW) -> copy -> protect(RX) packer shape is
  medium (memcpy-class copies are deliberately not hooked), and an
  unattributed executable protect or RWX allocation is low. Each
  transition carries its region, overlaps, candidate OEP and the
  supporting event indices; cross-process addresses and malformed
  events cannot fabricate one. Pinned by
  `tests/test_unpack_transitions.py`; the real-host run against a
  packed fixture is still pending. Tool count: 46 -> 48.

- **Real-host validation checklist for the x64dbg debugger path**
  (roadmap item 1, milestones 1–2) — the bridge implementation is
  now pinned in the deployment docs (`bridge_adapter/`
  revlab-x64dbg-adapter/1.0.0 + x64dbg-automate plugin/client
  0.9.2, upgraded together and re-validated), and
  `examples/validate_real_host.py` is the runnable checklist: it
  drives launch-paused, registers, disassembly at cip, memory read
  plus the 64 KiB cap refusal, modules, symbol breakpoint
  set/hit/clear, run/pause/step, memory dump and terminate through
  the MCP tools (never the bridge directly) against a benign
  long-lived binary, with optional failure-mode checks
  (nonexistent PID, unmapped breakpoint, register write), the
  launch→breakpoint→registers latency, and a versioned JSON +
  Markdown report under `examples/validation-runs/` (non-zero exit
  on any failure). Detach is an explicit skip (no detach tool yet)
  and bridge-restart / debuggee-exits remain listed manual checks;
  against `mock_bridge.py` the execution-dependent checks skip and
  the report is labelled a mock run. Pinned by
  `tests/test_validate_real_host.py`. The first real-host run
  (milestone 3) still needs the Windows analysis host.

- **`RELAB_PORT` is validated at startup** — a non-numeric value
  (e.g. a typo like `eighty`) used to crash `load_config()` with a
  bare `ValueError` traceback, and an out-of-range port (0, 99999)
  only failed later at bind time with a confusing socket error.
  Both are now refused up front with a FATAL message and
  `SystemExit(2)`, mirroring the token rule; valid ports are
  1–65535. Pinned by new tests in `tests/test_config_sessions.py`.

### Fixed

- **Bundled Frida script names can no longer escape
  `frida_scripts/`** — `load_bundled_script()` joined the name
  straight onto the scripts directory, so a `../` segment or an
  absolute path resolved outside the library and any readable
  file on the analysis host could be read and loaded as a Frida
  script, while a non-string name crashed the path join with a
  bare `TypeError`. Names that do not resolve to a file directly
  inside `frida_scripts/` are now refused with the same
  structured `bundled script not found` error an unknown bundled
  name gets. Pinned by a new test in `tests/test_frida_events.py`.

- **`frida_stop` with a non-string session id now answers with
  the named ValueError instead of crashing** — `stop()` resolves
  the session with `dict.pop()` rather than `_get()`, so it missed
  the non-string guard added there and an unhashable list / dict
  id crashed with a bare `TypeError`, while an unknown string id
  answers with the named `ValueError` (`unknown frida session
  ...`). Non-strings are now refused up front, before any live
  session is touched. Pinned by extending the non-string-id test
  in `tests/test_frida_events.py`.

- **A non-path `file_path` on PE carving now answers with the
  named ValueError instead of crashing** — `carve_pe_from_file()`
  passed the source straight to `Path()`, so an int / float /
  `None` / list / dict / bytes path crashed with a bare
  `TypeError`, while a path outside the artifacts jail or a
  missing file answers with the named `ValueError`. Non-paths are
  now refused up front, so every wrong-shaped source takes the
  same `ValueError` path, mirroring `SampleStore.register()`; a
  real `Path` stays accepted. Pinned by a new test in
  `tests/test_unpack.py`.

- **A non-string Frida session id now answers with the named
  ValueError instead of crashing** — `FridaManager._get()` passed
  the id straight to the sessions dict, so an unhashable list /
  dict id crashed with a bare `TypeError` from `frida_resume` /
  `frida_load_script` / `frida_get_events` / `frida_events_digest`,
  while an unknown string id answers with the named `ValueError`
  (`unknown frida session ...`). Non-strings are now refused up
  front, so every wrong-shaped id takes the same `ValueError`
  path, mirroring `SessionManager.get()`. Pinned by a new test in
  `tests/test_frida_events.py`.

- **A non-path inbox directory now answers with the structured
  envelope instead of crashing** — `scan_inbox()` passed
  `inbox_dir` straight to `Path()`, so an int / float / list /
  dict / bytes directory crashed with a bare `TypeError`, while
  an unconfigured or missing directory answers with the
  `{"ok": False, ...}` envelope. Non-paths are now refused up
  front with `invalid inbox directory: ...`, so every
  wrong-shaped directory takes the same envelope path, mirroring
  `SampleStore.register()`; `str` and `Path` stay accepted.
  Pinned by new tests in `tests/test_inbox.py`.

- **A non-path `source_path` on sample registration now answers
  with the named ValueError instead of crashing** —
  `SampleStore.register()` passed the source straight to `Path()`,
  so an int / float / `None` / list / dict / bytes source crashed
  with a bare `TypeError`, while a missing file or a directory
  answers with the named `ValueError` (`source is not an existing
  file on the analysis host`). Non-paths are now refused up front,
  so every wrong-shaped source takes the same `ValueError` path,
  mirroring `is_valid_sample_id()`; a real `Path` stays accepted.
  Pinned by new tests in `tests/test_units.py`.

- **A non-string analysis session id now answers with the named
  ValueError instead of crashing** — `SessionManager.get()` /
  `_update()` passed the id straight to the sessions dict, so an
  unhashable list / dict id crashed with a bare `TypeError`, while
  an unknown string id answers with the named `ValueError`
  (`unknown analysis session ...`) — the only error
  `server._check_analysis_session()` catches before a launch /
  attach / spawn. Non-strings are now refused up front, so every
  wrong-shaped id takes the same `ValueError` path, mirroring
  `is_valid_sample_id()`. Pinned by a new test in
  `tests/test_config_sessions.py`.

- **A non-string sample id now answers with the named ValueError
  instead of crashing** — `is_valid_sample_id()` passed the id
  straight to `_SAMPLE_ID_RE.match`, so an int / float / list /
  dict / bytes id crashed with a bare `TypeError`, while a
  wrong-shaped string id answers with the named `ValueError`
  (`invalid sample id ...`) from `get_info()` / `stored_path()`.
  Non-strings are now refused up front, so every wrong-shaped id
  takes the same `ValueError` path, mirroring the `location` check
  `set_breakpoint` already has. Pinned by a new test in
  `tests/test_units.py`.

- **A non-string breakpoint `location` on the client side now
  answers with a structured error instead of crashing** — the
  `X64dbgBackend.set_breakpoint` / `delete_breakpoint` methods ran
  the `"!" in location` check with no type guard, so an int / float
  / `None` / list `location` crashed with a bare `TypeError`,
  which the server's `guard()` does not catch (only
  `DebuggerError`), surfacing as an unhandled tool error from
  `debug_set_breakpoint` / `debug_delete_breakpoint`. Both methods
  now refuse a non-string `location` up front with a named
  `DebuggerError` (`invalid location:`), before the bridge is
  touched, mirroring the `location` check the bridge adapter
  already has on its side of `/breakpoints`. Pinned by new tests
  in `tests/test_bridge_responses.py`.

- **Bridge adapter answers non-string `path` / `arguments` / `cwd`
  on `/session/start` and a non-string `command` on `/cmd` with a
  400, not a 500** — a non-string `path` crashed `.strip()` and
  leaked through `_dispatch`'s last-resort guard as a 500
  "internal bridge error", a non-string `arguments` / `cwd` reached
  the real x64dbg client (which expects strings), and a non-string
  `command` crashed inside `cmd_sync()`, even though the fault is
  the caller's in all four cases. All four are now refused up front
  with a named `BridgeError(400)` (`invalid path:` /
  `invalid arguments:` / `invalid cwd:` / `invalid command:`),
  mirroring the `location` check in `set_breakpoint`, and before a
  debugger is spawned for a request that can never succeed. Pinned
  by new tests in `bridge_adapter/tests/test_adapter.py`.

- **Deleting a breakpoint by a non-string `location` now answers
  400, not a misleading 404** — `DELETE /breakpoints` was the one
  breakpoint endpoint that took a `location` without the
  `isinstance(str)` check `set_breakpoint` already has, so a
  list / number / object `location` reached `clear_breakpoint()`
  and came back as 404 \"breakpoint not found\", as if the caller
  had named a breakpoint that does not exist. It is now refused up
  front with a named `BridgeError(400)` (`invalid location:`),
  before the client is touched. Pinned by a new test in
  `bridge_adapter/tests/test_adapter.py`.

- **A wrong-shaped `frida_spawn` argument now answers with a
  structured error instead of spawning garbage or crashing** —
  `FridaManager.spawn` passed `argv` to `device.spawn()` via
  `list(argv)`, so a string `argv` was split into single characters
  and spawned as garbage arguments while the tool still reported
  `ok`, a non-iterable `argv` leaked `TypeError` out of the tool,
  and a non-string item in the list was passed through to frida.
  The program and `argv` are now validated up front (a non-empty
  string program; `None` or a list / tuple of strings), mirroring
  the pid check in `attach`, and refused with a named
  `{"ok": False, "error": "invalid argv: ..."}` result before the
  device is touched. Pinned by new tests in
  `tests/test_frida_events.py`.

- **A non-numeric Frida event limit now answers with a structured
  error instead of an unhandled exception** — `frida_get_events`
  and `frida_events_digest` coerced `limit` / `recent` with a bare
  `int()`, so a non-numeric value leaked `ValueError` / `TypeError`
  out of the tool call, and `get_events` only validated the limit
  after honouring `clear=True`, so a bad limit with `clear=True`
  emptied the ring buffer and then crashed. Counts are now
  validated up front by a shared `_as_count` helper (mirroring
  `debugger/x64dbg.py::_as_int`) and refused with a named
  `{"ok": False, "error": "invalid limit: ..."}` result, leaving
  the buffer untouched. Pinned by new tests in
  `tests/test_frida_events.py`.

- **A non-numeric pid on `frida_attach` now answers with a
  structured error instead of an unhandled exception** —
  `FridaManager.attach` coerced `pid` with a bare `int()`, so a
  non-numeric value leaked `ValueError` / `TypeError` out of the
  tool call. The pid is now validated up front (mirroring the
  `pe_sieve_scan` pid check) and refused with a named
  `{"ok": False, "error": "invalid pid: ..."}` result before the
  device is touched; a numeric string still coerces. Pinned by new
  tests in `tests/test_frida_events.py`.

- **A failed audit-log write no longer breaks the tool call it was
  logging** — `AuditLog.write()` opened the log file unchecked, so a
  full disk, a lost write permission or a replaced audit path raised
  `OSError` out of the `audited` decorator: on the success path the
  tool's real result was discarded, and on the error path the tool's
  real error was masked by the I/O failure. Audit logging is a side
  channel, so the write is now best-effort (a missing audit line is
  better than a broken tool call), mirroring how Frida event
  persistence already behaves. Pinned by new tests in
  `tests/test_audit.py`.

- **A triage run that exits 0 but writes a bad cache now fails
  cleanly** — `run_triage` re-read its freshly written cache file
  unchecked, so a triage.py that succeeded while writing partial
  JSON leaked the raw `JSONDecodeError` out of `static_triage` /
  `get_strings_summary` as an unhandled tool error, and one that
  wrote a JSON list was served verbatim as the triage result (and
  crashed `get_strings_summary` on `triage.get`). The cached-read
  path already treats both shapes as corrupt and recomputes; the
  recompute path now fails with a named `RuntimeError` instead.
  Pinned by new tests in `tests/test_triage_cache.py`.

- **Bridge adapter validates numeric arguments before acting on
  them** — a non-numeric `pid` on `/session/start` used to fail
  only at `int(pid)` inside the attach call, after a debugger had
  already been spawned (and torn down again) for a request that
  could never succeed, and a non-numeric `wait_stop_timeout` on
  `/control` failed only after `go()` had already resumed the
  debuggee. Both are now refused up front with a named 400
  (`invalid pid` / `invalid wait_stop_timeout`) and no side effect.
  Pinned by new tests in `bridge_adapter/tests/test_adapter.py`.

- **Bridge adapter answers a malformed request body with 400, not
  500 (or a dropped connection)** — `Handler._body()` returned
  `json.loads(...)` unchecked, so a request body that is valid JSON
  but not an object (a list, a string, a number) reached the routes'
  `req.get(...)` and leaked through `_dispatch`'s last-resort guard
  as a 500 "internal bridge error", and a non-numeric
  `Content-Length` crashed `_body()` outside `_dispatch` entirely,
  killing the handler thread with no HTTP response at all. A
  non-object document is now treated as an empty body (so the route
  answers with its structured 400) and a bad `Content-Length` is
  treated as body-less the same way. Pinned by a new test in
  `bridge_adapter/tests/test_adapter.py`
  (`test_malformed_request_body_is_400_not_500`).

- **Bridge adapter answers malformed arguments with 400, not 500** —
  `/memory`, `/disasm` and `/breakpoints` coerced caller-supplied
  `size` / `count` / `address` with a bare `int()` / `parse_address()`,
  and `set_breakpoint` did `"!" in location` without checking the
  type, so a non-numeric size, a malformed address, or a non-string
  location leaked through `_dispatch`'s last-resort guard as a 500
  "internal bridge error" even though the fault is the caller's. The
  adapter now has `_as_int` / `_parse_address` helpers (mirroring
  `debugger/x64dbg.py::_as_int`) that raise `BridgeError(400)` with a
  named message, and a non-string `location` is refused the same way.
  Pinned by a new test in `bridge_adapter/tests/test_adapter.py`.

- **`BRIDGE_PORT` is validated at startup** — a typo
  (`BRIDGE_PORT=eighty`) used to crash the bridge adapter's `main()`
  with a bare `ValueError` traceback at argparse setup, and an
  out-of-range port (0, 99999) only failed later at bind time with a
  confusing socket error: the same failure shape `config._parse_port`
  already guards for `RELAB_PORT` on the server side. The adapter now
  has its own `_parse_port` (same FATAL message shape, `SystemExit(2)`)
  applied to the effective port, whether it comes from `BRIDGE_PORT`
  or `--port`. Pinned by new tests in
  `bridge_adapter/tests/test_adapter.py`.

- **Malformed numeric arguments are structured errors, not unhandled
  crashes** — `debug_read_memory` / `debug_disassemble` / `debug_attach`
  coerced `size` / `count` / `pid` with a bare `int()`, and
  `dump_memory_region` did the same for `size` (and raised `ValueError`
  for a non-positive size), while the server's `guard()` only translates
  `DebuggerError` -- so a non-numeric argument surfaced as an unhandled
  tool error instead of the structured `{"ok": False, ...}` result that
  `parse_address()` already guarantees for malformed addresses. Numeric
  coercion now raises `DebuggerError` (and `debug_disassemble` rejects a
  non-positive count like `read_memory` already rejects a non-positive
  size), and `pe_sieve_scan` returns its usual structured error for a
  non-numeric pid. Pinned by new tests in `tests/test_bridge_responses.py`
  and `tests/test_unpack.py`.

- **Bridge responses must be JSON objects, malformed hex is a
  structured error** — `X64dbgBackend._request` returned `resp.json()`
  unchecked, so a bridge answering `/session/start` (or any endpoint)
  with a JSON list / string / number crashed `launch` / `attach` /
  `terminate` on `.get()` / `**`-unpacking with `AttributeError` /
  `TypeError`, and the server's `debug_launch` indexing of the result
  crashed the same way; none of it is a `DebuggerError`, so `guard()`
  did not translate it and it surfaced as an unhandled tool error. A
  non-object document is now refused with `DebuggerError`. The same
  gap existed in `read_memory_bytes`, where a non-string `hex` field
  (a number, a list, ...) or malformed hex (odd length, non-hex
  chars) crashed `bytes.fromhex` with `TypeError` / `ValueError`,
  which `dump_memory_region` does not catch; it now raises
  `DebuggerError` instead. Pinned by new tests in
  `tests/test_bridge_responses.py` (MockTransport bridge).

- **capa parser tolerates non-string ATT&CK / MBC fields** — a
  malformed capa document carrying a dict or list as an ATT&CK
  `tactic` or MBC `objective` used to crash `parse_capa_output`
  with `TypeError` (unhashable dict key) when grouping by tactic,
  and a non-string rule `name` crashed `sorted()` against the
  string names of the other rules sharing a tactic. Non-string
  fields are now treated as absent (the rule still counts and
  well-shaped tactics still group) and a non-string name falls
  back to the rule key. Pinned by a new test in
  `tests/test_capa.py`.

- **`RELAB_HOST` carrying a `:port` suffix is refused up front** —
  `127.0.0.1:8765` (or `localhost:8765`, `[::1]:8765`, a LAN address
  or hostname with a port) used to be misread as a non-loopback
  address, so without a token it failed with a misleading FATAL
  about the missing token, and with a token it was silently accepted
  and only failed later at bind time with a confusing socket error.
  It is now refused at startup with a FATAL naming `RELAB_PORT` as
  the right place for the port. Bare IPv6 literals (`::1`, `::`) are
  not mistaken for a host:port value. Pinned by new tests in
  `tests/test_config_sessions.py`.

- **`get_strings_summary` tolerates a malformed `strings` field in the
  triage cache** — `run_triage` serves a cached dict verbatim once its
  top level is a dict, so a hand-edited cache carrying a `strings`
  field of the wrong shape (a string, an int, `null`, a list, ...)
  crashed the summary with `AttributeError` on `.get()`, while
  `static_triage` served the same cache fine and the report renderer
  had already learned to guard the same field. A malformed `strings`
  field is now treated as absent and the other fields still render.
  Pinned by a new test in `tests/test_triage_cache.py`.

- **Frida event digest tolerates malformed events** —
  `summarize_events` grouped by the event payload's `api` (or the
  event's `type`) without checking its shape, so a script sending a
  non-string `api` (a dict, a list, ...) crashed `frida_events_digest`
  with `TypeError` (unhashable key), a non-dict entry crashed it with
  `AttributeError`, and a numeric `api` silently became a non-string
  `by_api` key. Malformed entries are now dropped, non-string names
  fall back to the event type or `unknown`, and `by_api` keys are
  always strings. Pinned by a new test in
  `tests/test_frida_events.py`.

- **Session mutation tolerates malformed list fields** —
  `attach_frida` / `add_note` indexed `session["frida_sessions"]` /
  `["notes"]` directly, so a hand-edited sessions.json carrying a
  string (or missing the key entirely) crashed the mutation with
  `AttributeError` / `KeyError`, while report composition had already
  learned to tolerate the same malformed state. A missing or
  non-list field is now reset to a fresh list before the mutation
  lands, and the repaired field is persisted. Pinned by a new test
  in `tests/test_config_sessions.py`.

- **Session report tolerates a session missing its header keys** —
  `compose_session_report` read `session['session_id']` /
  `['status']` / `['created_at']` directly, so a hand-edited
  sessions.json missing any of them crashed report composition
  with `KeyError`. The header now falls back to the requested
  session id, `unknown` status and `—` timestamps, and the
  report file and returned `session_id` use the requested id.
  Pinned by a new test in `tests/test_report_collectors.py`.

- **Session report tolerates non-string Frida session ids** —
  `_render_frida` called `events_by_id.get()` on every id in
  `frida_sessions`, so a hand-edited session state carrying a dict
  or list id crashed report composition with `TypeError`
  (unhashable key), and the `compose_session_report` tool crashed
  the same way on the dict-key assignment while collecting events.
  Non-string ids are now dropped in both places, while well-shaped
  ids still render. Pinned by new tests in
  `tests/test_report_collectors.py` and `tests/test_report.py`.

- **Session report tolerates wrong-shaped debug events and args** —
  `_render_debug` called `.get()` on every event and `.replace()`
  on its `args` field, so a non-dict event crashed with
  `AttributeError` and a hand-edited audit-log line carrying a
  non-string `args` (a dict, an int, ...) crashed the same way,
  breaking report composition. Non-dict events are now dropped
  and non-string args are rendered as JSON / text, while
  well-shaped events still render. Pinned by new tests in
  `tests/test_report_collectors.py`.

- **Session report tolerates wrong-shaped Frida and notes fields** —
  a string `frida_sessions` rendered one bogus section per
  character, a non-dict Frida result or a non-list `events` field
  crashed report composition on `.get()`, a non-dict event in the
  list crashed the same way, and a string `notes` field (or a
  non-dict note entry) crashed on `str.get()`. Wrong-shaped
  Frida fields now render as unavailable / empty and malformed
  notes are dropped, while well-shaped sessions still render
  fully. Pinned by new tests in
  `tests/test_report_collectors.py`.

- **Session report tolerates wrong-shaped triage fields** —
  `run_triage` serves a cached result verbatim once its top level
  is a dict, but `_render_triage` then called `.get()` / `len()` on
  the nested fields blindly, so a list where an object was expected
  (`hashes` / `pe` / `iocs` / `yara`), a scalar where a list was
  expected (`sections` entries, `imported_functions`,
  `indicators`, an IOC value), or a non-dict triage itself crashed
  report composition with `AttributeError` / `TypeError` — and a
  bare-string IOC value rendered character by character. Wrong-shaped
  fields are now dropped (well-shaped fields still render) and a
  non-dict triage renders a malformed-result note. Pinned by new
  tests in `tests/test_report_collectors.py`.

- **Corrupt triage cache no longer fails static analysis** —
  `run_triage` returned its per-sample cache file verbatim, so a
  partial write from a killed triage run (unparseable JSON) crashed
  `static_triage` with an unhandled tool error, and valid JSON of
  the wrong shape (a list, ...) crashed `get_strings_summary` on
  `triage.get`. Unparseable or non-dict caches are now ignored and
  the triage is recomputed, overwriting the bad file; valid dict
  caches are still served as before. Pinned by new tests in
  `tests/test_triage_cache.py` (partial JSON, wrong-shape JSON,
  cache-hit preserved), calling the real tools in-process.

- **State recovery drops corrupt entries inside a valid object** —
  `SampleStore` and `SessionManager` recovered only when the
  whole state file was unparseable or a non-object; a valid
  object containing a non-dict entry (a string, number, `null`,
  list, ...) still crashed the first `list_samples()` /
  `list_sessions()` call (`ValueError` / `TypeError` on
  `dict(<non-dict>)`). Both loaders now drop non-dict entries
  and keep the valid ones, so a partially corrupt state file no
  longer blocks the store, and the next write replaces it
  cleanly. Pinned by new tests in
  `tests/test_state_recovery.py`.

- **Audit-log collection tolerates malformed lines** —
  `collect_debug_activity` claimed to skip malformed audit-log
  lines but crashed on a line that is valid JSON yet not an
  object (a list, string, number, `null`, ...) with
  `AttributeError` on `.get()`, and `_parse_ts` crashed with
  `TypeError` on a non-string `ts` value (`fromisoformat` raises
  `TypeError`, not `ValueError`, for a non-str argument) instead
  of treating it as unparseable. Non-object lines are now skipped
  and non-string timestamps are treated as unparseable (so the
  entry is kept, as unparseable-string timestamps already were),
  so a corrupt audit-log line can no longer break session report
  composition. Pinned by new tests in
  `tests/test_report_collectors.py`.

- **capa output parsing tolerates malformed documents** —
  `parse_capa_output` claimed to be defensive against schema
  variations but crashed on a non-dict document (a JSON list from a
  broken capa build), on a non-dict rules section, and on a non-dict
  rule or meta section (`AttributeError` / `TypeError` on `.get()` /
  indexing), surfacing as an unhandled tool error instead of the
  structured envelope. Non-dict documents and rules sections are
  now treated as empty, and a non-dict rule or meta section is
  treated as empty with the rule still counted under its key.
  Pinned by a new malformed-document test in
  `tests/test_capa.py`, mirroring the Ghidra hardening above.

- **Ghidra export parsing tolerates malformed documents** —
  `parse_ghidra_output` claimed to be defensive against schema
  variations but crashed on a non-dict document (a JSON list from a
  broken export script), on non-list sections, and when a string
  hotspot's `references` count hit the sort's unary minus
  (`TypeError`), surfacing as an unhandled tool error instead of the
  structured envelope. Non-dict documents are now treated as empty,
  non-list sections are ignored, non-numeric hotspot counts sort as
  zero, and a lone string `apis` value stays one entry instead of
  being split into characters. Pinned by new malformed-document
  tests in `tests/test_ghidra.py`.

- **Malformed debugger addresses now return structured errors** —
  `debugger/base.py::parse_address` raised a bare `ValueError` on
  unparseable input (e.g. `debug_read_memory` with
  `address="not-an-address"`), which escaped the server's `guard()` /
  `dump_memory_region` wrappers as an unhandled MCP tool error. It now
  raises `DebuggerError("invalid address: ...")`, so every affected tool
  (`debug_read_memory`, `debug_set_breakpoint`,
  `debug_delete_breakpoint`, `debug_disassemble`, `dump_memory_region`)
  returns a structured `{"ok": False, "error": ...}` result. Pinned by
  new `parse_address` unit tests (accepted forms + garbage inputs) in
  `tests/test_units.py`.

- **Frida `get_events` limit handling** — `FridaManager.get_events`
  sliced its ring buffer with a bare `events[-limit:]`, so
  `limit=0` returned *every* buffered event (`-0` is `0`) and a
  negative limit returned a shifted window, instead of no events.
  The limit is now clamped at zero — mirroring how
  `summarize_events` already treats `recent` — and non-positive
  limits return an empty window while `total_buffered` still
  reports the real buffer size. Pinned by new `get_events` tests
  in `tests/test_frida_events.py` (latest window, over-total limit,
  zero / negative limits, `clear`, unknown session, degradation
  without Frida), which previously only exercised the digest and
  persistence paths.

- **State-file recovery for non-object JSON** — `SampleStore` and
  `SessionManager` recovered to an empty state only when their
  on-disk JSON was unparseable; valid JSON with the wrong top-level
  shape (a list, a number, `null`, ...) was returned as-is, so the
  first `list_samples()` / `list_sessions()` call crashed with
  `AttributeError` instead of recovering. Both loaders now treat a
  non-object top level as corrupt and start empty.

- **Carved-file SHA-256 label in reports** — `collect_artifacts`
  labelled any carved file whose stem was 64 characters long as a
  SHA-256, so a 64-character non-hex file name dropped into
  artifacts/carved/ was rendered in session reports as a hash. The
  stem is now only labelled when it is 64 lowercase hex characters,
  matching how `unpack.py` actually names carved files.

- **pe-sieve scan output directory** — `pe_sieve_scan` built its
  per-run output path as `Path(...) / f"pid{pid}_" + <timestamp>`;
  because `/` binds tighter than `+`, the expression evaluated to
  `PosixPath + str` and raised `TypeError` whenever pe-sieve was
  configured with an existing executable, so a configured scan could
  never run. The timestamp concatenation is now parenthesised.
  Previously the configured path was only exercised up to the
  "not configured" / "not found" early returns.

- **Unknown analysis_session is rejected before launch / attach** —
  `debug_launch`, `debug_attach`, `frida_spawn` and `frida_attach`
  bound to `analysis_session` only after the side effect, so a bogus
  id raised `ValueError` from `sessions.attach_debugger` /
  `attach_frida` once the debuggee was already launched: the tool
  errored (unhandled) even though the launch had succeeded, and the
  agent lost the bridge session id while the backend stayed bound
  under the bogus key. The session is now validated first and a
  bogus id returns a structured `{"ok": False, ...}` without
  launching anything. Pinned by new tests in
  `tests/test_analysis_session_validation.py`.

### Added

- **State recovery unit tests** — new `tests/test_state_recovery.py`
  pins both stores against unparseable index/state files and valid
  but non-object JSON payloads (list / number / string / `null` /
  bool), and checks each store stays usable and overwrites the bad
  file cleanly on the next write. Previously only the session
  manager's unparseable-file case was covered.

- **Report collector unit tests** — new
  `tests/test_report_collectors.py` pins `collect_debug_activity`
  (window bounds are inclusive, only `debug_*` calls are kept,
  malformed lines are skipped, entries with an unparseable or
  missing timestamp are kept because they cannot be windowed out)
  and `collect_artifacts` (missing root yields empty buckets,
  stray files / nested directories are ignored, carved stems must
  be real hex to be labelled SHA-256). Previously both collectors
  were only exercised indirectly through report composition.

- **Unpack unit tests** — new `tests/test_unpack.py` pins the
  tool-facing unpack wrappers directly: `carve_pe_from_file` jails
  its source to the artifacts directory (including `..` traversal)
  and de-duplicates identical carved images; `dump_memory_region`
  rejects non-positive sizes, chunks backend reads at the 64 KiB cap,
  stops on short/empty reads and returns metadata only;
  `pe_sieve_scan` degrades when not configured / not found / timed
  out and parses the JSON document out of a fake executable's noisy
  stdout (raw-output fallback otherwise). Writing these tests is
  what exposed the output-directory bug above.

- **Config / session unit tests** — new `tests/test_config_sessions.py`
  pins the token rule beyond the three cases in `test_units.py`:
  loopback spellings (`localhost` in any case, `::1`, the rest of
  127.0.0.0/8) start without a token, while `0.0.0.0`, `::`, LAN
  addresses and plain hostnames (not IP literals, so never provably
  loopback) are refused without one; empty/blank environment values
  fall back to defaults, and the inbox / audit-log plumbing is
  covered. For `sessions.py` it pins unknown-session errors on every
  entry point, corrupt-state recovery, Frida attach de-duplication
  and fresh-session defaults. Previously both modules were only
  exercised on their happy paths.

- **Audit-log unit tests** — new `tests/test_audit.py` pins the audit
  log's no-payload contract directly: argument summarisation truncates
  long strings, caps list/dict sizes and applies the overall length
  cap; result summaries carry shape only (keys / length / type), never
  values; `AuditLog.write` emits the documented JSONL fields with
  error truncation; and the `audited` decorator logs ok/error calls
  and re-raises. Previously `audit.py` was only exercised indirectly
  through the end-to-end test.

## [1.2.0] - 2026-10-12

### Added

- **Ghidra headless integration** — new `ghidra_tools.py` module,
  bundled export script `ghidra_scripts/export_analysis.py` and
  `ghidra_analyze` MCP tool. Locates `analyzeHeadless` via
  `RELAB_GHIDRA_PATH` (executable or install directory) or the host
  `PATH`, imports the sample into a throwaway project, and returns a
  structured summary: function inventory, import mapping, decompiled
  snippets for functions that call suspicious APIs, and
  string-reference hotspots. Structured "not configured" degradation
  without Ghidra. Tested end-to-end against a fake analyzeHeadless
  (`tests/fake_ghidra.py`).
- **Multiple concurrent debug sessions** — the debugger client is no
  longer a singleton: every analysis session can own its own backend
  instance, and all `debug_*` tools (plus `dump_memory_region`)
  accept a `session_id` that routes the call. Calls without one keep
  going to the most recently launched ("current") backend, preserving
  the 1.x single-session workflow. Terminating a session unbinds its
  routing entry. The mock bridge's register file is now per bridge
  session (it previously shared one global), so parallel sessions
  provably do not cross-talk — covered by client-level tests and a
  two-session end-to-end leg.
- **Frida script library + event persistence** — two new bundled
  scripts: `crypto_monitor.js` (CryptEncrypt / CryptDecrypt /
  BCryptEncrypt; events carry data lengths and 64-byte hex previews
  of the output buffers) and `process_network.js` (CreateProcess,
  WinINet / WinHTTP requests, DNS queries), loaded via
  `frida_load_crypto_monitor` / `frida_load_process_network`. Events
  are now also appended to `artifacts/frida/<session>.jsonl` as they
  arrive, and the new `frida_events_digest` tool returns per-API
  counts plus the most recent events for a session.
- **Sample inbox** — new `inbox.py` module and `scan_inbox` tool:
  bulk-registers every file dropped into `RELAB_INBOX_DIR`,
  reporting new / already-registered / failed files separately.
  Source files are never deleted or modified.
- **Health self-check** — new `lab_health` tool: configuration
  summary (bind address/port, token auth, sample-store and artifacts
  writability, inbox), bridge `/health` reachability, per-integration
  status for capa / Ghidra / Frida / pe-sieve, sample and session
  counts, and the registered tool count.

### Changed

- Tool count: 40 → 46 (`ghidra_analyze`, `scan_inbox`,
  `frida_load_crypto_monitor`, `frida_load_process_network`,
  `frida_events_digest`, `lab_health`).
- `X64dbgBackend.launch` / `attach` now enforce the documented
  one-live-session-per-instance invariant and raise `DebuggerError`
  instead of silently orphaning the previous bridge session.
- Configuration: new `RELAB_INBOX_DIR` (sample drop directory).

## [1.1.0] - 2026-10-12

### Added

- **capa integration** — new `capa_tools.py` module and `capa_analyze`
  MCP tool. Locates capa via `RELAB_CAPA_PATH` or the host `PATH`,
  runs it against a registered sample and returns its capabilities
  condensed and grouped by MITRE ATT&CK tactic and MBC objective.
  Without capa installed it returns the platform's structured
  "not configured" result. Covered by unit tests and by the end-to-end
  test using a fake capa executable (`tests/fake_capa.py`).
- **Session report composition** — new `report.py` module and
  `compose_session_report` MCP tool. Renders one Markdown report per
  analysis session (sample metadata, static triage, debugger activity
  recovered from the audit log, Frida events, pe-sieve / dump / carve
  artifact metadata, analyst notes) into `artifacts/reports/` and
  returns the path plus summary counts.
- **Continuous integration** — `.github/workflows/ci.yml` runs the
  full pytest suite (unit tests + mock-bridge end-to-end, including
  the triage subprocess) on GitHub Actions / Ubuntu with Python 3.11
  and 3.12.
- **Recorded demo** — `examples/run_demo.py` drives a complete agent
  session (register → triage → debug → dump → carve → report)
  against the mock bridge with a synthetic sample; the real
  transcript is committed as `examples/demo_session.md` and linked
  from the README's new Demo section.
- README **Quality** section documenting how the tests are organised
  and how CI runs them.

### Changed

- Tool count: 38 → 40 (`capa_analyze`, `compose_session_report`).

## [1.0.0] - 2026-10-12

### Added

- Initial release. FastMCP server (Streamable HTTP) with Bearer-token
  auth (mandatory for non-loopback binds) and a JSONL audit log of
  every tool call.
- Content-addressed sample store: samples registered from host-local
  paths, addressed by SHA-256, never downloadable.
- Static triage via the vendored `triage.py` (hashes, PE structure,
  IOCs, suspicious APIs, YARA) with per-sample result caching.
- Debugger abstraction with an x64dbg bridge HTTP client
  (`docs/BRIDGE.md` contract): launch/attach, breakpoints, run/pause/
  stepping, registers, memory reads (hex, ≤ 64 KiB), disassembly,
  call stack, modules; plus `mock_bridge.py`, a canned-data bridge
  for development and tests.
- Frida session management with a bundled `api_monitor.js`
  (file/registry/injection/network/crypto hooks); structured
  degradation when Frida is not installed.
- Unpacking helpers: pe-sieve process scans, memory dumps to
  `artifacts/` (metadata only), pure-Python PE carving from dumps.
- Persistent analysis sessions linking a sample, the debugger bridge
  session, Frida sessions and analyst notes.
- Unit tests and a full end-to-end test (mock bridge + real server +
  real MCP client). All test samples are synthetic and harmless.

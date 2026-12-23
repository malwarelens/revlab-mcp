# x64dbg Bridge Contract

revlab-mcp never talks to x64dbg directly. On the analysis host, a small
**bridge service** sits next to x64dbg and exposes the debugger over
plain HTTP/JSON. `debugger/x64dbg.py` is the client of this contract;
`mock_bridge.py` in the repo root is a reference implementation with
canned data (used by the test-suite on non-Windows machines).

* Base URL: configured with `RELAB_X64DBG_BRIDGE_URL`, e.g.
  `http://127.0.0.1:27042`. The bridge should listen on loopback only;
  the MCP server is the only intended client.
* All request/response bodies are JSON. Addresses are hex strings
  (`"0x140001000"`). Errors: HTTP 4xx/5xx with `{"error": "..."}`.
* One bridge session == one debuggee.

## Pinned implementation

Anything that speaks this contract works, but the deployment this
project validates against is pinned (roadmap item 1, milestone 1):

* **Bridge service:** [`bridge_adapter/`](../bridge_adapter/README.md)
  in this repo (`revlab-x64dbg-adapter/1.0.0`), a stdlib-only HTTP
  service implementing the endpoints below.
* **Debugger driver:** the
  [x64dbg-automate](https://github.com/dariushoule/x64dbg-automate)
  plugin inside x64dbg plus its Python client
  [`x64dbg_automate`](https://pypi.org/project/x64dbg_automate/),
  pinned to **0.9.2** in `bridge_adapter/requirements.txt`. Plugin
  and client negotiate a protocol compatibility string
  (`ghost_fungus` in 0.9.x) and refuse mismatched versions, so
  upgrade the plugin archive and the pinned client together, then
  re-run the validation checklist below before trusting the new
  pairing.
* **x64dbg itself:** a recent snapshot build from
  <https://x64dbg.com>, configured to break on the entry and system
  breakpoints and skip TLS breakpoints (bridge_adapter/README.md
  step 3) — `/session/start` reporting `state: "paused"` depends on
  it. Record the snapshot date in each validation report
  (`--x64dbg-version`).

Known contract gaps of the pinned implementation are listed in
bridge_adapter/README.md ("Unsupported / partial") — notably
`GET /callstack` answers 501 because x64dbg-automate exposes no
stack-walk capability. Keep the bridge dumb: all policy (caps,
auditing, sample handling) lives in the MCP server.

## Validating a deployment

`examples/validate_real_host.py` is the runnable checklist
(roadmap item 1, milestone 2). It drives the debugger tools through
the MCP server — never this HTTP API directly — against a benign,
long-lived test binary: launch paused, registers, disassembly at
cip, memory read + the 64 KiB cap, modules, symbol breakpoint
set/hit/clear, run/pause/step, memory dump to `artifacts/`,
terminate, plus optional failure-mode checks (nonexistent PID,
unmapped breakpoint, register write). It writes a JSON + Markdown
report (bridge/server/x64dbg versions, per-check status and
duration, launch→breakpoint→registers latency) and exits non-zero
on any failure. Against `mock_bridge.py` the execution-dependent
checks are skipped and the report is labelled a mock run.

## Endpoints

### `GET /health`
→ `{"ok": true, "bridge": "<name/version>"}`

### `POST /session/start`
Start a debug session. Launch:
```json
{"path": "C:\\revlab\\samples\\store\\<sha256>", "arguments": "", "cwd": "..."}
```
or attach: `{"pid": 4242}`

→
```json
{"session_id": "opaque-string", "pid": 4242, "state": "paused",
 "main_module": {"name": "sample.exe", "base": "0x140000000",
                 "size": 24576, "path": "..."}}
```

### `POST /session/stop`
`{"session_id": "..."}` → `{"ok": true}` — terminates the debuggee.

### `POST /control`
`{"session_id": "...", "action": "run" | "pause" | "step_into" | "step_over"}`
→ `{"state": "running" | "paused", "cip": "0x140001000"}`

### `POST /cmd`
Raw x64dbg command passthrough (escape hatch).
`{"session_id": "...", "command": "bp kernel32!CreateFileW"}`
→ `{"output": "..."}`

### `POST /breakpoints`
Set a breakpoint. Either by address:
`{"session_id": "...", "address": "0x140001000"}`
or by symbol: `{"session_id": "...", "location": "kernel32!CreateFileW"}`
→ `{"address": "0x...", "location": null, "enabled": true}`

### `GET /breakpoints?session_id=...`
→ `{"breakpoints": [{"address": "0x...", "location": null, "enabled": true}]}`

### `DELETE /breakpoints`
JSON body like POST. → `{"ok": true}`

### `GET /registers?session_id=...`
→ `{"registers": {"rax": "0x0", "rbx": "0x0", "...": "...", "rip": "0x140001000"},
    "cip": "0x140001000"}`

### `POST /memory`
`{"session_id": "...", "address": "0x140000000", "size": 256}`
→ `{"address": "0x140000000", "size": 256, "hex": "4d5a9000..."}`
The MCP server caps `size` at 65536 per call; the bridge may cap lower.

### `POST /disasm`
`{"session_id": "...", "address": "0x140001000", "count": 16}`
→ `{"instructions": [{"address": "0x140001000", "bytes": "4883ec28",
                      "text": "sub rsp, 0x28"}, ...]}`

### `GET /callstack?session_id=...`
→ `{"frames": [{"index": 0, "address": "0x...", "module": "sample.exe",
                 "symbol": "entry_point"}, ...]}`

### `GET /modules?session_id=...`
→ `{"modules": [{"name": "sample.exe", "base": "0x140000000",
                  "size": 24576, "path": "C:\\..."}, ...]}`

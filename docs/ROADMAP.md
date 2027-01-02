# Roadmap

revlab-mcp exists so an AI agent can run a full
triage → debug → unpack → monitor → report loop on a sample that
never leaves the analysis host. The pieces are in place; what is
missing is depth in four areas, in priority order. Each item states
where we are, where we want to be, how we will know it works
(testable acceptance criteria), and the staged milestones to get
there. Work on a later item does not block an earlier one, but the
ordering reflects dependency: an unvalidated debugger bridge makes
everything downstream speculative.

Progress is tracked in [CHANGELOG.md](../CHANGELOG.md); when a
milestone lands, this file is updated in the same commit.

## 1. Real-host validation of the x64dbg bridge

**Where we are.** The bridge implementation is picked and pinned
(`bridge_adapter/` + x64dbg-automate plugin/client 0.9.2, see
[BRIDGE.md](BRIDGE.md) "Pinned implementation") and the validation
checklist exists as a runnable script
(`examples/validate_real_host.py`, driven through the MCP tools,
unit-tested against a fake tool surface and smoke-runnable against
`mock_bridge.py`). What is still missing is the run itself: no tool
has ever driven a real x64dbg on the Windows analysis host, so
timing, error shapes, and session lifecycle against a live
debuggee are unverified until milestone 3 is executed there.

**Goal.** A recorded validation run on the real analysis host
proving every debugger tool against a benign test binary, with
the gaps found fixed in the client or the contract.

**Acceptance criteria.**

- A checklist script (or documented manual run) executes, against
  real x64dbg: launch, breakpoint set/hit/clear, run/pause/step,
  register read/write, memory read (≤64 KiB cap enforced),
  disassembly at RIP, memory-region dump to `artifacts/`, detach
  and kill — each returning the documented result shape.
- Failure modes verified live: debuggee exits on its own, bridge
  restarts mid-session, breakpoint on an unmapped address,
  attach to a nonexistent PID — all surface as structured errors,
  never hangs or bare exceptions.
- Latency of a full launch→breakpoint→registers round trip
  measured and recorded; anything over a few seconds is
  investigated, not accepted silently.
- Results written up in `examples/` next to the mock demo, clearly
  labelled as a real-host run, including x64dbg and bridge
  versions.

**Milestones.**

1. ~~Pick the bridge implementation (x64dbg-automate-style plugin)
   and pin its version in the deployment docs.~~ **Done:**
   `bridge_adapter/` (revlab-x64dbg-adapter/1.0.0) +
   x64dbg-automate plugin/client pinned at 0.9.2
   (`bridge_adapter/requirements.txt`), documented in
   [BRIDGE.md](BRIDGE.md) and the README deployment steps.
2. ~~Validation checklist as a runnable script under `examples/`,
   driven through the MCP tools, not the bridge directly.~~
   **Done:** `examples/validate_real_host.py` covers launch,
   breakpoint set/hit/clear, run/pause/step, registers (optional
   write check), memory read + 64 KiB cap, disassembly at cip,
   dump to `artifacts/`, terminate, optional failure modes
   (nonexistent PID, unmapped breakpoint), round-trip latency, and
   writes a versioned JSON + Markdown report. Detach is reported
   as an explicit skip (no detach tool yet); bridge-restart and
   debuggee-exits checks remain manual and are listed in every
   report. Pinned by `tests/test_validate_real_host.py`.
3. First real-host run; fix contract/client mismatches it exposes.
   **Next — needs the Windows analysis host.**
4. Publish the recorded run; mark debugger tools "validated" in
   the README tool list.

## 2. Auto-unpacking closed loop

**Where we are.** The parts exist — `pe_sieve_scan`,
`dump_memory_region`, `carve_pe_from_dump` — milestone 1's first
stage has landed (`frida_scripts/memory_write_monitor.js` emits
alloc/write/protect events and the `frida_unpack_transitions` tool,
`unpack.detect_write_execute_transitions`, turns them into
evidence-backed write->execute transitions with candidate OEPs:
observed write made executable = high confidence,
alloc(RW)->protect(RX) = medium since the copy itself is not
hooked, unattributed executable protect / RWX alloc = low), and
milestone 2's dump-at-transition stage has landed with it:
`unpack.plan_transition_dumps` ranks candidates by a transparent
score and the `unpack_dump_transitions` tool dumps the top regions
through the debugger backend and carves each dump, with structured
no-candidate and partial-failure results, and milestone 3's import
reconstruction has landed as the pure `import_rebuild.py` module
plus the `rebuild_pe_imports` tool
(resolved-IAT slot runs matched against a caller-supplied
loaded-module export list become an import directory in an appended
section; isolated, ambiguous and unresolved pointers are reported,
never guessed). What is still missing is the rest of the loop: the
monitor, dump path and import rebuild have not yet run against a
real packed sample on the Windows host, so whether the rebuilt
image loads in Ghidra without manual repair is unverified until
that fixture run.

**Goal.** One tool call (or a short, deterministic sequence) that
runs a packed sample under observation, detects the transition to
the unpacked image, dumps it, rebuilds imports, and returns an
analyzable PE in `artifacts/` with metadata only.

**Acceptance criteria.**

- On a set of benign packed test binaries (e.g. UPX and one
  custom packer built for the lab), the loop produces a dumped PE
  that Ghidra loads without manual repair, with entry point at
  the original code and imports resolved to named DLL functions.
- Detection is evidence-based, not timed: the trigger (memory
  write-then-execute, section entropy drop, pe-sieve hollow/
  injected finding) is recorded in the result.
- Failure is structured: if no unpack transition is observed
  within the budget, the tool returns what was seen (regions
  written, candidate OEPs) instead of a silent empty dump.
- Sample bytes still never leave the host: results are paths,
  hashes, sizes, and section/import summaries.

**Milestones.**

1. Memory-write monitoring via Frida or debugger breakpoints on
   the initial image's writable sections; log write→execute
   transitions. **In progress:** bundled Frida monitor
   (`memory_write_monitor.js`), pure transition detector and
   `frida_unpack_transitions` tool landed and unit-tested
   (`tests/test_unpack_transitions.py`); remaining is the
   real-host run against a benign packed fixture (with item 1
   milestone 3) and deciding whether in-process copy coverage
   (memcpy-class writes, currently unhooked by design) is needed.
2. Candidate-OEP heuristics + dump-at-transition using the
   existing dump/carve machinery. **In progress:**
   `unpack.plan_transition_dumps` (transparent scoring — confidence,
   executed-vs-protected trigger, written-byte coverage, repeats,
   alignment/size/OEP sanity — with overlap de-duplication, dump
   truncation and explained skips) and the
   `unpack_dump_transitions` tool (dump top-ranked regions via the
   debugger backend, carve each, structured no-candidate/partial
   results) landed and unit-tested against a fake backend
   (`tests/test_unpack_dump_transitions.py`); remaining is the
   real-host run against a benign packed fixture (with item 1
   milestone 3).
3. Import reconstruction (IAT scan against loaded modules,
   rebuild import directory) as a pure, unit-testable module.
   **In progress:** `import_rebuild.py` (`scan_iat` +
   `rebuild_import_directory` for PE32/PE32+, appended
   `.idata`/`.rimp` section, FirstThunk bound to the original
   slots, structured no-candidate / no-header-slack /
   certificate-table refusals) and the `rebuild_pe_imports` tool
   landed and unit-tested (`tests/test_import_rebuild.py`, rebuilt
   descriptors parsed back independently); remaining is the
   real-host packed-fixture run proving Ghidra loads the result,
   and sourcing the module/export list automatically instead of
   from the caller.
4. End-to-end test against packed fixtures; `auto_unpack` tool
   exposed with the structured result above. **In progress:**
   `auto_unpack.py` + the `auto_unpack` tool chain milestones 1-3
   into one call (rank transitions, dump, carve, rebuild imports
   when a module export list is supplied) and return one stage
   verdict (`no_transition` / `dump_failed` / `dumped_no_carve` /
   `carved_rebuild_skipped` / `carved_rebuild_refused` / `rebuilt`),
   the transition evidence, per-candidate outcomes and the best
   image (rebuilt preferred) with a suggested entry RVA from the
   candidate OEP; unit-tested end to end against a fake backend
   serving a synthetic PE with planted resolved IAT slots
   (`tests/test_auto_unpack.py`). Remaining is the real packed
   fixture run on the Windows host (with item 1 milestone 3)
   proving a Ghidra-loadable result, and sourcing the module/export
   list automatically.

## 3. Behavior report aggregation layer

**Where we are.** Frida events are buffered, persisted to
`artifacts/frida/<session>.jsonl`, and summarised as per-API
counts (`frida_events_digest`). Milestones 1-3 have landed:
`behavior.py` normalises events to one schema and aggregates
persistence, process-injection and network/beacon chains with
evidence indices (the `frida_behavior_summary` tool; the monitors
report the registry/process/connection/request handles the
correlation needs). What is still missing is the chains' place in
the session report (milestone 4) and credential-access chains,
which no milestone has scheduled yet.

**Goal.** An aggregation layer that turns an event stream into
named behavior chains — persistence, process injection, C2
communication, credential access, defense evasion — each backed
by the concrete events that support it, aligned with the
ATT&CK/MBC grouping capa results already use.

**Acceptance criteria.**

- Given recorded event fixtures for known behaviors (Run-key
  persistence, remote-thread injection, HTTP beaconing with
  regular interval, LSASS handle open), the aggregator emits the
  corresponding chain with the supporting event indices, target
  process/paths/URLs, and first/last timestamps.
- No chain without evidence: every claim links to events; an
  empty or benign stream yields an empty chain list, not
  speculation.
- Aggregation is a pure function over the JSONL event log, unit
  tested without Frida installed, and integrated into
  `compose_session_report` as its own section.
- Beacon detection reports interval statistics (mean, jitter)
  rather than a bare yes/no.

**Milestones.**

1. ~~Event normalisation schema (process, API, arguments of
   interest, timestamp) shared by the bundled Frida scripts.~~
   **Done:** `behavior.normalize_events` (buffered envelope or
   flat fixture -> `index`/`ts`/`api`/`args`/`tid`, malformed
   entries counted as skipped); `api_monitor.js` now also reports
   registry key handles and the `OpenProcess` return handle.
2. ~~Rule-based chain detectors for persistence and injection,
   tested on fixtures.~~ **Done:** `behavior.aggregate_behavior`
   + the `frida_behavior_summary` tool -- Run/Winlogon value sets
   (handle-correlated at high confidence, same-thread sequence
   fallback at medium), Startup-folder writes, schtasks/sc/reg-add
   command lines, and remote alloc/write/thread injection stages
   grouped by foreign handle (full ordered sequence high, two
   ordered stages medium, single/self/split-handle stages no
   chain), pinned by `tests/test_behavior.py`.
3. ~~Network chain detection (DNS/HTTP(S) destinations, beacon
   interval analysis).~~ **Done:** destinations group DNS
   resolutions, WinINet/WinHTTP connects, sockaddr-decoded socket
   connects and HTTP request open/send events by (host, port),
   correlated by connection/request handle (same-thread sequence
   fallback at medium for handle-less recordings; loopback and
   destination-less requests yield nothing). Contact timing uses
   one tier (sends, else opens, else connects) so an open+send
   pair is one contact; interval statistics (mean/median/min/max/
   stdev/jitter CV) are always reported for repeated contacts,
   and at least four contacts with jitter CV <= 0.30 become a
   `c2_communication` possible-beaconing chain superseding the
   plain destination chain. `api_monitor.js` and
   `process_network.js` now report connection/request handles,
   decode connect sockaddrs, and hook `InternetOpenUrlW`
   (`api_monitor.js` also gained DNS hooks). Pinned by
   `tests/test_behavior.py`.
4. Report integration (the `frida_behavior_summary` tool half of
   this milestone landed with milestone 2). **Next.**

## 4. Static analysis depth

**Where we are.** Static triage (vendor toolkit), capa capability
grouping, and a Ghidra headless export exist, but the agent gets
exports, not answers: no function-level summaries, no help
recognising string-decryption routines, and no configuration
extraction for known families.

**Goal.** Higher-level static tools that answer the questions an
analyst asks first: what does this function do, where are the
decrypted strings, what is this sample's configuration.

**Acceptance criteria.**

- `function_summary` returns, for a named/addressed function:
  callees, referenced strings and APIs, constants of interest,
  and a capability hint derived from capa rules — from the
  existing Ghidra export, without re-running analysis per query.
- String-decryption identification flags candidate decryptor
  functions (tight XOR/RC4/custom loops feeding a buffer later
  passed to string APIs) with the evidence, ranked, on test
  fixtures with known decryptors.
- Config extraction is pluggable per family: a documented
  extractor interface, at least one reference extractor, and a
  structured "no config found" result — never fabricated fields.
- All results are metadata/text; the sample-bytes-never-leave
  rule is unchanged.

**Milestones.**

1. Indexed access to the Ghidra export (functions, xrefs,
   strings) behind a small query module.
2. `function_summary` tool + tests on fixture exports.
3. Decryptor heuristics + ranked candidates tool.
4. Config-extractor interface and first reference extractor.

## Non-goals

- Returning sample bytes or offering downloads — the host-bound
  rule is the point of the platform.
- Weaponised exploit development; this is defensive analysis
  tooling.
- Replacing the analyst: aggregation and summaries must show
  their evidence so a human can disagree.

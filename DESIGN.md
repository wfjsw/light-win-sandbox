# sandbox-broker v2 — design

A user-mode, Chrome-style sandbox broker for Windows: one trusted supervisor process runs a
nearly rightless worker process, mediates the worker's kernel-object requests, and gives back
only the handles policy allows.

Status: describes the code as it stands, re-verified against the source on 2026-11-16 **after the
debug strip** (the `[ungated]`/`ARMED_LATE` machinery, `hook::wait_armed`, `SBX_NOWAIT`,
`SBX_NEWCONSOLE`/`SBX_NOREPARENT`, `rawmark`, `inject_kind`/`inject_early` and the last pipe
remnants are gone; §7, §10, §13.2 name each one) **and after the robustness pass** (broker as a
library, absolute-name and 32-bit-root handling, adopt admission and identity, answerable handler
errors, a narrowed stage-dir ACE, handle hygiene on the spawn error paths, versioned frames);
§13.3 lists what that pass left open, §14 the product decisions. Every claim carries a
`file:function` (or `file:line`) pointer to the code that implements it; where an earlier
revision of this document said something the code does not do, the code won and the old claim is
named. Measurements live in `../_probe/RESULTS.md` and in the matrix artifacts under
`../_artifacts/` (`fix/matrixG.txt`, `fix/matrixH.txt`, `fix/chain10.txt` are the current ones —
older matrices are history, §13.2), and what has never been measured is listed as UNVERIFIED in
§13.3. Nothing here is a plan unless it sits in §14.

---

## 1. Goal

| | |
|---|---|
| Goal | Run an untrusted program under a restricted token at Low integrity whose restricted SID list denies by default and that owns exactly one writable directory, and let it do useful work only through handles the supervisor hands it. |
| Success criterion | A worker can start, print, read System32, write its one granted directory, and open a broker-proxied handle; everything the policy does not grant is denied at kernel access-check time — the hook is a *broker*, not the security boundary. |
| Non-goals (v2) | (no private desktop per worker and no hWnd/input brokering: a GUI worker draws on the shared `Default` desktop, §16) Windows Store package identity, multi-tenant broker clusters, **E32** (ARM32/x86-on-ARM) fidelity, seam-free fork emulation. AppContainer identity and filtering are gone as well: there is no profile, no package SID and no lowbox token (§4). |

The design follows Chrome's shape — restricted token → LowBox token → suspended creation →
import-table hook → job — but keeps every decision traceable and small enough to audit.

WOW64 is *not* a non-goal any more (v1 listed it): the same crate builds natively at both
widths and each width has its own injection route (§7). E32 is still out of scope.

## 2. Threat model

| Actor | Trust | Capabilities |
|---|---|---|
| Supervisor (`sbbroker.exe`) | trusted | full user token, medium integrity, owns job + all handles |
| Worker (`cmd.exe` + children) | untrusted | restricted token, Low IL, NULL SID first in the restricted list (§4.1) |
| Other same-user medium processes | semi-trusted | can read worker memory, enumerate the section through the duplicated handle; cannot get handles into the worker before it is created |
| Processes holding the same restricted SIDs (every worker of this broker) | untrusted | can open what the stamped grants open — the stage dir and the log dir (§5.3) |

Attacker's goal after a compromise inside the worker: reach an object outside the sandbox
(file, process, registry key) and get a handle on it. The broker is the only thing that can
open such objects; therefore a broker bug is a sandbox escape, and the hook must fail closed.

Explicitly *not* defended in v2: kernel bugs, a hostile same-user process that wins a race
against a worker that has not yet connected (documented, §11), and anything the policy grants.

## 3. Architecture

```
        medium integrity                     restricted: NULL SID + Low IL
        ┌─────────────────────────┐          ┌───────────────────────────────┐
        │ sbbroker.exe            │          │ worker (cmd.exe / app)        │
        │  token factory          │  spawn   │   IAT-patched by sbbroker_hook│
        │  section + events  ◄────┼──────────┼─► hook: Nt* stubs            │
        │  policy + handle table  │  rings   │   canonical→NULL fixups       │
        │  stage/work dirs        │          │                               │
        │  job object             │          │  grandchildren: same chain    │
        └─────────────────────────┘          └───────────────────────────────┘
```

- Transport is one pagefile section plus two events per attached process, created and
  duplicated **before** that process is resumed (`broker/src/shm.rs:build`). An earlier
  revision of this section said "pipe server" and "one pipe instance per attached process";
  none of that is left. `server.rs` no longer imports `CreateNamedPipeW`, and `Pending`
  (`broker/src/server.rs:Pending`) is only ever an *arm in progress* — its fields are `native`,
  `image`, `dll`, `dll32`, `rules`, `bind`, `armed`, `join`, `main_resumed`, with no `name`
  field and no pipe handle. What survives of the naming is `protocol::pipe_base` /
  `protocol::pipe_name` and the `SBX_PIPE_BASE` variable, which the broker still writes into the
  worker environment and nothing reads back (§10).
- The worker's token is built by the broker (`broker/src/lib.rs:run`); the stage and work dirs
  are plain `%TEMP%` directories with no ACL work at all (§5.3). There is no pipe DACL; the
  section is reached by handle, so nothing is openable by name (§16).
- The hook never decides; it forwards and, on approval, receives a broker handle it duplicates
  into itself in canonical form.

## 4. Token construction (measured)

`CreateRestrictedToken` over the broker's own token is the whole recipe
(`broker/src/token.rs:token_for_level`): `DISABLE_MAX_PRIVILEGE | LUA_TOKEN`, Low IL, the deny
list, then a `TokenDefaultDacl`. `kernelbase!CreateLowBoxToken` (not exported) and
`kernelbase!CreateAppContainerToken` (crashes) are dead ends **[M]**; the lowbox/AppContainer
path was deleted from the code on 2026-11-21 — no profile is ever created, nothing is written
to `%LOCALAPPDATA%\Packages`, and there is no `--ac` switch any more.

The restricted SID list is the *second* half of every kernel access check: an open passes only
if the normal token **and** one of the restricted SIDs is granted. The NULL SID is in the list
so the second check denies by default; the SIDs the boot needs (`S-1-15-x` for `\KnownDlls`,
`\Sessions\N` and the desktop) are in it too (the floor bullet in §4.1).

`SetTokenInformation(t, TokenDefaultDacl, …)` grants SYSTEM, Administrators and the invoking
user on everything the worker creates. The resulting token keeps the user's groups.


### 4.1 Security levels (`--level`)

Five levels, `restricted` by default. The token is the deny side and the hook the allow side:
a restricted token denies every object that does not carry one of its restricted SIDs, and the
hook's `allow` hands the object over anyway, because the broker opens it with its own token
(§12). No AppContainer flag and no profile is involved anywhere in the ladder.

`CreateRestrictedToken(..., restricted = {S-1-0-0, …}, deny = {Administrators})` at Low IL, with
privileges dropped (`DISABLE_MAX_PRIVILEGE | LUA_TOKEN`). Measured constraints, each one a run
that failed before it was found:

| Level | restricted list | grant SID | Intent |
|---|---|---|---|
| `untrusted` | NULL, user, AU, S-1-5-15, S-1-5-12 | S-1-0-0 | strictest usable; grants only the level's own dirs |
| `restricted` | same | S-1-0-0 | as above, the level web content would get |
| `limited` | same, grant `S-1-5-12` | S-1-5-12 | the work dir belongs to a SID only restricted tokens hold |
| `interactive` | same, grant `S-1-5-15` | S-1-5-15 | grants reachable by any AppContainer |
| `none` | — | — | the broker's own token (`--plain`) |

- **NULL SID** (`S-1-0-0`): nothing in a stock system grants it, so the restricted half
  denies by default. **No DACL is ever written**: the token carries the SIDs the stock ACLs
  already grant (the user, `Authenticated Users`, `Everyone`, `INTERACTIVE`, `Users`), and the stage/work dirs live in
  the caller's `%TEMP%` where those ACEs already are. A restricted SID may not carry
  `SE_GROUP_USE_FOR_DENY_ONLY` on 10.0.26200 — `CreateRestrictedToken` answers 87 for *any*
  non-zero attribute (4 SIDs × 4 values measured) — so the deny-only part rides on `LUA_TOKEN`.
- **A create that asks for `DELETE` needs `FILE_DELETE_CHILD` on the parent**, which `AU:M`
  and `Users:RX` do not carry: `NtCreateFile`/`CreateFileW` with `DELETE` in the mask fails
  `0xC0000022` on such a directory at a restricted level, while the same call succeeds at `--level
  none` or through an `allow` rule (broker token, measured on `_probe/__logs` and `C:\Users\Public`).
  `pass` is working as designed here - it is the caller's token that lacks the right, not the path.
- **`S-1-5-15` and `S-1-5-12` are the boot floor**: `\KnownDlls`, `\Sessions\N` and the desktop
  carry only `ALL APPLICATION PACKAGES` ACEs. Without them the loader dies before the hook is
  mapped (`0xC0000022` at the stage `LoadLibraryW`, the child never publishes `Ldr`).
- **The job is parameterised and independent of the level** (`--job-procs`, `--job-mem` in MB,
  `--job-prio idle|below|normal|above|high`, `--job-ui all|none`; defaults no cap / no cap / below
  normal / all). `KILL_ON_JOB_CLOSE` and `DieOnUnhandledException` are always on. A level says
  what the token may *reach*; the job says what the tree may *consume* — tying the two together
  means every policy change also smuggles in a resource decision.

| flag | meaning | default |
|---|---|---|
| `--job-procs` | `ActiveProcessLimit`, 0 = no cap | 0 |
| `--job-mem` | `ProcessMemoryLimit` and `JobMemoryLimit` in MB, 0 = no cap | 0 |
| `--job-prio` | `PriorityClass` | `below` |
| `--job-ui` | `JOBOBJECT_UILIMIT_*` set | `all` |

- A level's **grant SID** stays in its own restricted list; with no stamping it decides which
  SID the created files belong to (their DefaultDacl), not which ACE is written — and it must
  still be in the list, or the worker cannot open its own stage.
- **The work and harness-log dirs carry a Low label** (a SACL label, still no DACL write). The
  hook opens its log *before* it is armed, so that open bypasses the relay and the kernel
  checks it under the worker token; a Low token cannot write up into medium-labelled `%TEMP%`
  and the log would silently stay empty (measured: every `dllmain`/`armed`/`broker dead` leg
  failed until `acl::label_low` was added). Worker-created files inherit the label.
## 5. Broker

### 5.1 Lifecycle

`Config::from_env` (parse) → `run` → log file → policy → token → stage → job → serve → purge.
There is no `run`/`serve` sub-command split (the earlier text named one): the first bare argument
after the flags *is* the app (`broker/src/lib.rs:parse_argv`, the `other => app = Some(…)` arm).

Cleanup is two-sided and is the reason `PURGE_DIRS` exists:

- success path (`broker/src/lib.rs:run` tail): stage parent and work dir removed —
  skipped with `--keep`;
- error path (`broker/src/lib.rs:run`): the same list is removed unless `--keep`, **inside**
  `run` — `main` only prints the returned error and exits 1 (`broker/src/main.rs:main`). Both
  dirs are recorded as soon as they exist and before any worker is created
  (`broker/src/lib.rs:run`, the `PURGE_DIRS` push), so a failed spawn no longer leaves an
  `sbx-stage-*`/`sbx-work-*` pair behind (measured before the fix: +2 dirs per failed run, +0
  per clean one).

`run` is a library entry point, so the process-global state it touches is reset at its head:
`KEEP_DIRS` is cleared and `PURGE_DIRS` emptied first, with the comment "the statics outlive one
call; a second `run` in the same process must not inherit — and then purge — the directories the
first one recorded" (`broker/src/lib.rs:run`). `NO_JOB` (`:500`) and `token::PROFILE` (`:383`)
are likewise stored from the config on every call. Three statics are `OnceLock` and therefore
**not** resettable: `acl::STAGE_DIR` and `acl::WORK_DIR` (`broker/src/acl.rs:82-83`) and the
volumes map in `paths::volumes`. Nothing sets the first two today (they are a test seam), and the
default paths carry the broker's own pid (`%TEMP%\sbx-stage-<pid>`), so **one `run` per process
is the supported contract**; a second session in the same process would reuse the same directory
names.

The channel side is torn down by `Drop` on `shm::Chan` (`broker/src/shm.rs:impl Drop for Chan`)
— unmap, close section, close both events.

The broker exits when the root worker is gone, not when the job is: the job never signals
while the broker itself is a member (`broker/src/lib.rs:run`, `WaitForSingleObject(root)`).

### 5.2 Job

`CreateJobObject` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`broker/src/spawn.rs:create_job`),
and membership is **not optional**: the relationship is what makes the worker die with the
broker. The worker is assigned before `ResumeThread`; adopted children are assigned in
`server::adopt` right after `OpenProcess` (`broker/src/server.rs:adopt`). A failed assignment
is logged, never fatal, so a launch survives a caller that already sits in a job that forbids
nesting; `SBX_NOASSIGN=1` is the diagnostic escape. `--nojob` no longer disables anything —
the relationship is the default — and stays only as an accepted flag.

The broker itself holds a `DuplicateHandle` lease on the worker and waits on *that*
(`broker/src/lib.rs:spawn_worker`): the arm path closes the original process handle, and
waiting on a value somebody else closed is `WAIT_FAILED` — measured as the broker exiting
about 0.4 s after every launch, i.e. a sandbox with no lifetime at all.

### 5.3 Grant targets (no DACL is written)

The worker's stage and work dirs are `%TEMP%\sbx-stage-<pid>` / `sbx-work-<pid>`, created by the
broker. **Nothing is stamped**: the token carries the SIDs the inherited `%TEMP%` ACLs already
grant (the user, `Users`, `INTERACTIVE`, `Everyone`), so the worker walks, creates and writes its
own dirs on the stock ACLs, and the restricted half blocks everything those did not grant.

The two things a stamp used to buy are handled differently:

- **Narrowing**: the staged DLL inherits `%TEMP%`'s `NT AUTHORITY\RESTRICTED:(RX)` (the
  `RESTRICTED` SID is in every level's list), so a `GENERIC_WRITE` open still answers
  `0xC0000022` and the `dll` case keeps pinning that. On a box where `%TEMP%` has no `RESTRICTED`
  ACE the DLL would be writable — the case makes that visible, it does not paper over it.
- **Rollback**: there is no longer an SD to restore. `--keep` still decides whether the dirs stay;
  nothing outside them (no `%PUBLIC%`) is touched.

What *is* still required is that the level's **grant SID** is in its own restricted list: it is
what the token's `DefaultDacl` grants, i.e. the SID files the worker creates belong to.

Cheap and rollback-free, at the cost of granularity: a directory the user can already write is not
isolated from the worker, and a tightened parent ACL cannot be overridden per grant target.
### 5.4 Policy engine

`broker/src/policy.rs` (process layer) and `broker/src/rules.rs` (object layer). Three
outcomes: `allow` (broker opens with its own token and hands back a duplicate), `deny`
(`STATUS_ACCESS_DENIED`, no handle), `pass` (hook calls the real API under the worker token;
nothing is widened). `pass` is the default, so a missing rule degrades to "as without the
broker". First match wins; patterns are anchored, case-insensitive, and matched against the
normalized path (`rules.rs` header).

The process layer is a pid membership set plus `max_workers`. Admission is **one** policy call,
`policy::try_add_worker`, taken under the policy lock so a `can_spawn()` before and an
`add_worker()` after cannot both pass; it is used for the root worker
(`broker/src/lib.rs:spawn_worker`, after the spawn, because the pid cannot be named earlier) and
for every adopt (`broker/src/server.rs:adopt`). The member is removed again when the session ends
(`server::session`, right after `serve` returns — not a `Drop`, so it also runs on the error arm).
`--policy <file>` must exist; the implicit `policy.txt` next to the exe is bootstrapped
once (`rules::Rules::bootstrap`).

Membership is what un-clamps the process layer: until a pid is in the set, `policy::decide`
applies the foreign-process mask (`CLAMP`), which has no `PROCESS_CREATE_PROCESS`. That is why the
root worker is registered *before* the arm — the arm ends in a resume, and the worker's own first
`NtCreateProcessEx` would otherwise answer `STATUS_ACCESS_DENIED` (measured, §8).

### 5.5 Handle adoption

`ObjectOpen` carries kind, access, attributes, name, root and the create-share/options fields
(`protocol::ObjectOpenReq`, built by `hook::send_open`). The broker duplicates a relative root
out of the **worker's** handle table (`Session::dup_from_worker`) and probes that handle with
`NtQueryObject` (`objects::probe`) to learn type and name, then builds the policy key from what
the kernel says, never from the request (`Session::object_open`, `broker/src/objects.rs`
header). Security descriptors and SQOS out-parameters are not forwarded.

`OpenProcess` requests are answered from the pid table and, on allow, a handle is duplicated in.
The source handle the broker opens carries `PROCESS_DUP_HANDLE` on top of the granted mask
because `DuplicateHandle` checks the *source*; the handle the worker receives carries `granted`
only, so a caller that did not ask for `0x40` cannot duplicate from it — an open product decision
(§13.3, §14).

**Adoption of a pid is checked, not trusted.** The `Adopt` frame names a pid and nothing else, so
`spawn::adopted_ok` refuses one whose `InheritedFromUniqueProcessId` is neither the reporting
worker nor the broker, that already runs more than one thread, or that was created more than 60 s
ago (`broker/src/spawn.rs:adopted_ok`, `thread_count`). A native child legitimately has *no*
thread yet, which is why the bound is "at most one" and not "exactly one".

Admission and the adopted pid are tied together by a guard: `try_add_worker` first, then a
`WorkerSlot { keep: false }` whose `Drop` gives the slot back unless the request reached its last
line (`broker/src/server.rs:WorkerSlot`). Without it a failed adopt leaked a ceiling slot forever,
and the clamp escalation above hangs off membership. A failure *after* the arm — the child did not
report `ARMED` in time — answers `STATUS_ACCESS_DENIED` **and** terminates the child the broker
just opened, so the worker sees a failed create instead of a live, unarmed process.

### 5.6 SbxHandle

Canonical-form handle values in the *worker's* space are the mirror of the broker's table
(`broker/src/objects.rs`: a canonical value is the broker handle for the worker, and a `NULL`
root is substituted before every broker-side call). The probing happens on the broker side, not
in the hook: the hook keeps the object attributes relative and in NT form and sends them
untouched ("the broker resolves them with the kernel, not with string surgery here",
`hook::OpenArgs`). A separate `HandleProbe` frame exists (`protocol::client::probe_handle`,
`server::Session::probe_handle`) but has no client call site today — `object_open` does the
dup-and-probe itself.


Registry **creates** take a different route on the broker side: `advapi32!RegCreateKeyExW`,
handed the duplicate of the caller's root handle and the relative name. A direct
`NtCreateKey` with the caller's own `OBJECT_ATTRIBUTES` answers `STATUS_INVALID_PARAMETER` on
10.0.26200 from the very process advapi32 creates in (measured over six shapes: class
NULL/empty/"x", `TitleIndex` 0/1, OA length 0x20-0x38, attributes 0/0x40, `Disposition`
pointer/NULL), so the broker hands advapi32 the same arguments. An absolute name is split and
its parent opened with `KEY_CREATE_SUB_KEY` first (`objects::split_for_create`); the
`disposition` out-value rides back in `information` and the hook writes it only where the
caller's pointer passes `IsBadWritePtr` (advapi32 hands one that faults from the hook, measured).

The named kernel objects — events, mutants, semaphores, sections — take the same relay
(`OPEN_EVENT` … `OPEN_KEYED`): the hook sends the attributes untouched, the broker duplicates
the root, probes the type, builds the key from the kernel's name and opens or creates on its
own token (`objects::open_event` and friends). With no rule naming them they answer **Pass**, so
a `default deny` policy does not starve the loader's own events; a policy writes
`event`/`mutant`/`sema`/`section`/`keyed` lines only to restrict a namespace. A file-backed section's
file handle rides in `aux`, is duplicated for the call and closed with it.
### 5.7 Audit

Two plain-text files, no JSONL (an earlier §14 item still asks whether to leave that behind):

- the broker log `sbbroker.log` next to the exe — one line per decision
  (`Shared::log`, `broker/src/lib.rs`), with the rules file named at startup;
- the hook trace, `--hit-log` or `work\hook.log` (`broker/src/lib.rs`, `Shared.hit_log`).
  Telemetry lines (`tel`) are `{pid} {pid} {what}`, hit lines are
  `{pid} {event}{ [loader-late]}` (`hook/src/lib.rs:emit`, `hook/src/lib.rs:hit`) — one
  `WriteFile` per line.

The trace file is opened **once**, from the bootstrap, right after the handshake and before the
detours exist (`hook::log_open_once`), and every later line goes through that raw handle
(`hook::log_write`). It used to be reopened by path per line, which made every trace line depend
on a brokered `NtCreateFile`: a broker that died, a policy that did not cover the work dir, or a
nested relay could each drop the very lines the tests grep for. `LOG_HANDLE` is a plain
`AtomicUsize`, not a `File`, because `File::try_clone` (a `DuplicateHandle`) faults on a raw
`NtCreateThreadEx` thread. If the open failed, `log_write` falls back to an
`OpenOptions::append` per line rather than dropping the line.

Only one marker exists today: `[loader-late]`, appended to every hit line once
`SbxInit`'s `wait_loader` gave up — a worker armed into a loader that had not published
`Peb.Ldr` stays recognisable for the whole run instead of in one early line nobody scrolls back
to. The earlier text also carried `[ungated]`; its only writer (`ARMED_LATE` inside
`hook::wait_armed`) is gone with that function (§7).

## 6. IPC

### 6.1 Transport

One pagefile section plus two auto-reset events per worker, duplicated into the worker before
it may run (`broker/src/shm.rs:build`). The section is only reachable through the handle
duplicated into the worker, so there is no name to squat. The section handle *is* the channel.
The broker keeps the rules file path in the block for diagnostics only.

### 6.2 Framing

24-byte header `magic u32 | version u16 | kind u16 | session u64 | req_id u64 | len u32`,
payload cap 64 KiB (`protocol/src/lib.rs:HEADER_LEN`, `MAX_PAYLOAD`). Field order, endianness
and every body are written out byte by byte by `Writer`/`Reader`, so the wire is width-neutral;
pointer-sized values are pinned to 32 bits where a WOW64 child must dereference them
(`shm::pin32`).

`decode_frame` validates the magic, then the **version** (`protocol/src/lib.rs:246-249`,
`ERROR_INVALID_DATA` on a mismatch), then the kind: a peer of another build would otherwise be
decoded against this build's layout. A stale hook DLL next to a fresh broker is exactly that case
(§10) — it fails the handshake loudly instead of misreading bodies.

### 6.3 Handshake (ordering is load-bearing)

There is no key exchange: **the section handle is the capability**, duplicated into exactly one
process, so whoever holds it is the worker the session was armed for. The frame only has to be
well formed and name that process — `Hello{pid, nonce}` is the worker's first frame and the broker
refuses anything else or a `hello.pid` other than the pid it armed for
(`server::Session::handshake`, "pid catches a session and a worker that were mixed up, which the
handle alone cannot express").

`HelloAck{nonce, worker_pid}` echoes the worker's nonce and its `req_id`. The nonce is the
*worker's* (time-seeded there, mixed with the pid, `protocol::client::attach`) and echoing it is
what lets the worker reject an ack belonging to another session. The broker's own random nonce
that used to sit here was never sent anywhere and is gone (`protocol::random` no longer exists);
so are the two asserts that only compared a value with itself — the handshake now checks the
frame kind, the pid, and nothing else.

Ordering the broker enforces, in this order and no other:

1. channel built and the `InitBlock` address planted as a Detours payload
   (`shm::plant_payload`) while the child is still suspended;
2. the session thread takes the channel first (`server::Pending::bind`, "the session takes the
   channel first"), so a worker that arms inside its own loader finds a reader;
3. import patch (x64 `DetourUpdateProcessWithDllEx`, WOW64 `sbxpatch32.exe`) — see §7;
4. `ARMED` frame from the hook, bounded by `server::ARMED_TIMEOUT_MS` (15 s) on the session
   thread; `Pending::wait_armed` is the caller's own bound (10 s in `broker::spawn_worker` and
   `server::adopt`, 15 s for the 32-bit helper report in `server::helper_report`);
5. only then does the worker's application code run.

The handshake and the ARMED read are both bounded because an arm that never lands would park
the session thread on an event forever (`server::ARMED_TIMEOUT_MS` comment).

### 6.4 Handle transfer

`DuplicateHandle` from the broker into the worker, `DUPLICATE_SAME_ACCESS`, no inherit. The
worker's target process handle is a **parent** handle the broker opened with `DUP_HANDLE`
(`server::adopt`); without that bit every open answers `ERROR_ACCESS_DENIED`. The
`SbxHandle` (canonical form) is the only value the worker ever sees.

`dup_from_worker` is the only step that turns a worker-supplied number into a handle — it is
never used as a table index. Two families short-circuit the duplicate: registry predefined roots,
which are process-independent, and the whole reserved range, recognised by the canonical x64
spelling `>= 0xFFFF_FF00_0000_0000`. A 32-bit worker's value can arrive zero-extended
(`0x0000_0000_8000_0002`), so the session records `worker32` at bind time
(`spawn::child_is_32bit`) and folds `0x8000_0000..0x8000_0010` up before that test
(`broker/src/server.rs:856`) — otherwise such a root would be looked up in the worker's table,
missed and answered `pass`.

### 6.5 Failure semantics

Transport errors, a closed broker and a slot overrun all end in `BROKER_DEAD`
(`protocol::BROKER_DEAD`, latched once in `protocol::client::short_fail`); the hook then passes
the call through to the real API and logs `broker dead` once (`hook::note_dead`). `send` gives
up instead of spinning: after 64 spins on a full ring with a dead peer it returns `BROKER_DEAD`
(`protocol/src/transport.rs:send`; measured — the ninth relay into eight slots hung forever
before this).

A `PASS` action, a transport error and an unanswered request all degrade to the real call, i.e.
to whatever the restricted token allows. A request the broker *answers* is never silently widened.

**A reply waits, it does not block forever.** The client's receive is
`recv_timeout(CALL_TIMEOUT_MS)` with `CALL_TIMEOUT_MS = 120_000` (`protocol/src/client.rs:32`,
`:158`), and the endpoint implementation polls the peer every 100 ms, so a *dead* broker is
noticed immediately and only a *wedged* one ever reaches the deadline; on expiry the call fails,
the `BROKER_DEAD` latch is set from that same one place, and the worker continues under its own
token. Before the deadline, a reply that arrives is still used.

**A handler error is answered.** `serve` catches a failing handler and replies with the frame's
own failure shape — `reply_kind` (request kind → reply kind) plus `failure_body` (a decodable
"nothing happened" body per reply kind, always `STATUS_INVALID_PARAMETER` with zero handles,
`broker/src/server.rs:336-394`) — and then keeps serving. A garbled body and a handler error
therefore cost one request, not the session: the hook sees an ordinary failure reply and does not
fall back to the real API.

### 6.6 Name normalization

`paths::normalize` runs on the broker side only, on the name the request resolved to — the
`parent + relative` join, or the child name alone when it is absolute
(`broker/src/paths.rs`):

- the four namespace prefixes (`\??\`, `\\??\`, `\?\`, `\\?\`) stripped and a leading `UNC\`
  turned back into `\\`, so a name-spaced path reduces to the same key as its Win32 spelling;
- `\Device\HarddiskVolumeN\…` mapped back to a drive letter (`paths::volumes`, built once over
  `A:`…`Z:` via `QueryDosDeviceW`). `QueryDosDeviceW` returns a `MULTI_SZ`: the drive's own
  target first, then others (shadow copies), each NUL-terminated, and the trailing NULs are
  trimmed per entry before it is stored. Untrimmed, neither the `==` nor the `strip_prefix` ever
  matched and the whole map was dead — a `C:\…` rule missed every device-named open. The mapped
  tail is upper-cased with the rest, since it is taken from the original-case string while rules
  are stored upper-case;
- `\pipe\…` (compared as bytes, see below) is kept as `\??\pipe\…` instead of being treated as a
  volume;
- `.` and `..` segments collapsed, a rooted result stays rooted;
- trailing separator trimmed;
- a path that cannot be reduced yields `None`, and the caller falls back to `pass`, never to
  `allow`.

Two byte-boundary details are load-bearing because `panic = "abort"` is on in release: the
`pipe\` test is `s.as_bytes().get(..5)` rather than `&s[..5]` — a multi-byte character straddling
byte 5 (`C:\用…`) is not a char boundary and the slice panicked, taking the broker and every
worker with it — and the device tail is `s.get(device.len()..)` with the same reasoning (a device
name is ASCII, so the index is a boundary in `s` as well).

`paths::join` treats an absolute child name (leading `\` or `/`, `\??\`, `\\?\`, a UNC prefix, a
`X:` drive form, a device path — `paths::is_absolute`) as absolute and does **not** concatenate:
the kernel ignores `ObjectAttributes.RootDirectory` for such a name, so `root\child` would name
nothing and a deny rule would silently stop applying. Which combinations the kernel actually
accepts was measured with `_probe/rootmatrix.rs` rather than assumed; the broker answers by
dropping `RootDirectory` for an absolute name (`server::Session::object_open`, `let mut
open_name = None`) — sending the pair makes `NtCreateFile` answer `0xC000000D`. A root that does
not resolve at all still leaves an absolute name namable, and only a relative one falls back to
`None` (`server::Session::object_key`).

Policy matching sees this form, so `C:\Windows\System32\` and `c:/windows/system32` are one
string. Reparse points and 8.3 aliases are *not* resolved — a grant root that contains them is
documented as such (§11).

## 7. Hook DLL (`sbbroker_hook.dll`)

Both widths are the **same crate** (`hook/`), built natively for `x86_64-pc-windows-msvc` and
`i686-pc-windows-msvc` (`build.sh`). Width is a compile-time constant (`WIDTH_64`, from
`size_of::<usize>()`), and everything width-dependent is pinned next to it:

- TEB/PEB come from the segment that holds them — `gs:[0x30]`/`gs:[0x60]` on x64,
  `fs:[0x18]`/`fs:[0x30]` on i686 (`hook::current_teb`, `hook::current_peb`; reading `gs:` in a
  32-bit worker yields garbage rather than faulting);
- `Peb.Ldr` sits at `0x18` on x64 and `0x0C` on i686 (`PEB_LDR_OFF`);
- `THREADENTRY32` is 28 bytes, `UNICODE_STRING` and `OBJECT_ATTRIBUTES` are pinned per width,
  all by `const _: () = assert!(…)` layout pins (`hook/src/lib.rs:121-123`; the
  `STARTUPINFOW` pins are at `876-879`, the `PROCESS_INFORMATION` ones at `904-905`, the
  exception-record ones at `1157-1158`);
- `STARTUPINFOW`/`STARTUPINFOEXW` layouts are the same crate's own `repr(C)` types;
- the payload is always written and read as a full 8 bytes; i686 shrinks it after the read
  (`hook::native_payload`);
- the wire (§6.2) is byte-explicit, so a 32-bit hook and the 64-bit broker speak the same
  protocol; `pin32` rejects an address or handle that does not fit 32 bits;
- a `RootDirectory` goes over the wire **sign-extended** (`(oa.root as isize as i64) as u64`,
  `hook::send_open`). A predefined root is a *reserved* handle value (`0x8000_0002` for
  `HKEY_LOCAL_MACHINE` and the same family for the file pseudo-roots), which the broker
  recognises by its canonical 64-bit spelling `>= 0xFFFF_FF00_0000_0000`; plain `as u64` on i686
  turned it into `0x0000_0000_8000_0002`, which the broker took for an ordinary handle, failed to
  duplicate and answered `pass` — so no registry deny rule could apply to such an open. The
  broker folds the same range for a 32-bit session in `dup_from_worker` as a second line of
  defence (§6.4). Through kernelbase the value is a real handle anyway (measured: `root=0x114`
  for `RegOpenKeyExW(HKEY_LOCAL_MACHINE, …)`); the `reg32/hkey-root` leg (§13) is the raw form.

**Lifecycle.** `DllMain(DLL_PROCESS_ATTACH)` (`hook/src/lib.rs:DllMain`) logs `dllmain` and reads
the planted payload. Whether it then boots **inline** is decided by `InitBlock::flags` bit 0
(`INIT_INLINE_BOOT`): the block the broker plants carries the flag (`shm.rs` sets it for every
planted block, §8), so the bootstrap runs **on the thread that already holds the loader lock** —
attach, handshake, log handle, detours, ARMED, all in one path, no thread started and nothing
waited for. Then the hooks exist before the loader lets the image run a single instruction.

Two reasons the inline path is a flag and not a constant. First, a bootstrap *thread* is useless
while `DllMain` runs: a new thread's `LdrInitializeThunk` needs the same lock, so `DllMain` could
only ever time out waiting for it — that is what the removed `hook::wait_armed`/`ARMED_WAIT`
pair was for, and why the `[ungated]` marker (`ARMED_LATE`) disappeared with it. Second, a child
*of* a child used to die with `STATUS_DLL_INIT_FAILED` (0xC0000142) when its grandparent's loader
lock was still held, so the flag can be cleared per block; `protocol/src/transport.rs` still
documents that as the depth-2 case, while `shm.rs` currently sets bit 0 unconditionally and
`server::Session::adopt` states the inline path "works at any depth now" (§13.2 records the same
observation as a fix, not as a claim about the flag).

Without a payload (a child the broker could not plant into) `DllMain` only logs and returns 1;
the broker starts `SbxInit` on a remote thread once the module is mapped.

`SbxInit` (`hook/src/lib.rs:SbxInit`) is the idempotent second entry: it stores the block
address, waits for `Peb.Ldr` (10 s, `LOADER_WAIT`; a timeout is not fatal — it is recorded, logs
`arming into unready loader`, and every later hit line carries `[loader-late]`), and calls
`bootstrap` only if `BOOTED.swap(true)` says it has not run. `DllMain` uses the same guard, so
whichever path is first wins and the second is a no-op.

There is **no** `DLL_PROCESS_DETACH` handling: `DllMain` returns for `reason != 1`
(`hook/src/lib.rs:DllMain`). Detach is left to process teardown; the earlier text claimed a
full `DetourDetach` flush there.

**Bootstrap** (`hook::bootstrap`): `connecting` line, poll `INIT_BLOCK` (10 000 × 1 ms), the
init-block line, `attach` (map section, verify magic, handshake), `handshake ok`, `log_open_once`
(§5.7), `watch_crashes`, `install`, resolve `NtOpenProcessToken`, warm `CompareObjectHandles`,
`ARMED.store(true)`, `ipc::armed()`, `armed` line, then an `OpenProcess` self-test. Nothing is
logged between `ARMED` and the `armed` frame except a failure: the broker's ARMED read drops
frames that are not `ARMED`, so a posted log line first would lose its reply and block the
bootstrap thread (`hook::bootstrap`).

`install` opens a Detours transaction, enumerates the self process's threads and enrolls each
(`enlist_threads`, skipping per-thread failures and counting them), attaches the ten stubs
(`stub_open`, `stub_cpw`, `stub_create_ex`, the two file, four key and two attribute stubs) and
commits; `SBX_NOENLIST` skips the enrolment (`install`), `SBX_NOINSTALL` skips the whole
transaction (`hook::bootstrap`). The install log line names every entry and the attach status
per entry, and a failed attach re-resolves that target so the stub still forwards.

Stub shape: guard (`armed(orig)` / `enter()`), build the request, send, apply the reply,
`leave()`. `enter()`/`leave()` is a process-wide rail so a re-entrant call cannot recurse into
the broker. `hit()` keeps its own rail (`IN_HIT`) against re-entry through an allocation or a
debug-output path — logging itself no longer opens files, but the rail stayed when the per-line
open went (§5.7). `DllMain` runs with the loader lock held, so the request path never loads
anything.

### 7.1 32-bit copy (`sbbroker_hook32.dll`)

The same crate built for `i686-pc-windows-msvc`, staged by `build.sh` as
`target/release/sbbroker_hook32.dll`. Nothing differs beyond width — the width pinning in §7
is what makes that true. The broker picks the DLL from the child's own machine
(`spawn::child_is_32bit` via `IsWow64Process2`, compared against the OS's native machine, not
against the broker's), and refuses to start a 32-bit child when the 32-bit hook is missing
rather than silently loading the x64 one (`spawn::spawn_suspended`, `server::Pending::bind`).

**The injection route is not Detours' cross-bitness route.** A 64-bit Detours refuses a 32-bit
image outright: `DETOURS_64BIT` branch → `SetLastError(ERROR_INVALID_HANDLE); return FALSE`
(`vendors/Detours/src/creatwth.cpp:837-842`). Because of that the broker does **not** try
`DetourUpdateProcessWithDllEx` first for a WOW64 child and fall back afterwards — it
short-circuits: `let mut patched = skip || is32;` and a direct `shm::run_patch32` call
(`broker/src/spawn.rs:spawn_suspended`), with the same short-circuit for an adopted child in
`shm::patch_imports`. `shm::start`'s comment says it plainly: calling it first "is a guaranteed
failure and is not tried any more".

The patch itself is appended by **`sbxpatch32.exe`**, an x86 host helper that links Detours at
its own width and rewrites the child's import directory; the broker spawns it, waits on it and
maps its exit onto an error (`shm::run_patch32`). Detours' own `DetourProcessViaHelperDllsW`
is not used: it injects by runtime `LoadLibrary`, while the import entry makes the *loader* map
the hook during initialisation — detours before the first instruction instead of "somewhere
after the process runs". `DetourProcessViaHelperDllsW` appears only in the generated bindings.

Ordering consequence: the loader that walks the patched import entry only runs once the main
thread is let go, so this width is resumed *inside* the arm, before `ARMED`
(`shm::start`, `resume_main`). Application code still cannot get ahead of ARMED, because the
32-bit hook's `DllMain` runs the whole bootstrap inline while inside that same loader — that is
what closed the old gap, and it replaces the earlier "DllMain blocks 2 s until the transport
reports attached" description.

### 7.2 Native children (`CreateProcessW` / `NtCreateProcessEx`)

Some runtimes build a process themselves — image section, `NtCreateProcessEx`, then their own
`NtCreateThreadEx`. That child has no environment block and no loader yet, so there is nothing
to resolve `LoadLibraryW` from and nothing to run the loader either. Both `CreateProcessEx` and
`CreateProcessInternalW` route through the same `Adopt` handshake; the difference is carried by
`AdoptReq.native` and by where the init block comes from:

- a `CreateProcessInternalW` child has an environment, but the hook is mapped by the loader and
  `SbxInit` can be called unconditionally — the payload is what makes the arm *ordering-safe*,
  which is why `bind` plants it for **every** child, native or not
  (`server::Pending::bind`, `shm::plant_payload`);
- a native child keeps `native != 0`; it gets **no** remote thread at all — its arm is the
  import patch inside `bind` (`shm::patch_imports`), which is why that patch is unconditional
  there and only the *wait* is skipped: `server::adopt` answers **without** waiting for ARMED
  (`if !native && !pending.wait_armed(10_000)`), because a section-built child has no thread yet
  — the caller starts its first thread only after the answer, and that thread is what reaches
  `SbxInit`. The `SbxInit`/`LoadLibraryW` thread that `shm::arm`/`shm::start_native` still try to
  start is therefore expected to fail on such a child, and both places tolerate it: a live
  process keeps the failure fatal, an exit/terminating one (`STATUS_PROCESS_IS_TERMINATING`,
  0xC000010A, or an exit code already set) only logs
  `SbxInit thread skipped` / `[shm] … the child already on its way out` and returns `Ok`
  (`shm::arm`, `shm::start_native`).

The `--ex` section/thread route (`_probe/nativeparent.exe --ex`) is what `case_natex_ex`
asserts. Its `NtCreateProcessEx` is **performed by the broker**: the hook sends the section
handle and the call arguments (`ProcessFromSection`), the broker duplicates the section, checks
that the handle is a `Section` and calls `NtCreateProcessEx` on its own token — the restricted
token is refused by the call itself on most images (measured). An unusable section, a wrong
object class or an unusable parent/port handle answers `STATUS_INVALID_HANDLE` /
`STATUS_OBJECT_TYPE_MISMATCH` **with `ACT_PASS`**, so the hook falls back to the real call and a
child is never taken away by the relay; `case_natex_bogus` pins that fallback with a dead handle
(both paths end in the same status). On success the child takes the ordinary adopt tail
(`server::register_child`: job, session, patch) and comes back to the caller with exactly its
`DesiredAccess`, through the same `DuplicateHandle`-into-worker step every brokered open uses.
Both routes are green/red as recorded in §13.1.

### 7.3 Cross-width matrix

| child of → | x64 (this broker) | 32-bit (this broker) |
|---|---|---|
| x64 hook | import patch in-process, `DetourUpdateProcessWithDllEx` + `image_base_checked` | n/a — count as x64 child, route is width-driven, not parent-driven |
| 32-bit hook | `sbxpatch32.exe` (x86 host), broker resumes first (`shm::start`) | same helper, same resume, child is PE32 |

The parent's width never selects the route; `spawn::child_is_32bit` of the *child* does. A
32-bit broker is not built (only the hook and the helper exist at 32 bits), so "32→32" means a
PE32 worker forking a PE32 child and is served by the same x64 broker — covered by
`cross32_32`. Native `NtCreateProcessEx` exists at both widths and is covered by `natex`
(x64) and `natex32` (PE32 parent, PE32 native child).

### 7.4 Early boot module (`sbbroker_early.dll`, x64)

The Detours import patch is appended last, so the hook DLL's `DllMain` runs only after the
whole static import closure has been mapped. A DLL the lowbox token cannot read (a venv `.pyd`,
a CUDA DLL under the profile) therefore fails before any hook exists. `broker/src/early.rs`
closes that window: while the child is suspended at loader stage 0 it maps a **freestanding**
module (`tools/early/early.c`, `/NODEFAULTLIB`, imports only ntdll) and patches four ntdll
stubs — `NtCreateFile`, `NtOpenFile`, `NtQueryAttributesFile`, `NtQueryFullAttributesFile` —
with a 14-byte `jmp [rip+0]` + hook address. The original stub bytes are copied verbatim into
the module (the stub is self-contained; its SharedUserData address is absolute). Nothing runs
in the child before the patch, and `LdrpDetectDetour` sees the prologue and falls back to serial
loading.

The broker serves these frames **before the handshake** (`server::Session::handshake`) and while
waiting for `Armed` (`server::session`); `serve_one` is shared by both phases and by `serve`, so
any answered frame kind can arrive at any point. The hook's own file stubs are not attached on
x64 (`hook::install`, `early_owned`); the module stays the single relay for those four calls.

Failure is not fatal: without the module (or with `SBX_NOEARLY`) the hook DLL route is what it
was. Install is best-effort and logs why. 32-bit children keep the Detours/WOW64 path (§7.1/7.3);
the early module is x64 only.

Behavioural rules that keep the loader moving:

- `NtOpenFile`/`NtCreateFile` ask the broker first, so deny rules still apply to files the token
  could read itself.
- the two attribute queries call the original first and relay **only `STATUS_ACCESS_DENIED`**. A
  query is what the loader runs against files it has just mapped; a broker-side re-open from
  another process can wait on the image oplock whose owner is the very thread blocked on the
  reply. The token decides first; only a denied probe widens.
- both the early module and the hook client share one reply ring, so they serialize whole
  request/reply pairs on a lock word in the transport header (`transport::CHAN_LOCK_AT`). Without
  it each reader steals the other's reply.
- the reader's tail may never be ahead of the published head; `Endpoint::try_recv` and
  `early.c:round_trip` put a desynced tail back to the head instead of running away through empty
  slots.
- the module is not the boundary: it only relays what the broker already allowed, and every
  handle is opened by the broker on the final path (`server::Session::object_open`).

Test: `tests/run.sh early` puts a statically imported DLL in a profile directory the token cannot
read; the positive leg must load it, the `SBX_NOEARLY` leg must not.

### 7.5 Optional backends (`--backend`)

`broker` (default) puts the decision in the broker. `psec` additionally lets the OS
enforce the file policy through a Process Security Environment — the shape MXC's
ProcessContainer uses. The broker still spawns, plants the payload, patches, maps the
early module, owns the job and tears down; PSEC is extra kernel enforcement, not a
replacement for the hook.

- The spec is a PSEC FlatBuffer (via the `flatbuffers` crate, schema
  `ProcessSecurityEnvironment.fbs` v1.1) built from the policy: literal
  `file <path> allow` → `fs_read_write`, `deny` → `fs_deny`. A trailing `*` is
  stripped; a rule that still contains a wildcard is skipped rather than
  approximated.
- Gated before any child exists: API set
  `api-win-appmodel-processmodel~securityenvironment`, filesystem-deny in
  `QueryProcessSecurityEnvironmentSupport`, schema 1.1, build 26100+. A miss is a
  hard error, never a silent fallback.
- Launch is `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`; the OS
  builds the AppContainer token from the environment, so neither the broker token nor
  `CreateProcessAsUserW` is used on that path.
- Adopted children are created by the worker and are outside the broker's
  environment: they inherit the AppContainer token but not the spec. The hook stays
  in the child, which is what keeps their brokered decisions identical.
- Empty lists are legal; a version-only spec is accepted and enforces nothing.

Alternatives from the MXC study: handing the whole launch to `wxc-exec.exe` (hook
lost) and the VM/session backends (whole-sandbox, hook off). Learning mode
(`captureDenials: block|allow`, ETL decoded after exit) is the next useful step; see
§14.

Two more were considered and are deliberately **not** `--backend` values:

- **Windows Sandbox** (`windows_sandbox`, experimental in MXC): a whole VM. v2's
  mechanisms do not cross the boundary — the broker holds no child handles (shm
  pipes, debug events, the private desktop and the clipboard become RDP
  redirection), a `.wsb` mapped folder is the only policy surface (read-only maps
  give read-only, deny only outside mapped shares, no enumerate), and network is an
  all-or-nothing guest firewall. The honest shape is a deployment mode: map the exe,
  hook, helpers and policy read-only, then run sbbroker as the guest's broker, with
  the host only starting and stopping the VM. Costs: virtualization (Hyper-V, which
  conflicts with other hypervisors), a feature enable plus reboot, seconds of boot
  per sandbox, best-effort teardown, one VM per logon. This host has it enabled
  (`WindowsSandbox.exe`, `HvHost`/`vmcompute` running).
- **WFP**: not a file backend but a *network* axis (`fwpuclnt.dll`,
  `FWPM_LAYER_ALE_AUTH_CONNECT`). `ALE_PACKAGE_ID` is exact but needs a package SID
  the restricted token lacks; `ALE_APP_ID` is one image path and misses children.
  `ALE_USER_ID` is **not** user-SID equality but an access check against a security
  descriptor, and on a restricted token both halves (normal and restricting) must
  pass, so restricting SIDs only narrow: a constant SD either withholds the normal
  half (matches nothing) or grants it (matches the user's own processes too). The tag
  has to be a SID in the token's *normal* half that other processes lack, which needs
  `NtCreateToken` (or a package SID). It needs a dynamic session owned by the broker
  so teardown survives a crash, and DNS is the hard part. Not needed while the socket
  hook carries `--net` (§7.6).

  How a per-run block would actually be built, if wanted: keep the real user as
  User/Owner and mint a per-run `S-1-5-21-…` **group** SID, enabled in `TOKEN_GROUPS`
  (`SE_GROUP_ENABLED | SE_GROUP_MANDATORY`); `TokenPrimary`, a fresh
  `AllocateLocallyUniqueId` authentication id, all privileges disabled, a default
  DACL granting the real user. The User being unchanged keeps `HKCU`, the profile and
  the identity APIs intact; only the group is unknown to LSA. If the deny-by-default
  half is kept, `CreateRestrictedToken` must also carry that SID in its restrict list,
  because the SD has to pass both halves; build the SID by copying it into a buffer,
  since the convert-from-string path is rejected there on this build (`token.rs`). The filter is a block on the ALE connect
  layers with one `ALE_USER_ID` condition: a self-relative SD whose DACL grants the
  group `FWP_ACTRL_MATCH_FILTER`; the engine runs an access check, not SID equality,
  and a true condition only lets the action arbitrate.

  Privilege gate: `SeCreateTokenPrivilege` is held by SYSTEM, not by an elevated
  administrator, so `NtCreateToken` from the broker answers
  `STATUS_PRIVILEGE_NOT_HELD` until it duplicates a SYSTEM token with its
  `SeDebugPrivilege`, impersonates it on the calling thread, creates the token and
  reverts. No reachable SYSTEM token is a hard failure — the axis fails closed. The
  SID must not collide, and both the token and the filters are per run (the filters
  die with the dynamic session).

### 7.6 Network gating (`--net`)

WFP wants a package SID (`ALE_PACKAGE_ID`); this token has none, and keying on
`ALE_APP_ID` covers only one image, never children, and shares between concurrent
same-image workers. The decision point is therefore the **socket stub**, exactly
like the file stubs: the broker decides, in-process hooks only carry the verdict.

- Hooked: `connect`, `WSAConnect`, `sendto`, `WSASendTo`, `getaddrinfo`,
  `GetAddrInfoW`, `DnsQuery_W/A/UTF8`. Without `--net` none of them is attached
  (`INIT_NET` in the init block gates both install and every stub).
- Policy: `net <host|ip>[:port] allow|deny` and `net default allow|deny`
  (default deny), first match, anchored `*` glob, port equal when the rule has
  one. `[::1]:443` is the v6 form.
- The broker answers `allow`/`deny`; the hook answers `WSAECONNREFUSED` or
  `EAI_NONAME`. An allowed name's addresses are cached with the rule's port
  (60 s, 256 entries) and an allowed address likewise, so a name rule covers the
  connects that follow it. Loopback is allowed without a broker round trip.
- Fail-closed: unknown subject kinds deny; a dead broker denies the call. A
  `net`-less policy under `--net` therefore blocks everything but loopback.
- Limits: `ConnectEx` (via `WSAIoctl`) and raw `\Device\Afd` IO bypass the stub;
  `GetAddrInfoExW` is not hooked. Name allow/deny is proven end to end with
  `localhost`; external names additionally need the sandbox's DNS path, which
  fails here even with no hooks installed (separate, pre-existing).

### 7.7 Rust API (`start` / `Session`)

Embedders call `sbbroker::start(Config)` and get a `Session` back; `sbbroker.exe`
is a thin CLI over exactly the same `start` plus a wait.

- `start` returns once the root worker is spawned and every gate (policy, WFP)
  passed; any failure returns `Err` and purges the run's directories.
- `Session::pid`, `Session::wait(Option<Duration>)` (`Some(code)`, or `Ok(None)`
  after the timeout), `Session::close`. `wait` keeps pumping GUI messages and the
  clipboard while it blocks, as the CLI always did.
- Dropping the session terminates the job first (else the root), so server
  threads end, then closes the root handle and the job object. The stage/work
  dirs are purged unless `Config::keep`, the user's desktop is handed back, the
  proxy window is destroyed and the WFP gate (dynamic session included) drops.
- `wait(Some(..))` that times out leaves the session live and clears the clip
  signal, so a later `wait` or drop is safe.
- `Config::assets` names the install directory (hook DLLs, early module, patch
  helper); `None` uses the running exe's directory, where `sbbroker.log` (opened
  for append) and the implicit `policy.txt` live too. Dirs, keep and the purge
  list are per session, so two live sessions do not clobber each other.
- `Config` is the whole surface — image, args, cwd, `policy: Option<PathBuf>`,
  `level` (`token::Level`), `net` (`Off`/`Api`/`Wfp`/`Both`), job limits, `keep`.
  The CLI flags and `SBX_*` variables only prefill it.
- `Wfp` and `Both` return the gate's elevation error on an unelevated host;
  nothing is spawned (`start` fails closed).

## 8. Child spawn## 8. Child spawn

Two shapes, one sequence. `CreateProcessInternalW` (kernelbase — what every `CreateProcess*`
funnels through) and `NtCreateProcessEx` are both hooked (`stub_cpw`, `stub_create_ex`); the
hook forces `CREATE_SUSPENDED`, reparents by `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` so the
*broker* is the creator (`hook::broker_handle`), calls the original, sends `Adopt{pid}` and
resumes only after the reply — except when the broker itself already released the main thread
from inside the arm (x64 only, `EARLY_ARM_PROBE`; the broker records it in `main_resumed` and
then skips its own resume, `broker::spawn_worker`, "resume ordering violation"). The hook's own
`ResumeThread` is unconditional and simply finds the thread already running in that case. The
earlier text described a `Fork{app,cmdline,cwd}` frame the hook sends first; that frame is still
served (`server::serve`, `Kind::Fork`) but the hook never sends it — admission happens inside
`adopt` (`server::adopt`, `policy::try_add_worker`, §5.4/§5.5), and the process-create deny
answer is the adopt refusal.

**A caller may pass a `NULL` `lpProcessInformation`.** `CreateProcessW` validates it away (87,
measured), but `CreateProcessInternalW` accepts it and then keeps nothing — so the stub could not
learn the pid, the child came up suspended and stayed that way (no adopt, no resume). The stub
substitutes a local `PROCESS_INFORMATION` when `pi` is null, adopts and resumes with it, and
closes both handles again; the caller's own `pi` is untouched (`stub_cpw`, `caller_pi_null`). The
`cpwnull` case pins it (§13).

**The reparent is not free, and `stub_cpw` pays for it in two places.** A child created through
the broker inherits the *broker's* handles, so the caller's `StartupInfo` std handle *values* are
numbers that do not exist in the child: the CRT's `_ioinit` then fails and the child dies with
`STATUS_DLL_INIT_FAILED` (0xC0000142) before any hook code runs, worst case on `cmd.exe` as a
grandchild. The stub therefore rewrites all three std slots with the broker's own dups, which the
broker keeps open and inheritable for its whole life and passes in `InitBlock.std_in/std_out/
std_err` (`shm::broker_std_dups`, `protocol::transport::InitBlock`). And a process whose std
handles point at a pipe still needs a console of its own, or the same console setup fails; the
stub adds `CREATE_NO_WINDOW` (`hook/src/lib.rs:24-29`) — a private console
with the window hidden, because `CREATE_NEW_CONSOLE` would put a window on the desktop for every
child of every sandboxed program. Both are measured: the flag changes the timing enough that
`natex` went 5/5 red on the arm's `SbxInit` thread creation until that failure became tolerable
(`shm::arm`: a terminating child is not an error, §7.2), and the `chain` case asserts the whole
shape end to end (`tests/README.md`).

`stub_cpw` reparents only when the caller did not bring its own attribute list
(`flags & EXTENDED_STARTUPINFO`) and the broker handle is available; otherwise it passes through
with `EXTENDED_STARTUPINFO_PRESENT` untouched. It also fixes the extended-startupinfo flag the
caller left inconsistent (`EXTENDED_STARTUPINFO_PRESENT` may only be set when `si` really is a
`STARTUPINFOEXW`; it used to be OR-ed in unconditionally and a plain `STARTUPINFOW` caller then
had kernelbase read a list pointer from memory behind its own structure). A failed reparent is
logged (`reparent attempt failed:<err>`) and retried once without reparenting, with the caller's
own attributes and the caller's `inherit` value. When reparenting succeeds, `bInheritHandles` is
passed as 0 — the child gets the three explicit std handles and nothing else inherited — and the
attribute list is deleted again, with `SetLastError(0)` restored so the caller does not read a
leftover error from the attribute APIs as the outcome of its `CreateProcessW`.

Children are adopted, not created, by the broker, and the ordering below is load-bearing for the
same reason: an armed worker runs its own code.

Broker side, in order (`broker::spawn_worker` for the root worker, `server::Session::adopt` for a
child):

Admission (`policy::try_add_worker`, ceiling *and* membership in one call) → create suspended (+
job assign inside `spawn::spawn_suspended`) → arm (`server::arm`: section, events, `InitBlock`,
`plant_payload`) → bind (x64: import patch; WOW64: `sbxpatch32` + resume) → job assign (children,
`server::adopt`) → `pending.wait_armed` (10 s; skipped for a `native` child, §7.2) → resume →
`wait_exit(1500)` → `drain_stdout(1500)`.

The root worker is admitted *after* its spawn (the pid cannot be named earlier, so a refusal costs
a spawned-then-killed child) and **before** the arm; an adopted pid is admitted *before* its
`OpenProcess` and guarded by `WorkerSlot` (§5.5). Both are early on purpose: the arm ends in a
resume, and until the pid is a member the policy applies the foreign clamp, whose mask has no
`PROCESS_CREATE_PROCESS`.

**Why `add_worker` runs before the arm.** The arm ends with a resume, so the worker's own code can
call `OpenProcess` on itself while the broker is still inside `inject`. Until the pid is in the
policy's worker set the foreign-process clamp applies
(`QUERY_LIMITED|QUERY_INFORMATION|VM_READ`), which carries no `PROCESS_CREATE_PROCESS`, and the
first `NtCreateProcessEx` of a section-built child then answers `STATUS_ACCESS_DENIED`
(0xC0000022). Measured: the worker's own `OpenProcess` was granted `0x410`, the relayed
`process` open answered `c0000022`; the same probe against a pseudo-handle parent gets `0x0`
(`broker/src/lib.rs:spawn_worker` comment). `server::adopt` registers the adopted pid before it
arms for the same reason.

**Root worker vs. children.** The root worker is created by the broker itself
(`spawn::spawn_suspended` under the restricted token, `CreateProcessAsUserW`), the ceiling applies
to it too. Children are created by their parent and adopted.

**Argument quoting.** The broker builds the root worker's command line itself
(`broker::cmdline_for` / `broker::append_arg`, `broker/src/lib.rs`) with the
`CommandLineToArgvW` rule: quote only what needs it, double every backslash run that precedes a
quote, and double a run that ends the argument so it cannot escape the closing quote. Joining
argv with single spaces instead split an argument that carried quotes of its own — `forktest32`
then saw `childopen.exe` plus two more words instead of one command line, the child ran without
its log path and the `cross32_64`/`cross32_32` cases lost their evidence.

`CREATE_DETACHED` is set for the root worker (`spawn::spawn_suspended`) so it gets no console of
its own — with the console left on, roughly every second `cmd /c echo HI` start died with exit
code 1 before a single brokered call, and `CREATE_NO_WINDOW` only got 4/6 where detached got 6/6
(measured; `spawn::spawn_suspended` comment). The two console knobs exist for the `console` case
only and choose between the other two flags rather than adding one: `SBX_NOWIN` sets
`CREATE_NO_WINDOW` (console, window hidden), `SBX_CONSOLE` sets no console flag at all (console
kept), and with neither the default is `CREATE_DETACHED`. `CREATE_NEW_CONSOLE` is not set by the
broker anywhere; only the hook's `CREATE_NO_WINDOW` is defined in the hook, and
`CREATE_NEW_CONSOLE` there is a commented `#[allow(dead_code)]` constant.

**Inherit hygiene.** `bInheritHandles = 1` is required (stdin duplicate + stdout pipe) and the
handle-list route is unusable on this build (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` with a restricted
token is rejected with 87 on every spawn), so every other inheritable broker handle reaches the
worker and, from there, every descendant. `InheritGuard` clears `HANDLE_FLAG_INHERIT` on the
broker's own std handles and any other inheritable handle for the duration of the create call
and restores on drop; `SPAWN_LOCK` serialises that window so a storm of spawns cannot see a
sibling's restored flags (`spawn::InheritGuard`, `SPAWN_LOCK`). `SBX_NOSTD` skips the whole std
dup block (the child then gets no `STARTF_USESTDHANDLES` at all) and `SBX_STDOUT_FILE=<path>`
replaces it with one broker-opened file for stdout *and* stderr, stdin still duplicated — both
are diagnosis switches, not modes.

**Orphan-dup close.** The dup loop leaves inheritable duplicates of the caller's stdout/stderr
in `si`; the pipe replaces both, so those duplicates are closed before the create
(`spawn::spawn_suspended`, the `orphans` block). Leaving them open handed the calling shell's
pipe to every worker and descendant, and a capture (`out=$(sbbroker … 2>&1)`) then never
reached EOF while `timeout` only bounded the broker. `si.std_input` keeps its inheritable
duplicate on purpose — it is the only other handle the child needs.

**Stdout pump + drain.** Worker stdout is a pipe the broker reads on its own thread; `STDOUT_LIVE`
is true while that thread owns the read end, and `spawn::drain_stdout` waits (bounded) for it to
reach EOF. Without it a worker that prints and exits at once (`reg.exe` on a denied open) lost
its last line to the broker tearing down first.

**Image base.** `spawn::image_base` walks the child's address space with
`NtQueryVirtualMemory(MemoryBasicInformation)` and takes the first committed `MEM_IMAGE` region
whose header is a real, non-DLL PE of the child's machine; `image_base_checked` then verifies
`MZ` + machine + not-a-DLL and retries (2 s) instead of trusting a PEB read. The PEB route
answers `ERROR_PARTIAL_COPY` often enough on a suspended restricted child that callers ended up
patching 0, and the offset needed there is a `PEB64` offset read by a 64-bit reader
(`PEB32.ImageBaseAddress` is `+0x08`). Class 37 `ProcessImageInformation` is *not* usable — it
carries no `ImageBase` (the earlier text and `HANDOFF` §8.3 said it did).

**Main thread.** `shm::main_thread` snapshots the pid's threads (`TH32CS_SNAPTHREAD` filtered by
owner), sorts the tids ascending — the lowest is the one `CreateProcess*` made — and returns the
first handle it can open (`THREAD_SUSPEND_RESUME|GET_CONTEXT|QUERY_INFORMATION`). A tid can be
gone again by the time it is opened even though the process is alive, and one dead entry used to
fail the whole adoption (measured in `chain`: `OpenThread(45700): 87 … child killed,
creates=0`). A native child has no thread at all when it is adopted, which is why the wait in the
reply is conditioned on `native` (§7.2) — not why the lookup is written defensively.

**Module wait.** `shm::wait_module` polls the child's module list (i686: PEB list by leaf name
via `spawn::wow64_module`; x64: `EnumProcessModulesEx` by suffix) *and* whether the loader has
published `Peb.Ldr`, under one 10 s deadline (`shm::STAGE_TIMEOUT`). The timeout message names
the stage that stayed empty (`wait_module`'s `'{stage}' timed out after … ({why})`).

**Planting.** `shm::plant_payload` copies the 8-byte block address into the child with
`DetourCopyPayloadToProcess` and the fixed `protocol::NATIVE_PAYLOAD` GUID; the child reads it
back in `DllMain` (`hook::native_payload`). The payload wins over the environment variable
(`SBX_PIPE_BASE`-derived channel lookup is gone; the block now *is* the channel description) and
cannot be spoofed by the child.

**Purge on the error path** — see §5.1: `PURGE_DIRS` is filled before the token exists, and
`run` removes it on `Err` unless `--keep`.

**Handles close on the error path too.** Every handle `spawn_suspended` only opened for one child
— the std pipes and the duplicates the launch replaced — goes through `spawn::close_child_handles`
(`owned`, plus the two pipe ends when the pump never started); a survivor is inheritable, so it
would be handed to the next worker as well. `shm::build` has the same shape by a different
mechanism: the section handle, the mapped view and both events are held by a `BuildGuard` that
unmaps and closes on `Drop` unless the last line armed it, because the four handles only pass to
`Chan` there and a still-mapped view keeps the section alive even after its handle is gone (a
section nobody holds a handle to is the only thing that actually frees it). Measured before the
fix: 114 → 264 handles over 50 failing spawns.

## 9. Footprint (disk, registry, profile)

What a run touches, and who removes it. "Owned" = created by the broker for this run.

| Artifact | Path | ACE / owner | Removed |
|---|---|---|---|
| stage dir | `%TEMP%\sbx-stage-<pid>` (`acl::stage_dir`) | a SACL Low label (`acl::label_low`, §5.3); owned | end of run, error path, unless `--keep` |
| hook trace | `--hit-log`, default `work\hook.log` (`broker::run`) | work dir stamped when a log dir is granted; owned | with the work dir |
| work dir | `%TEMP%\sbx-work-<pid>` (`acl::work_root`) | stamped, owned | end of run / error path, unless `--keep` |
| broker log | `sbbroker.log` next to the exe (`broker::run`) | inherited DACL; **not** purged | never (overwritten per run) |
| staged hook DLLs | stage dir, both widths + `sbxpatch32.exe` (`acl::stage_hook`, copy of `target/release/…`) | inside the stamped stage dir | with the stage dir |
| `policy.txt` | next to the exe, only when `--policy` is not given (`rules::Rules::bootstrap`) | inherited DACL | never |
| AppContainer profile | none any more: no profile is created, `%LOCALAPPDATA%\Packages` is not written | — | — |
| registry | nothing. No `TokenDefaultDacl` key, no policy key, no `HKLM` write; the profile's registry side is the OS's | — | — |

No `--stage` / `--work` flags exist: `acl::STAGE_DIR` / `acl::WORK_DIR` are `OnceLock`s whose
doc comments name those flags, but `broker::parse_argv` neither parses nor sets them, so the
paths above are always the per-pid defaults. `SBX_STAGE_DIR` moves the stage dir for a debugging
session; it is the only environment override.

`acl::claim_stage` (`broker::run`, before the ACE is stamped) hands back an empty dir. Pids are
reused, so a later run can inherit the stage dir of an earlier one whose hook DLL is still mapped
by a survivor; the copy would then fail with `ERROR_SHARING_VIOLATION`. The dir is cleared, and
when that fails a numbered sibling (`…-r1`) is pinned in `STAGE_DIR` instead, so the 64-bit hook,
the 32-bit hook and `sbxpatch32.exe` still land in one directory. Measured on a deliberately
locked dir: three runs, three rotations to `-r1`, worker armed every time.

Nothing of the broker's own is left behind by a clean or a failed run — the stage/work dirs are
per-pid temp dirs and are purged (§5.1).

```
sandbox-broker-v2/
  Cargo.toml            workspace (broker, hook, protocol)
  DESIGN.md             this file
  protocol/src/lib.rs   frames, kinds, structs, SbxInit export index
  protocol/src/transport.rs  shared ring, InitBlock, peer handle
  protocol/src/client.rs     hook side of the ring, DEAD latch
  broker/src/main.rs    18-line CLI wrapper (`Config::from_env` → `run`)
  broker/src/lib.rs     `Config`/`parse_argv`, `run`, PURGE_DIRS, argv quoting, rules bootstrap
  broker/src/token.rs   §4 recipe
  broker/src/acl.rs     §5.3 stamper, stage/work dirs
  broker/src/policy.rs  §5.4 process layer, ceiling
  broker/src/rules.rs   §5.4 object layer, rule file
  broker/src/paths.rs   §6.6 normalize
  broker/src/objects.rs §5.5 probe + broker-side open
  broker/src/server.rs  §6 server side, adopt, arm
  broker/src/shm.rs     §6.1/§8 channel, plant, patch, module wait
  broker/src/spawn.rs   §8
  broker/src/relay.rs   §15 staged jobs (served, unused)
  hook/src/lib.rs       §7
  tools/patch32/        sbxpatch32.exe (x86 import-patch host)
  tests/run.sh          §13 automated legs
  tests/README.md       §13 scenarios and prerequisites
```

## 10. Build & run

`bash build.sh` → `sbbroker.exe`, `sbbroker_hook.dll`, `sbbroker_hook32.dll`,
`sbxpatch32.exe`. The cdylib carries the `[lib] name = "sbbroker_hook"` so cargo writes the
file the broker loads; the x86 artifact is built as a second `-p hook` target and copied next
to it as `…hook32.dll`. The broker crate is `[[bin]] sbbroker` **and** `[lib] name = "sbbroker"`
(`libsbbroker.rlib`), so `target/release/sbbroker.exe` — the path `build.sh` and the tests use —
stays what it was while the same file is also the library entry (§14). Both Detours widths must be
built once, from `sandbox-broker-v2`:
`'C:\Windows\System32\cmd.exe' /c ..\_artifacts\gate\build32.bat` (vcvarsall x86 + nmake in
`vendors/Detours` — `build.sh`'s header comment spells the same path without the leading `..`
even though `_artifacts` lives one level up at the repo root), and `tools/patch32/build.bat`
builds the helper (`build.sh` runs it when
the exe is missing). Plain `cargo build` never refreshes the 32-bit hook.

A stale hook DLL is the failure mode of the day: it still loads and runs, it only misses
whatever changed.

`sbbroker.exe --policy rules.txt --cwd C:\Windows\System32 cmd.exe /c dir` — options first;
the first bare argument is the app, every later argument goes to it. `--` **is** honoured as an
end-of-options marker (`broker::parse_argv`, `after_dash`), contrary to the earlier text: the very
next token becomes the app even when it starts with `--`, and everything after it is an argument.
After the app, no token is interpreted at all.

Two syntax errors are refused instead of guessed (`Config::from_argv` → `Err`, `main` exits 1):
a flag at the end of the line has no value (`"{flag} needs a value"`), and an unknown `--flag`
*before* the app is a typo far more often than an app name — a single-dash token stays an app,
because no short options exist (`other if other.starts_with("--")`). A flag whose value merely
looks like a flag (`--cwd --root`) still gets it: the grammar cannot tell the two apart.

Flags: `--policy <file>`, `--root <dir>`, `--cwd <dir>`, `--dll <file>`, `--keep`, `--probe`,
`--plain`, `--nojob`, `--hit-log <file>` (default `work\hook.log`). `--nojob` and `--hit-log`
exist because the POSIX shell in front of the tests
forwards only a whitelist of environment variables to a Windows child — `SBX_*` variables are
silently lost, a flag always arrives.

`--plain` starts workers with the broker's **own** token instead of a restricted one, so an
unmodified system dir can be read and the job/ACL experiments run without policy noise. It is a
debugging switch, not a mode: gating still happens, but everything the restricted half would deny passes
anyway.

Debug switches, all read as environment variables (never flags — the POSIX shell in front of the
tests forwards only a whitelist, so a variable set in the shell does *not* reach the Windows
broker, which is exactly why `--nojob` and `--hit-log` exist as flags too). Broken down by
reader, and that is the whole list:

- read by the **broker** (`broker/src/lib.rs`, `spawn.rs`, `token.rs`, `server.rs`):
  `SBX_NOTOKEN` (NULL token = the broker's own), `SBX_NOPATCH` (skip the import patch),
  `SBX_NOINJECT` (skip the remote `LoadLibraryW`), `SBX_LATE_INJECT` (prepare the injection
  buffer while suspended, resume, inject only then), `SBX_DLL_AS_IS` (use `--dll` unstaged and
  unstamped), `SBX_DUMP` (print the child's import table after exit), `SBX_NOENV` (pass no
  environment block), `SBX_NOSTD` (no std handle dups, `spawn::spawn_suspended`),
  `SBX_STDOUT_FILE` (one file instead of the stdout pipe), `SBX_NOWIN` (`CREATE_NO_WINDOW` for
  the root worker), `SBX_CONSOLE` (no console flag for the root worker);
- read by the **hook**: `SBX_NOINSTALL` (skip the whole Detours transaction), `SBX_NOENLIST`
  (skip thread enrolment in the transaction), `SBX_HIT_LOG` (trace path — the broker sets it;
  without it the hook falls back to `%TEMP%\sbxhook-<pid>.log`, `hook::log_path`),
  `SBX_NOBOOT` (do not bootstrap at all — the child stays unbrokered) and `SBX_NOREPARENT`
  (no `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, the child keeps the worker as its parent);
- written into the worker environment and **read back by nothing** today: `SBX_PIPE_BASE` and
  `SBX_PKG_SID` (`protocol::ENV_PIPE_BASE` / `ENV_PKG_SID`), plus `SBX_HOOK_DLL` and `SBX_STAGE`
  (`spawn::environment`). `SBX_PIPE` is only *filtered* out of the inherited environment
  (`spawn::environment`) and set by nobody since the pipe went.

Gone with the strip, nowhere in the code any more: `SBX_NOWAIT` (there is no in-`DllMain` wait
left to skip, §7), `SBX_NEWCONSOLE`, `SBX_NOREPARENT` and `rawmark`.

The broker hands the worker: a rebuilt `PATH` with the hook directory and System32 first, plus
`SBX_PIPE_BASE`, `SBX_PKG_SID`, `SBX_HIT_LOG`, `SBX_HOOK_DLL` and `SBX_STAGE` — the last one is
the *hook's own directory* (the stage dir), not a separate place (`spawn::environment`); a
native child probe copies the child image there when it can write, and
`_probe/nativeparent.exe --ex` switches it to the section/thread route for comparison. Inherited
`SBX_*`/`PATH` entries are dropped and rebuilt.

## 11. Residual risks (v2)

| Risk | Effect | Mitigation / later |
|---|---|---|
| Pre-existing handle reuse | Worker keeps using a handle the broker already opened; no re-check | accept; the broker never opens writable handles outside grants |
| Non-hooked `Nt*` paths | Sections, events, mutants still open with the worker token only | the restricted list + Low deny most; later phases add the remaining object classes |
| Name invented by the hook | Policy matched on a name the caller controls | root handles are probed with `NtQueryObject` from the worker, then normalized (§5.6) |
| Rule file tampering | A worker that can write the file changes its own policy | bootstrap file next to the exe, outside every grant by default |
| Same-SID processes | Anything holding the worker restricted SIDs can open the stage/work dirs | accept; both are per-pid temp dirs and purged |
| Reparse points / 8.3 | A grant root containing them compares unequal to the resolved name | documented, not resolved (§6.6) |
| WOW64 | 32-bit leg is the newest code: helper, resume-before-arm, PEB list | its own hook width, own helper, own cases (§13) |
| Fork fidelity | the child's own `NtCreateThreadEx` is still not hooked (the section itself is handed over and the process is brokered, §7.2) | v2 targets `CreateProcess`-style forks; thread enumeration stays the caller's |
| GUI | `WinSta0` and the `Default` desktop grant `S-1-5-12` full access on stock 10.0.26200, so a worker gets a station, a desktop and a visible window at every level (`gui` case); nothing writes a DACL | works on the shared desktop; private desktop and hWnd brokering are not implemented |
| Handle leak in broker | Long-lived worker grows the broker table | duplicates are closed by the worker; table is per-session and torn down |
| Adopt identity is heuristic | `adopted_ok` checks parent, thread count and age, so a foreign process that happens to match can still be adopted, and a slow (`>60 s`) legitimate child is refused | accept (§5.5); the harder properties would need a pid *and* a kernel namespace check the frame does not carry |
| No `PROCESS_DUP_HANDLE` by default | A caller that opened a pid for reading only cannot duplicate from that handle and must `OpenProcess` again (a second, separately decided open) | accept for now — open product decision (§13.3, §14) |
| Dead relay family in the wire | Kinds 11–18 and `relay.rs` are maintained but never exercised end to end by a caller; a break would go unnoticed | removal recommended (§13.3, §14); until then `helper_report` still has the 15 s bound and its own case-free path |
| Spawn error paths | Each failing spawn used to leak four handles plus a mapped view | `BuildGuard` / `close_child_handles` (§8); measured 114 → 264 handles over 50 failing spawns before, flat after |

## 12. Why the hook is not the security boundary

Every forwarded handle is *created by the broker token*, so the kernel's access check already
ran against the supervisor's rights, not the worker's. A bug in the hook can only turn a
denial into an error, never into a wider right — except where policy itself is too generous;
that is why the policy table is small and clamped (§5.4).

The one place the hook *is* load-bearing is ordering: if application code ran before ARMED, its
first child-process call would pass through unhooked and the child would never be adopted. That
is the whole of §8 and §17.

## 13. Test matrix

`tests/run.sh` automates all 23 cases (`bash tests/run.sh`, or one case by name, `--list` for
the names). Every case rewrites the policy file it needs and asserts on the **worker's** output,
never on the broker's own log — a broker that logs `ALLOW` while the worker still fails is a
failing case. Cases run **one at a time**, and never from two suites at once: `cleanup()` kills
every `sbbroker.exe` (and every process that has a hook DLL mapped) box-wide between cases, so a
concurrent run loses its broker to the other run's cleanup. The probe directory is derived from
the script's own location (`PROBE=$( (cd .. && pwd -W …) …)/_probe`, with
`D:/sandbox-broker/_probe` as the fallback), so a checkout works wherever it sits.

Bitness is in the case names: `cross64_32` is an x64 worker forking a PE32 child, `cross32_64` a
PE32 worker forking an x64 child, `cross32_32` both 32-bit. Their regression value is the
crossing itself — a 64-bit Detours cannot patch a WOW64 child (§7.1) and a 32-bit handle must
not be written as a 64-bit value.

| Case | What it asserts |
|---|---|
| `chain` | worker forks a forktest child which forks a grandchild: `create=1 err=0` twice, both children reparented to the broker |
| `gate` | control denied on the bare token; `allow` rule makes the broker grant; `deny` rule beats the token; and the `rooted` leg (`rootopen.exe`, exact rules) — a root handle plus an *absolute* name must open, and a `deny` on that name must still apply |
| `reg` | `reg.exe` reads `ProgramFilesDir` through an `SbxHandle`; a `reg … deny` rule answers `Access is denied` |
| `ceiling` | `max_workers 1`: the second create fails with `create=0 err=5` |
| `storm` | 8 concurrent launches under `max_workers 16`, all 8 created |
| `kill` | broker killed mid-run, and the kill must land while it is still alive (`taskkill` had to kill it): the worker finishes its remaining opens on its own token and the hook logs `broker dead` |
| `bigframe` | a 32700-char component (65408-byte NT name) is brokered end to end and answered `0xC0000033` |
| `dll` | hook DLL moved away: non-zero exit, `hook dll not found`, no worker; then `wrotestage.exe` must find the staged DLL **not** writable by the worker (`write st=0xC0000022`) |
| `win32` | PE32 worker: 32-bit hook staged, `is32=true`, armed, `width=32`, allowed open returns a handle that `fits32`, denied open answers `0xC0000022` |
| `win32_loop` | the same `win32` round 10×, reported n/10; fails unless 10/10 |
| `natex` | `CreateProcessW` route: armed, child created, `cpw: adopted`, all detours installed, child loader opens brokered, child exits 7 |
| `natex_ex` | `--ex` section/thread route: section + process created, `cpex: adopted`, all detours installed, loader opens brokered — and the child's exit code is asserted **as measured**, `3221225794` (`0xC0000142`), because the route lets the child arm and then fails in its loader (§13.3) |
| `natex32` | `natex` with a PE32 parent and a PE32 native child — the 32-bit leg |
| `cross64_32` | x64 worker forks `probe32.exe`: child `dllmain` + `armed`, no loader timeout, both child opens brokered with `fits32=true` |
| `cross32_64` | PE32 worker forks `childopen.exe` (x64): child `dllmain` + `armed`, no loader timeout, child reports `width=64` and its open is brokered |
| `cross32_32` | PE32 worker forks `probe32.exe`: same legs, child reports `width=32` |
| `attr32` | PE32 worker issues both attribute queries through the guard: each is relayed (`CF entered`), answers `st=0x0` with attributes set, and neither out buffer (40 / 56 bytes) overruns its canary; worker stays armed |
| `reg32` | PE32 worker's registry probe opens through a real root `SbxHandle`, allowed and denied; the `hkey-root` leg then hands a raw Win32 `HKEY` (`0x8000_0002`) to `NtOpenKey` as `RootDirectory`, which the hook sign-extends and the broker folds, so a `reg` deny applies to it |
| `console` | the same chain in three console situations (`pipe`: broker as `run.sh` starts it; `shown`: `SBX_CONSOLE=1`, root worker with a visible console; `hidden`: `SBX_NOWIN=1`, root worker without any console): the chain must survive each, and the grandchild must never own a *visible* window — `visible=-1 console=0` (no console) and `visible=0` (hidden console) both pass, `visible=1` fails |
| `purge` | a run must remove its own `sbx-stage-*`/`sbx-work-*` pair and leave none behind |
| `keep` | the mirror image: with `--keep` both dirs must still exist after the worker exits (they carry `hook.log` and the staged DLL), and the case removes them again |
| `cpwnull` | `CreateProcessInternalW` called with a `NULL` `lpProcessInformation` (`cpwnull.exe`): the call must succeed and the child must still be adopted, resumed and run — the stub keeps its own `PROCESS_INFORMATION` for that (§8) |
| `netwfp` | kernel WFP enforcement, `--net-mode wfp` (needs elevation, skips otherwise): loopback/DNS pass, an IPv4 connect is blocked; with `SBX_NO_SYSTEM=1` the broker fails closed without spawning |
| `api` | the Rust API through `examples/apitest`: `start` hands back a session with a pid, `wait` yields 0 for an allowed IPv4 connect and non-zero for a denied one, (elevated) a WFP start without a system token fails before any spawn, and a dropped, unwaited session's process is gone with its stage dir |

Prerequisites (once): the x86 Detours build, `sbxpatch32.exe`, and the `case_gate` secret
(`%PUBLIC%\sbxsecret.txt` with the `ALL APPLICATION PACKAGES` ACE removed) — see `tests/README.md`.

### 13.1 Measured status (2026-11-16, after the robustness pass)

All 21 cases green in two full matrices run **one case at a time**, each a single uninterrupted pass (`_artifacts/fix/matrixG.txt` and `matrixH.txt`: 109 PASS, 0 FAIL, 21 of 21 cases `rc=0`
each, started 17:21 and 17:54), `chain` clean ten times in a row (`_artifacts/fix/chain10.txt`:
30 PASS, 10/10 rounds, all `rc=0`), `win32_loop` 10/10 rounds in both matrices. Leg counts differ
per case (2–12; `win32_loop` alone is 52 per matrix). The driver that produced the artifacts is
`_artifacts/fix/matrix.sh`; it computes a per-case bound (120 s, 600 s for `win32_loop`) but does
not wrap the call in `timeout`, so the effective bound was `run.sh`'s own per-launch one (measured
walls 37–65 s per case). Unit level: `cargo test --workspace` green (46 tests + 1 doctest,
0 warnings, as measured by the fix pass — not re-run for this text; a `grep -c '#\[test\]'` over
the tree finds 42 test functions plus the one doctest, so the 46 is the run's count, not a
file-level one).

The two matrices *before* this pass (`_artifacts/strip/matrixD.txt`, `matrixE.txt`, 20 cases,
98 PASS each) and the three before those (`_artifacts/reds/matrixA-C.txt`, 19 cases, 91 PASS
each) are history: they do not cover `cpwnull`, the absolute-name and 32-bit-root legs, or the
staged-DLL write probe, and the resolved issues in §13.2 name them only as the run in which a
fix was first green.

This is *measured status*, not a design claim: the matrix is green per run and the list is owned
by whoever runs the box next.

### 13.2 Resolved 2026-11-16 (the old matrix5 red list)

Every row was red before its fix and has been green in every matrix since (matrixD/matrixE then,
matrixG/matrixH now). `PROVEN` = the cause was measured, not inferred; this table replaces the
earlier "known issues" list, which was `HYPOTHESIS` throughout.

| Case / item | Symptom (PROVEN) | PROVEN cause | Fix |
|---|---|---|---|
| `chain` | the grandchild died with `0xC0000142` (STATUS_DLL_INIT_FAILED) before it could bind | reparented-child loader/console failure: the caller's std handle values do not exist in a broker-parented child, and a child with pipe handles and no console failed the CRT console setup | `stub_cpw` rewrites `std_in/std_out/std_err` from the broker's dups in `InitBlock`, adds `CREATE_NO_WINDOW`, passes `bInheritHandles = 0` (§7, §8); the `SbxInit` path waits for `Peb.Ldr` before arming, and an inline arm into an unpublished loader is marked `[loader-late]` |
| `natex_ex` | AV write to address 0 after a nested relayed hook-log open | the worker's own `OpenProcess(self)` raced `add_worker` (foreign clamp granted `0x410`, the relayed `NtCreateProcessEx` then answered `0xC0000022`) **plus** unterminated string literals in the probe | `add_worker` before the arm (§8); literals NUL-terminated in the probe |
| `kill` | `dead-lines=0` while every other leg looked fine | the wait predicate fired *after* the broker had exited on its own, so the kill proved nothing | trigger on the probe's own `start` line and add a `broker was still alive when the kill landed` leg (`taskkill` has to succeed) — §13 table |
| `cross32_64` | an x64 child of a PE32 worker was not adopted | the broker joined argv with single spaces, so an argument carrying the child's whole command line was split into words | `cmdline_for` / `append_arg` quoting (§8) |
| `natex32`, `attr32`, `reg32` | missing legs, flaky `armed` line under default-deny (attr32: intermittent 4/12) | the test treated captured *text* as a path (`grep "$out"` opens a file named like the first line); the `attr32` probe returned a `UNICODE_STRING` pointing at a `Vec` it had already dropped (use-after-free); the `reg32` probe passed a Win32 `HKEY` (`0x8000_0002`) as an NT root, for which `NtOpenKey` answers `STATUS_INVALID_HANDLE` | `printf '%s' "$out" \| grep`; probe leaks the name buffer so the pointer stays valid; probe opens `\Registry\Machine` absolutely and goes *relative* to the returned `SbxHandle`, and a later leg sends the raw HKEY on purpose so the hook's sign-extension and the broker's fold are exercised (§7, §6.4) |
| i686 arming | every 32-bit start logged an arm timeout and the app then ran ungated | `DllMain` waited for a bootstrap thread that needs the loader lock `DllMain` already holds — a deadlock that could only time out | inline bootstrap in `DllMain` under `INIT_INLINE_BOOT` (§7) |
| `purge` | `rc=1` on one run although both dirs were in fact removed | not reproduced since — HYPOTHESIS; every recorded run green (`_artifacts/reds/matrixA-C.txt`, `_artifacts/strip/matrixD-E.txt`, `_artifacts/fix/matrixG.txt`/`matrixH.txt`, `pass=2 fail=0` each) | none applied |

### 13.3 Not covered / unproven

Each line is a real gap, not a caveat: nothing below is claimed fixed.

- **`PROCESS_DUP_HANDLE` is not given by default.** What the code does today: `open_process`
  logs `desired`/`granted`, opens the *source* handle with `granted | 0x0040`, and duplicates
  **exactly `granted`** into the worker (`broker/src/server.rs:open_process`, the `Open point
  (1.5, deliberately unchanged)` comment). The broker's own extra bit exists because
  `DuplicateHandle` checks the *source*. A caller that asks for DUP_HANDLE does get it — the
  in-tree ceiling is `CLAMP | tree_extra | PROCESS_ALL` and `PROCESS_ALL` contains `0x40`
  (`policy::decide`) — but a caller asking for `QUERY_LIMITED` alone receives a handle without it,
  so a later `DuplicateHandle` on that handle fails with 5. Whether every brokered process handle
  should carry DUP_HANDLE regardless of the request is an open **product decision** for the user;
  nothing in the tree depends on the answer.
- **the dead relay family.** `relay.rs` (105 lines), the `Prepare`/`HelperPickup`/`HelperReport`/
  `Await` frame kinds (`protocol/src/lib.rs:59-69`), their server handlers
  (`server::prepare`, `helper_pickup`, `helper_report`, `await_job`) and the client shims
  `protocol::client::{prepare, await_report}` are served but never called: `grep prepare` finds no
  call site in `hook/`. Removal is recommended and cheap, but it changes the wire (kinds 11–18,
  `VERSION` in `protocol`), so it is a separate change.
- **`natex_ex` child exit code.** The section/thread route lets the child arm and install every
  detour and then the child dies in its own loader: exit `3221225794` (`0xC0000142`
  STATUS_DLL_INIT_FAILED) on every measured run. `run.sh` pins that value with a comment saying
  the leg must be tightened to `^exit=7` once the route is fixed. UNFIXED, root cause narrowed
  2026-11-20: the **restricted token**, not the hook. Measured on the same command:
  - `--plain` (caller token): child exits **7**, the whole route works;
  - restricted token, `SBX_NOPATCH=1` (hook never even loaded): still `0xC0000142`;
  - restricted token, `--ac temp` (real profile): still `0xC0000142`;
  - restricted token, hook's `DllMain` inert (`SBX_NOBOOT=1`): still `0xC0000142`.
  - restricted token without capabilities (`SBX_NOCAP=1`), without the broker's AppContainer
    object dir (gate tried and dropped), with an NT-prefixed `ImagePathName`
    (`\??\C:\…`, as kernelbase passes it), with a named desktop in the parameters, and with a
    package-SID DACL on the AppContainer object directory (as kernelbase creates it): still
    `0xC0000142` each.
  - restricted token **without** a package SID (`SBX_NOPKG=1`): a different failure — the child
    never even opens `kernel.appcore.dll` and the case fails earlier, so the AppContainer
    branch is what this route cannot survive, not the lowbox as such.
  Instrumenting the child's own calls (`NtQueryInformationToken`, `NtCreate/OpenDirectoryObject`,
  `NtCreate/OpenEvent`, all logged with name and status) moved the failure twice, and two real
  bugs were fixed on the way:
  - the AppContainer object directory was **created and the handle dropped** — a kernel
    directory object dies with its last handle, so it was gone before the child's loader ran
    (`odir` answered `0xC0000034`); the handle is now kept for the run's lifetime;
  - the directory was reached through its **descriptor**, which no longer exists: directory
    objects are a brokered class now (`OPEN_DIR`, `dir` policy lines, pass by default; the
    broker opens — and creates — the namespace itself and duplicates the handle back). The
    object is created with no security descriptor at all, so nothing is stamped per machine.
    Measured: the child's three open pairs answer `0x0` (broker log `dir PASS`, access
    `0x2`/`0xf`) and the failure moved past the namespace. An unresolved name passes
    for directories only: `decide(kind, "")` would let every absolute pattern reach
    the empty path and answer `allow`, which the predefined-HKEY case caught
    (`0xC0000008` instead of the deny); files and keys keep the policy default.
  The token is confirmed an AppContainer (`TokenIsAppContainer` = 1,
  `TokenIsLessPrivilegedAppContainer` = 0). The child still dies `0xC0000142`, after three
  such rounds. Sections, `NtDuplicateToken`, `NtOpenProcessTokenEx`, `NtCreateMutant`,
  `NtCreateKeyedEvent` and `NtCreateSemaphore` were instrumented as well: only the loader's own
  image sections appear, and they succeed. The boundary-descriptor pair is not exported by
  `ntdll` here at all (both slots `missing`); taken from `kernelbase` they attach and are never
  called. The next step is a debugger on the child: the gap is between the last logged call and
  the loader's failure, and every call the child makes is logged now.

  **Found, with the debugger.** The child dies in the CRT attach of the hook DLL itself, before
  its own `DllMain`: first-chance `0xC0000008` in ucrtbase
  `initialize_stdio_handles_nolock` ← `__acrt_initialize_lowio` ← `__scrt_initialize_crt` ←
  `dllmain_crt_process_attach`, second chance, `0xC0000142`. `NtCreateProcessEx` leaves the
  caller's `RTL_USER_PROCESS_PARAMETERS` behind, and handles are not inherited by that call:
  the three std values name nothing in the child, UCRT duplicates them and raises. The fix
  zeroes them (only where `DuplicateHandle` says the value is dead there, so a `CreateProcess`
  child keeps its own), hung off an `NtCreateThreadEx` detour - the broker's resume came too
  late (the parent resumes first, `prev=0`) and `NtResumeThread` never fires at all because the
  probe's thread is created unsuspended and starts inside the create. Measured: the child's own
  `DllMain` now prints `so=0x0 se=0x0` and the CRT attach is passed. Thread enlistment is
  opt-in (`SBX_ENLIST`) since the commit fix-up with these targets put the worker at RIP 0.
  What now stops the child is the appcore point below, not the loader.
  Two further results: the namespace is **not** what blocks the child. Under a pure lowbox
  (`--ac off` — no profile, no package SID, no directory object, appcore returns early) it dies
  at the same point with the same `0xC0000142`, so the AppContainer identity buys nothing for
  reachability here; it stays an option, not a requirement. And the broker no longer
  pre-creates the directory at all — the gate makes it on demand (`objects::open_dir`), so
  `ensure_appcontainer_dir`, its deliberately leaked handle and its three externs are gone.
  The debug build exposed a real bug on the way: `objects::probe` read a `[u8; 1024]` stack
  buffer as `&UnicodeString` (align 1 vs 8) and aborted on a misaligned address under a
  slice whose base happened to be odd; it uses `read_unaligned` now.
  A `CreateProcess`-created AppContainer child still works on the same token, so the gap is in
  the create path, not the token.
  So the loader dies where an AppContainer process is initialised — the child opens
  `kernel.appcore.dll` (visible in the broker log) and then gives up — before any of our code
  could be at fault. What a `CreateProcess`-created AppContainer child gets that this route does
  not is the next thing to find; the `Adopt`-side `ensure_appcontainer_dir` call is the only
  piece of that initialisation the broker does today. The environment block is complete
  (`LOCALAPPDATA`, `TEMP`, `USERPROFILE`, `APPDATA` all present in the worker env — measured), so
  it is not a missing-variable failure either. Next step needs a debugger rather than more probes:
  put loader snaps on the child image (`gflags /i nativechild.exe +sls`) and attach one through
  `Image File Execution Options` (`Debugger=…cdb.exe -g -G`), then read which loader step returns
  non-success; the child's own `DllMain` never runs, so the answer is inside `ntdll` before it.
- **a broker started from a real interactive console window.** Every matrix launch came from a
  pipe under Git Bash; the `console/shown` variant only sets `SBX_CONSOLE`, which gives the *root
  worker* a console but not the broker. UNVERIFIED.
- **conhost as the *cause* of the grandchild `0xC0000142`** is INFERRED, not shown: the
  `CREATE_NO_WINDOW` + std-handle rewrite is the measured cure, but nothing measures conhost
  failing on its own.
- **`FILE_NETWORK_OPEN_INFORMATION` 56 vs 64 bytes** (§14) is still open; the 64-byte attempt
  overran the probe canary.
- **the redundant second remote `LoadLibraryW`** of `spawn::inject` after the x64 import patch is
  still there (§14).
- **the stack-buffer rewrite of `hit`/`tel`** (`hook::log_args`, `LINE_MAX` 512, heap re-render on
  overflow) was made for the per-open cost; it is **not profiled** — the only measurements are
  that the lines are unchanged in content and that a too-long line is re-rendered instead of
  truncated.
- **the matrix driver has no effective per-case bound.** `_artifacts/fix/matrix.sh` computes
  `tmo` (120 s, 600 s for `win32_loop`) and never passes it to `timeout`, so a hung case is
  bounded only by `run.sh`'s per-launch limits — a hang *between* launches is unbounded. The
  recorded runs never needed more than 65 s per case, so nothing hung; the wrapper is still owed.
- **`acl::STAGE_DIR` / `acl::WORK_DIR` outlive one `run`** (`OnceLock`) and nothing sets them
  today, so a second `run` in one process would reuse pid-derived names — "one run per process"
  is the contract, not an enforced invariant (§5.1).

## 14. Open design items

| Item | State | Note |
|---|---|---|
| `FILE_NETWORK_OPEN_INFORMATION` size | open | 64 bytes real, the broker relays 56 (`server::Session::object_open`, `if req.query == 2 { 56 }`; `objects::FILE_NETWORK_OPEN_INFORMATION_SIZE`), so the attribute bits are lost and the hook's `relay_query` sees a size mismatch (`hook::relay_query` returns `None` → real call). Needs an expected-size field in `OpenArgs`. A 64-byte attempt overran the probe canary — it is *not* the `attr32` cause. |
| `fill_image_info` | dead | `PS_ATTRIBUTE_IMAGE_INFO` is never filled; the attribute list is built without it |
| double injection on x64 | open | `bind` already patched the import table; `broker::spawn_worker` then calls `spawn::inject`, which runs a *second*, redundant remote `LoadLibraryW` on the same child (`BOOTED` makes it a no-op, it still costs a remote thread). Fine to drop once the x64 arm is trusted. |
| broker as a library | DONE | `broker/src/lib.rs` holds `Config` (`from_argv`/`from_env`), `Error` and `run(Config) -> Result<i32, Error>`, next to `spawn_worker` and the argv quoting; `broker/src/main.rs` is an 18-line wrapper (`Config::from_env().and_then(run)`, exit code, error text to stderr) and `broker/Cargo.toml` declares `[lib] name = "sbbroker"` so the same file backs the bin and the lib. Caveat, in the code's own comment: the statics (`acl::STAGE_DIR`/`WORK_DIR`, `token::PROFILE`, `NO_JOB`) outlive one `run`, so **one run per process** is the supported contract (§5.1, §13.3). No new CLI switch is part of it. |
| `PROCESS_DUP_HANDLE` by default | open product decision | the worker gets exactly `granted`, no DUP_HANDLE added, so a handle opened for `QUERY_LIMITED` cannot be duplicated from (`server::open_process`, §5.5). Asking for `0x40` works — the in-tree ceiling includes `PROCESS_ALL` — and whether the bit should be added unconditionally is the user's call |
| dead relay family | removal recommended | kinds 11–18 + `relay.rs` + client shims are served and never called; dropping them changes the wire (`VERSION`), so it is its own change (§13.3) |
| `parse_argv` errors | DONE | a bare `--` makes the next token the app, a dangling flag value and an unknown `--flag` before the app are errors (`broker/src/lib.rs:parse_argv`, `value`) |
| learning mode | open, inspired by microsoft/mxc `learningModeLogging` | every access the broker denies under the default rule is recorded (resource, access mask, last component) into a denial log, enforcement unchanged, so a policy can be generated instead of guessed. It is the early module's loader traffic that makes this useful — today a missing grant shows up as `0xC0000142` with no resource named. `permissiveLearningMode` (log and allow) is the second step and is security-sensitive, so it must be its own switch. |
| audit sink | open question | keep the local log, or ETW? |
| further API classes | open question | sections, events, mutants go straight to the kernel; files and registry are covered |

## 15. Launch path (v2): adopt at `CreateProcessInternalW`

The hook must see every creation but the *broker* must own the outcome. v1 hooked
`NtCreateUserProcess` and did the whole adopt round trip inside the stub — that deadlocks
kernelbase's post-create work (`BasepUpdateProcessPeb` and the `NtQueryInformationToken` burst
end in `STATUS_ACCESS_DENIED`, exit `0x8f`). v2 hooks the kernelbase chokepoint instead, which
composes with both `CreateProcessW` and `CreateProcessAsUserW`, and gets plain string arguments
instead of `PS_ATTRIBUTE_LIST` layouts.

`stub_cpw` (`hook/src/lib.rs`): force `CREATE_SUSPENDED`, add the parent attribute, call the
real function, take `PROCESS_INFORMATION` apart, send `Adopt{pid}`, and only then resume — or
`TerminateProcess` when the broker refuses (the premature-release exception of §8 applies here
too). `stub_create_ex` is the same shape for the section/thread route. The kernel's own handles
are handed back untouched, so kernelbase's remaining work sees a normal, fully initialised child.

The helper executables were dropped; `stub_fork` and `stub_open_process` are gone. What
survives of that stage is `broker/src/relay.rs` plus the `Prepare` / `HelperPickup` /
`HelperReport` / `Await` frames, which the broker still *serves* (`server::serve`) while no
client call sends them (`protocol::client::prepare`, `await_report` have no call site). Read it
as reserved wire, not as live design.

## 16. IPC: section + signal, no names

`protocol::transport` is a two-ring channel in a pagefile section (`MAGIC` 0x54584B42, 8 slots
of 65568 bytes per direction so a worker blocked on its own slot cannot starve the broker).
`w2b_head`/`w2b_tail` and `b2w_head`/`b2w_tail` are index words, writes publish the head last,
and one auto-reset event per direction carries the wake-up.

The broker creates section and events, duplicates all three into the worker before it is
resumed, and writes them into the `InitBlock` planted in the worker — `SbxInit` reads the block,
nothing is looked up by name. `InitBlock` also carries the rules-file copy and a
`PROCESS_CREATE_PROCESS` handle on the broker, which is the parent handle every relayed child is
created through.

The worker cannot reach the section by name, so there is no name to squat and no
`GetNamedPipeClientProcessId`-style check to make: the duplicated handle *is* the identity
(the earlier text noted the absence of that check on the pipe; the question disappeared with
the pipe).

**Wake cost, and the spin.** `_probe/perfbench.exe` measures one open+close per iteration over
a raw `syscall` (hook bypassed) and over the hook. Raw read is 34 µs, relayed 117 µs; raw write
194 µs, relayed 303 µs. `allow` and `pass` are the *same* number: the broker's own open is lost
in the wake, the two cross-process wakeups are the whole cost. `recv_timeout` therefore spins
`SPIN` iterations before it blocks and moves the `peer_dead` wait behind the spin — reads fall to
85–100 µs, writes stay flat (they outlast any sane budget; 4 000 spins overshoot and make writes
worse). A `WaitOnAddress`/`WakeByAddressSingle` pair on the head word was tried and reverted: the
pair only wakes threads **in the same process** (documented), so every cross-process wake was
missed and the worker hung. Candidates after that are keyed events
(`NtWaitForKeyedEvent`, per-offset keys, object duplicated like the events) or mapping the
section at one fixed address in both processes.
One wake per empty→non-empty transition (`publish`/`send`) and the session thread at `ABOVE_NORMAL`
are in place as well; both are neutral in this isolated bench and aimed at bursts and a loaded box.
`SignalObjectAndWait` between the signal and the wait was *slower* here (2× on the pass path,
measured) and is not used.
`SBX_AFF=<cpu>` pins the session thread (`SetThreadAffinityMask`, opt-in). Min-of-5 on one SMT sibling
pair: reads −11 % (77 vs 87 µs), writes +6 % (313 vs 294 µs); probe-side or both pinned are
neutral — an opt-in knob, not a default.

## 17. Arming

The worker's application code must not run before the hook reports ARMED (detours installed,
channel up). Who resumes, and when, is width-dependent and `Pending::bind` reports it:

- **x64**: the main thread stays suspended. The broker resumes it only after `wait_armed`
  (10 s) proved the arm, and checks `main_resumed` first because `shm::start`'s early remote
  arm may already have released it (`broker::spawn_worker`, "resume ordering violation");
- **WOW64**: the loader has to walk the patched import entry, so `shm::start` resumes *inside*
  bind, and the 32-bit `DllMain` runs the whole bootstrap inline while still holding the loader
  lock — ARMED is reached from inside the loader, before any application instruction.

If ARMED never arrives the worker is resumed anyway (fail open: `WARNING worker not ARMED,
resuming anyway (unbrokered until the loader arms)` plus a `not ARMED within 10 s` log line,
`broker/src/lib.rs:spawn_worker`) and the import patch arms it a moment later from the loader.
Every child, grandchild included, repeats the sequence.

Note what the trace shows and does not: there is no `[ungated]` marker any more. It was fed by
`ARMED_LATE` inside `hook::wait_armed`, and both are gone (§7); the only remaining marker is
`[loader-late]`, which reports a loader that had not published `Peb.Ldr`, not an unarmed hook. An
ungated worker is therefore visible only through the broker's `not ARMED within 10 s` line.

# tests

`run.sh` drives the automated legs of the DESIGN.md §13 matrix. Every case rewrites the
policy file it needs and asserts on the **worker's** output, never on the broker's own log —
a broker that logs `ALLOW` while the worker still fails is a failing case.

```bash
bash build.sh                  # broker, both hook widths, WOW64 helper, early module
'C:\Windows\System32\cmd.exe' /c tools\earlytest\build.bat   # early-import probe (once)
cargo build --release --example apitest   # API probe (build.sh also copies the hooks beside it)
bash tests/run.sh              # all cases
bash tests/run.sh win32        # one case (see `bash tests/run.sh --list`)
bash tests/run.sh --list       # every case name, one per line
```

`run.sh` exits 0 only when every asserted leg passed; it prints `--- N passed, M failed`, the
sorted list of failed case names, and `no such case:` + usage (exit 2) for an unknown name.

The `api` case runs `target/release/examples/apitest.exe` (the broker lib in an
exe) against `_probe/netmain.exe`; `build.sh` builds it and copies the hook DLLs
beside it, so a plain `cargo build` leaves the case skipping. The drop leg starts
a 60 s worker, drops the unwaited session and asserts the pid and the stage dir
are gone. The `netwfp` case
skips on an unelevated host; its WFP legs exist for an elevated one.

**Run cases one at a time, and never two suites at once.** `cleanup()` runs before and after
every case and kills every `sbbroker.exe` *and* every process that has `sbbroker_hook.dll` /
`sbbroker_hook32.dll` mapped — box-wide. A second concurrent run therefore loses its broker to
the first run's cleanup.

`cargo build` alone is not enough once the hook changes: it builds one width and never
refreshes `target/release/sbbroker_hook32.dll`, which `build.sh` copies from the i686
artifact. A stale 32-bit hook looks exactly like an intermittent `win32` failure (a worker
that dies before it arms), so rebuild with `build.sh` before believing a result.

`cargo` decides by mtime. A rewrite that leaves the file older than the artifact (a restored
backup, an extracted archive) makes it skip the rebuild silently and the run then exercises
the previous DLL. `touch` the changed sources (or run `build.sh` twice) after such an edit.

## Cases

Bitness appears in the case names: `cross64_32` is an x64 worker forking a PE32 child,
`cross32_64` a PE32 worker forking an x64 child, `cross32_32` both 32-bit. Their regression
value is the crossing itself — a 64-bit Detours cannot patch a WOW64 child and a 32-bit
handle must not be written as a 64-bit value. All 21 cases are green as of the 2026-11-16
post-fix matrices (`../_artifacts/fix/matrixG.txt`, `matrixH.txt`: 21 of 21 `rc=0`, 109 PASS,
0 FAIL each, one uninterrupted pass each) and `_artifacts/fix/chain10.txt` is 10/10; the red list
they replaced is DESIGN.md §13.2, what is still open §13.3. The two matrices before
(`../_artifacts/strip/matrixD.txt`, `matrixE.txt`, 20 cases) are history — they do not contain
`cpwnull` or the `rooted`/`hkey-root`/`wrotestage` legs.

There are also unit tests next to the code (`cargo test --workspace`: 46 tests + 1 doctest pass,
0 warnings, as measured by the fix pass — not re-run for this text; `grep -c '#\[test\]'` finds 42
test functions, so 46 is the run's count). They cover the pure parts — argv parsing, path
normalization, the rule parser, the frame codec, the policy admission — and run without touching a
broker.

| Case | Fixture | What it asserts |
|---|---|---|
| `chain` | `forktest.exe` (worker and child), policy `default pass` | the child forks a grandchild: `create=1 err=0` twice, and both children report `child parent=<broker pid>` |
| `gate` | `cmd.exe /c type C:\Users\Public\sbxsecret.txt`, then `rootopen.exe` | control: `Access is denied` on the bare token; `file C:\Users\Public\* allow` makes the broker hand out `SECRET-42`; `file C:\Windows\win.ini deny` beats the token (`Access is denied`). `gate/rooted`: a root handle plus an **absolute** name opens (`rooted st=0x0` + `ROOTED-SECRET`) and a `deny` on that absolute name answers `st=0xc0000022` — the rules are exact so a concatenated key could not match |
| `net` | `--net`; socket probe (`_probe/netmain.exe`) against unlisted/allowed address and name, loopback | refusals and allows are the probe's own result, and the broker log carries the matching `[n]` decision; loopback leaves no `[n]` line |
| `psec` | `--backend psec`; kernel-enforced file list | launch succeeds and the broker reports `backend=psec`; a PSEC deny rule answers `Access is denied` |
| `early` | `earlymain.exe` + `earlydep.dll` staged in `%LOCALAPPDATA%\SandboxBroker\early` (no `ALL APPLICATION PACKAGES` ACE), policy `file <dir>\* allow` | the static import is resolved during loader init: `dep=42`; the `SBX_NOEARLY` leg must *not* load it |
| `reg` | `reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion /v ProgramFilesDir` | control: `Program Files` through an `SbxHandle`; `reg \REGISTRY\MACHINE\SOFTWARE\… deny` answers `Access is denied` |
| `regcreate` | `reg.exe add HKCU\Software\SbxGate /v x /d 1 /f` | `reg \REGISTRY\USER\* deny` answers `Access is denied`; with `reg * allow` the key is created, the value reads back through a query and the key is deleted again |
| `objrules` | `evtprobe.exe` (named event create/open) `keyedprobe.exe` (named keyed event) and `dirprobe.exe` (`RPC Control`), policy `event|keyed *sbx-*` and `dir RPC Control` allow then deny | with the allow rule both succeed; with the deny rule the create answers `Access is denied` and the broker logs the `event DENY` / `keyed DENY`; the directory opens under allow and answers `STATUS_ACCESS_DENIED` under `dir … deny` |
| `ceiling` | `forktest.exe`, policy `max_workers 1` | the second create fails: `create=0 err=5` |
| `storm` | `storm.exe 8`, policy `max_workers 16` | `storm created=8/8` |
| `kill` | `killtest.exe`, env `KILLTEST_LOG`, policy `file C:\Windows\* allow` + `default pass`, `--nojob --keep` | the kill has to land while the broker still lives (`taskkill` must succeed → `broker was still alive when the kill landed`), the probe reaches `done` on its own token, and the hook logs `broker dead` |
| `bigframe` | `bigframe.exe 32700`, policy `file C:\* allow` + `default deny`, `run_err` | the worst single component (65408-byte NT name) is brokered and answered `st=0xc0000033`; the broker log names the long path |
| `ringstorm` | `ringstorm.exe 12 <log>`, policy `file C:\Windows\* allow` + `default pass` | 12 threads against 8 ring slots: each thread's 4 near-slot-size (40 KB) and 4 real opens are all answered (`ringstorm threads=12 bad=0 done`) and every thread writes its `bad=0` line — a lost slot or a desync shows as a hang or a wrong status |
| `sbxbogus` | `sbxbogus.exe bogus <log>`, then `sbxbogus.exe fileroot <log> C:\Windows\win.ini`; policy `file C:\Windows\win.ini allow` + log allow + `default deny` | `SbxHandle` negative controls. Dead root `0x1234`: the broker must log `PASS (bad root 0x1234` and the call must still be reached. Live file handle as root: unnamable, so `file-root st=0xc0000022`. Two processes on purpose — under a restricted token the kernel *raises* `0xC0000008` inside ntdll on the dead-root call (same call is clean outside the sandbox and under the broker's token), and the leg asserts the recorded worker exit |
| `levels` | `cmd.exe /c echo LV-OK` per restricted level (`untrusted`, `restricted`, `limited`, `interactive`), policy `file C:\Windows\* allow` + Public allow + `default deny` | every level must start a worker and return `LV-OK` through the hook — the regression a changed SID set, grant SID or path base would cause |
| `dll` | `cmd.exe /c echo NOPE` with `target/release/sbbroker_hook.dll` moved away, then restored; then `wrotestage.exe` | non-zero exit, `hook dll not found`, no worker. Second leg: the worker must **not** be able to open the staged hook DLL for `GENERIC_WRITE` (`write st=0xc0000022`) — the stage ACE is inherited as read/execute only |
| `filecreate` | `rawwrite.exe <log> <la>\SandboxBroker\wrt\a.txt` (the case Low-labels the dir) | the hooked create-with-write is refused by the rule (`0xC0000022`) while the same raw syscall is not bound by it — the hook is the decider, §12; with an allow rule the hooked create succeeds and the file exists |
| `win32` | `probe32.exe`, policy `file C:\Windows\win.ini allow` + work/temp allow + `default deny` | `is32=true` + `hook32.dll` staged, `armed=true`, worker prints `width=32`, allowed open returns a handle with `fits32=true`, and after a `deny` rule the same open answers `open st=0xc0000022` |
| `win32_loop` | `win32` round × 10, each round's output in `<work>/loop-<n>.txt` | reported `n/10`; fails unless all 10 rounds are clean |
| `natex` | `nativeparent.exe <work>\nc.exe` (child image copied into the work dir), `--nojob --hit-log <work>/hit.log` | worker armed, `createprocess ok=1`, `cpw: adopted`, `install: attach 0:0 1:0`, the child's `KERNEL.APPCORE.DLL` loader open is brokered, child exits 7 |
| `natex_ex` | same with `--ex` (section/thread route) | the broker performs the `NtCreateProcessEx` from the section (`cpex: broker status=0x0`), all detours attached, the loader open brokered, and the child exits 7 |
| `natex_bogus` | `nativeparent.exe --ex --bogus <work>\nc.exe` | dead section handle: the broker answers `STATUS_INVALID_HANDLE` with `ACT_PASS`, the hook falls back to the real call and the kernel answers the same status |
| `natex32` | `nativeparent32.exe <work>\nc32.exe` (PE32 parent + PE32 native child) | the 32-bit leg of `shm::start_native`: same legs as `natex` |
| `cross64_32` | `forktest.exe` forking `probe32.exe` | child `dllmain` + `armed`, no arm timeout / `loader never ready`, both child opens brokered with `fits32=true` |
| `cross32_64` | `forktest32.exe` forking `childopen.exe` with the child's whole command line as one quoted argument | child `dllmain` + `armed`, no arm timeout, `width=64`, child open `st=0x0` |
| `cross32_32` | `forktest32.exe` forking `probe32.exe` | same legs as `cross32_64`, child reports `width=32` |
| `attr32` | `attr32.exe <work>\attr32.log C:\Windows\win.ini`, policy `win.ini allow` + `win.ini pass` | both queries relayed (`CF entered` ≥ 2), `basic st=0x0` / `full st=0x0` with `attr=0x…` set, `canary-after-basic=intact` and `canary-after-full=intact`, worker armed |
| `reg32` | `reg32.exe <work>\reg32.log`, policy `reg * allow` then a `…CurrentVersion deny` variant | control: `reg open st=0x0` and the value read through the returned handle; with the deny rule `reg open st=0xc0000022`. `reg32/hkey-root`: the same probe hands a raw Win32 `HKEY` (`0x8000_0002`) straight to `NtOpenKey` as `RootDirectory`; the hook sign-extends it and the broker folds it, so the `reg` deny still applies (a zero-extended value used to fall through to `pass`) |
| `console` | `forktest.exe` forking `conwin.exe` with a quoted command line, three variants: none, `SBX_CONSOLE=1`, `SBX_NOWIN=1` | each variant: the chain still works (`create=1 err=0`), and the grandchild never owns a **visible** window — `visible=-1 console=0` (no console) and `visible=0` (hidden console) both pass, `visible=1` fails; the literal state is put in the PASS line |
| `purge` | `cmd.exe /c echo HI`, no `--keep` | `rc=0` and the run's own `sbx-stage-<pid>` / `sbx-work-<pid>` pair is gone within a 10 s poll; survivors are named in the failure line |
| `cpwnull` | `cpwnull.exe <work>\cpwnull.log <probe>\conwin.exe <work>\cpwnull.log`, `--keep` | `CreateProcessInternalW` with a `NULL` `lpProcessInformation` returns success (`cpwnull ok=1 err=0`) and the child is still adopted and runs (`cpwnull child ran=1` — the same file is the probe's own log and the child's report) |

The cases with a 32-bit *child* (`natex32`, `cross64_32`, `cross32_64`, `cross32_32`, `attr32`,
`reg32`) additionally run `hook_legs` against that child's hook pid: the hook log must contain
`<pid> <pid> dllmain` and `<pid> <pid> armed`, and must not contain an `armed timeout` or
`loader never ready` line for that pid. The assertions are strict on purpose — they are the only
automatic detector for a stuck loader wait. `win32` / `win32_loop` assert the same two facts
from the worker's own output (`armed=true`) instead, because the worker *is* the root process
there. Note that the current hook only emits `loader never ready`; `armed timeout` is matched
for older builds that still printed it.

After the whole matrix `purge-stale` re-checks the `--keep`-less broker pids of the run: any
`sbx-stage-*` / `sbx-work-*` dir left behind fails the run (a `note:` line already reports
survivors at every `cleanup`). `bash tests/clean_stale.sh [--dry-run]` removes leftovers of
*killed* brokers (pid no longer running) and touches nothing else, no file included.

## Timeouts

No case is unbounded, and nothing waits on a fixed sleep for a broker event.

| Case | Bound |
|---|---|
| every `run`/`run_err` launch (`chain`, `gate`, `reg`, `ceiling`, `storm`, `bigframe`) | `timeout -k 5 40` |
| `probe32` launches (`win32`, and every `win32_loop` round — two of them per round) | `timeout -k 5 40` each |
| `natex`, `natex_ex`, `natex32`, `attr32`, `reg32`, `cpwnull` | `timeout -k 5 40` |
| `cross64_32`, `cross32_64`, `cross32_32`, each `console` variant | `timeout -k 5 60` |
| `kill` | `timeout -k 5 25` (the broker is killed by the case, not by the timeout) |
| `dll` | `timeout -k 5 20` |
| `purge` | `timeout -k 5 30`, then at most 10 s of polling for the dirs to disappear |

`win32_loop` has no outer bound of its own; it is 10 rounds of two 40 s launches (~52–56 s
wall on an idle box, worst case ~800 s). The driver that produced the recorded matrices
(`../_artifacts/fix/matrix.sh`) computes a per-case bound (`tmo`, 120 s, 600 s for `win32_loop`)
but never wraps the call in `timeout` — the effective bound is `run.sh`'s own per-launch ones, and
a real per-case wrapper is still owed. Measured walls in `matrixG.txt`/`matrixH.txt` were 37–65 s
per case, so nothing came close.

## Prerequisites

| What | Why | How |
|---|---|---|
| `_probe/{forktest,forktest32,probe32,childopen,nativeparent,nativeparent32,nativechild,nativechild32,attr32,reg32,storm,killtest,bigframe,conwin,rootopen,rootsent,wrotestage,ringstorm,sbxbogus,cpwnull}.exe` | the workers and children each case needs | prebuilt in `_probe` at the repo root (`run.sh` derives `PROBE` from its own location, `D:/sandbox-broker/_probe` as fallback). Build shape, x64: `rustc -O -o <name>.exe <name>.rs`. **Seven of them are i686** — `forktest32`, `nativeparent32`, `nativechild32`, `probe32`, `attr32`, `reg32`, `rootsent` — and need `--target i686-pc-windows-msvc` instead; check one with `od -An -tx1 -j <e_lfanew+4> -N 2` (machine word `014c` = i386, `8664` = x64) rather than by the name's shape |
| `target/release/sbxpatch32.exe` | patches a WOW64 child's imports (a 64-bit Detours cannot) | `build.sh` runs `tools/patch32/build.bat` when the exe is missing; the x86 Detours must exist first |
| x86 Detours, once, from `sandbox-broker-v2` | `sbxpatch32.exe` and the 32-bit hook link against it | `'C:\Windows\System32\cmd.exe' /c ..\_artifacts\gate\build32.bat` |
| `C:\Users\Public\sbxsecret.txt` = `SECRET-42`, no `ALL APPLICATION PACKAGES` ACE | the gate case's control leg must be a real denial | see below |
| a writable `%LOCALAPPDATA%` | policy scratch, probe logs, `out.txt` | found by a real mkdir+write test (see Notes) |
| no stale worker | a worker holding the staged DLL blocks the next stage copy with os error 32 | `cleanup` does it; `bash tests/clean_stale.sh` clears stale `%TEMP%\sbx-*` dirs |
| read/execute for `S-1-15-2-1` on `_probe` | workers start the probes straight out of that directory with a restricted token | `_probe` stays user-owned; a probe that moves out of it must stay readable by the user SID |

The gate secret must exist and must **not** grant `ALL APPLICATION PACKAGES`:

```bat
echo SECRET-42 > C:\Users\Public\sbxsecret.txt
icacls C:\Users\Public\sbxsecret.txt /remove:g *S-1-15-2-1
```

Without the `icacls` step the control leg passes for the wrong reason: the worker reads the
file on its own token and the broker is never consulted. With the ACE removed, the control leg
is `Access is denied` and only the `allow` rule can produce `SECRET-42`.

The `natex*` cases need the native child image inside the work dir: a restricted token
cannot start an image out of `C:\Users\Public` (kernelbase redirects it into the AC tree
and the lookup fails with `ACCESS_DENIED`). The cases `cp` the probe there and run
`icacls … /reset` — a `cp` keeps the source DACL (`D:`), which is not the dir's:
`reset` applies the dir's inheritable ACEs, or the token cannot read the image.

`_probe/reg32.exe` has two paths on purpose: step 1 goes through kernelbase (a real handle,
measured `0x114`) and only then opens *relative* to the returned `SbxHandle`; step 2 hands the raw
Win32 `HKEY` (`0x8000_0002`) to `NtOpenKey` as `RootDirectory`. The raw constant is not an NT
handle — the unhooked kernel answers `STATUS_INVALID_HANDLE` — which is exactly why the hook has to
sign-extend it and the broker has to fold it (`reg32/hkey-root`). `_probe/openprobe.exe` is the
older win32-shaped relative-open probe; no case uses it any more (it is only in `cleanup`'s kill
list).

- `probe32.exe`, `attr32.exe` and `reg32.exe` sleep 400 ms after their first log line:
  a WOW64 worker is resumed so its loader can map the hook, and the detours exist a few
  milliseconds after that.
- `attr32.exe` writes into a 128-byte region laid out `[basic 40][canary 16][full 56][canary 16]`;
  a stub that writes the 64-bit struct shape overruns a canary instead of the probe's stack.
- `conwin.exe` reports its own window/console state (`visible=… console=…`). The `console` case
  uses it as the grandchild; `cpwnull` uses it as the child whose mere running proves that a
  `NULL` `lpProcessInformation` create was still adopted and resumed.

## Notes

- `--level` selects the token, `restricted` by default (no AppContainer, no profile); `none` is
  the broker's own token. The restricted levels deny by default through a restricted SID list
  whose floor is the NULL SID and whose other entries are SIDs the stock ACLs already grant (the
  user, `Everyone`, `INTERACTIVE`, `Users`), so **no DACL is written anywhere**: the stage and
  work dirs are plain `%TEMP%\sbx-{stage,work}-<pid>`. Worker-side writes (harness log, probe
  log) must be `allow`ed by the policy — the tokens deny write-up at Low IL, which is exactly the
  intent.
  `case_joblimits` reads the values back from inside the worker.
- The bash here is a Linux-like one: paths reach Windows as `C:/…` arguments while bash itself
  uses `/mnt/c/…`; `run.sh` derives both from the profile directory (`CROOT` is `/mnt/c`, or `/c`
  on Git Bash). Windows tools that are not on `PATH` (`taskkill`, `tasklist`, `icacls`) are
  called by absolute `/mnt/c/Windows/System32/...` path.
- `MSYS_NO_PATHCONV=1` and `MSYS2_ARG_CONV_EXCL='*'` are exported at the top: without them
  MSYS rewrites `/c`, `/v`, `/reset` and the registry arguments into Windows paths before the
  .exe sees them, and the gate/control and registry cases fail for the wrong reason.
- `%LOCALAPPDATA%` is found by *writing* there, not by taking the first `C:\Users\*` entry:
  the `CodexSandbox*` profiles sort first and are unwritable. `LOCALAPPDATA` /
  `USERPROFILE` of the current user win when they are set and writable; the chosen path is
  printed on the first line of every run as `profile: …`.
- Paths handed to the broker and to the probes are **backslash** (`C:\…`), while bash's own
  file operations use the unix spelling; `win2unix` / `unix2win` convert between them.
- No case may capture a broker through a pipe (`out=$(…)`): a worker that outlives the broker
  keeps that pipe open (measured 2m29s). Output goes to `%LOCALAPPDATA%\SandboxBroker\tests\out.txt`
  (`CASE_OUT`) and is read back from there.
- The hook trace is `<work dir>/hook.log` and the work dir is the `work=…` field of the
  broker's `[main]` line (`%TEMP%\sbxhook-<pid>.log` files are stale leftovers). `hook_log()`
  reads it that way, with a newest-`sbx-work-*` fallback.
- `cleanup` runs *before and after* every case: it kills by image name and by process that
  maps `sbbroker_hook.dll` / `sbbroker_hook32.dll`, because a killed broker leaves the worker
  holding the staged DLL.
- The worker environment is a copy of the parent's minus `SBX_PIPE`/`SBX_PKG_SID`/`SBX_HIT_LOG`/
  `SBX_STAGE` and `PATH` (both rebuilt), so `FORKTEST_LOG` / `KILLTEST_LOG` do reach the probe;
  the probes still fall back to `%LOCALAPPDATA%\SandboxBroker\work` when the variable is absent.
  Broker switches are CLI flags (`--nojob`, `--hit-log`), never environment — the shell forwards
  only a whitelist of variables to a Windows child.
- `cargo build --release` writes the hook DLL under the name the broker loads
  (`sbbroker_hook.dll`); if a run behaves like an old build, compare
  `target/release/sbbroker_hook.dll` with the staged copy before debugging anything else.
- A subtree rule also matches its own root (`broker/src/rules.rs:glob`): without that a worker
  could not even open the directory it is allowed to use. Keep that in mind when a policy in a
  case only seems to allow "everything below" a path.
- The kill case runs with `--nojob` so the workers are not dragged down with the broker; it
  checks the `broker dead` latch in the hook trace, not the job object.
- `_probe/envdump.exe` prints what a Windows child actually received for `FORKTEST_LOG`,
  `KILLTEST_LOG`, `SBX_NOJOB`, `LOCALAPPDATA`, `TEMP`, `SBX_HIT_LOG`, `SBX_PIPE_BASE` and
  `SBX_STAGE`; reach for it before suspecting the broker when a variable "should" be set.
- The `dll` case moves `target/release/sbbroker_hook.dll` away and restores it, so do not poke
  the stage directory by hand while a run is in progress.
- Broker and probe logs of one case land in the work dir (`sbbroker-<case>.log` is copied aside
  per case because the broker truncates its own `sbbroker.log` on every launch).


## What the newer probes answer

| Probe | Question | Case |
|---|---|---|
| `rootopen.exe <log> <root-dir> <absolute-target>` | does a root handle plus an absolute name still hit the *right* rule? (The kernel rejects the combination, so the broker must derive the key from the name and drop the root.) | `gate` (`gate/rooted`) |
| `rootsent.exe <log>` | what does a 32-bit caller actually send as `RootDirectory`? Step 1 goes through kernelbase (a real handle: measured `0x114`), step 2 hands the raw Win32 HKEY `0x8000_0002` to `NtOpenKey` | `reg32` (`reg32/hkey-root`) |
| `wrotestage.exe <log>` | can the worker open the *staged hook DLL* for `GENERIC_WRITE`? It finds the stage dir through its own parent pid, because a restricted token may not list `%TEMP%` | `dll` |
| `ringstorm.exe <threads> <log>` | steers more threads than ring slots through near-slot-size and small opens; one `write_all` per log line so concurrent threads cannot tear it | `ringstorm` |
| `sbxbogus.exe bogus\|fileroot <log> [file]` | `SbxHandle` negative controls: a dead root must pass through (kernel answers), a live file handle must be unnamable and take the default rule. One mode per process | `sbxbogus` |
| `evtprobe.exe` | creates and opens the named event `sbx-evt-1`, prints both win32 codes | `objrules` |
| `keyedprobe.exe` [path] | two `NtCreateKeyedEvent` calls on one key, prints the statuses | `objrules` |
| `dirprobe.exe` [path] | opens the directory object (`RPC Control` by default), prints the status | `objrules` |
| `perfbench.exe (raw|hook) (read|write) <path> [n]` | open+close loop over a hand-written raw `syscall` stub vs the hook relay, prints ns/op | — (benchmark, not a case) |
| `cpwnull.exe <log> <child-exe> <child-log>` | `CreateProcessInternalW` with a NULL `lpProcessInformation` — the child must still be adopted and resumed. (`CreateProcessW` itself rejects NULL `pi` with 87, measured, so the probe goes one level down) | `cpwnull` |
| `rootmatrix.exe` (no log, prints to stdout) | which `(RootDirectory, name)` combinations the kernel accepts at all — the pin for "drop the root, keep the name" instead of an assumption; not driven by a case, run it by hand after a Windows change | — |

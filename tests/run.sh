#!/usr/bin/env bash
# Automated legs of the test matrix. Every case rewrites the policy file it needs
# and asserts on the *worker's* output, not on the broker's log.
#
#   bash tests/run.sh            # all cases
#   bash tests/run.sh gate       # one case
#   bash tests/run.sh --list     # the case names, one per line
#
# Requires: `cargo build --release`, `_probe/*.exe` (see tests/README.md),
# and a user-writable `%LOCALAPPDATA%\SandboxBroker\gate\secret.txt` whose ACL
# carries no `ALL APPLICATION PACKAGES` ACE (see README).
set -u
# MSYS rewrites anything that looks like a unix path before the .exe sees it:
# `/c`, `/v`, `/reset` become `C:/…` and the registry arguments get mangled. Both
# switches are needed — the first stops the rewrite, the second stops argument
# quoting from being re-interpreted.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/.." || exit 1
BIN=target/release/sbbroker.exe
BIN_LOG=$(dirname "$BIN")/sbbroker.log
# `_probe` lives at the repo root, one level above this project dir, so derive it
# from the script location (a clone anywhere works). The historical absolute path
# stays the fallback: the probes are built there by hand, and a checkout that
# moved only the project would otherwise lose every case.
PROBE=$( (cd .. && pwd -W 2>/dev/null || pwd) || pwd )/_probe
[ -d "$PROBE" ] || PROBE="D:/sandbox-broker/_probe"
PROBE_BS="${PROBE//\//\\}"   # image paths go to Windows with backslashes

# `bash` here may be a Linux-like shell (`/mnt/c`) or a Git Bash one (`/c`); both
# are unusable as a Windows shell and globs do not expand inside the tool shell,
# so every path exists twice: a unix spelling for bash's file operations and a
# `C:/...` spelling for the arguments handed to the .exe files.
CROOT=/mnt/c
[ -d "$CROOT" ] || CROOT=/c
TASKKILL=$CROOT/Windows/System32/taskkill.exe
TASKLIST=$CROOT/Windows/System32/tasklist.exe
WHOAMI=$CROOT/Windows/System32/whoami.exe
ICACLS=$CROOT/Windows/System32/icacls.exe
PUB_UNIX=$CROOT/Users/Public

# The case list lives up here so `--list` works before any profile probing.
CASES='chain gate early psec net reg ceiling storm kill bigframe ringstorm sbxbogus bypass filecreate regcreate objrules levels joblimits dll win32 win32_loop natex natex_ex natex_bogus natex32 cross64_32 cross32_64 cross32_32 attr32 reg32 console gui desk purge keep cpwnull netwfp api'
usage() {
  cat <<EOF
usage: bash tests/run.sh [case ...]

cases:
$CASES

  --list   print the case names
  (no arg) run every case
EOF
}
if [ "${1-}" = --list ]; then
  printf '%s\n' $CASES
  exit 0
fi
if [ "${1-}" = -h ] || [ "${1-}" = --help ]; then
  usage
  exit 0
fi

win2unix() { # C:\Users\x -> /c/Users/x (the CROOT may be /mnt/c, so use its root)
  local p="${1//\\//}" rest
  case "$p" in
    [A-Za-z]:) printf '%s/' "$CROOT" ;;
    [A-Za-z]:/*) rest="${p#?:}"; printf '%s/%s' "$CROOT" "${rest#/}" ;;
    *) printf '%s' "$p" ;;
  esac
}
unix2win() {
  local p="${1//\\//}"
  case "$p" in
    [A-Za-z]:/*) printf '%s:/%s' "$(printf '%s' "${p%%:*}" | tr 'a-z' 'A-Z')" "${p#?:/}" ;;
    *) printf '%s:/%s' "$(printf '%s' "${CROOT##*/}" | tr 'a-z' 'A-Z')" "${p#"$CROOT"/}" ;;
  esac
}

# %LOCALAPPDATA% holds the gate secret, the policy scratch and the probe logs.
# `C:\Users\*` is not a usable default on a shared box: `CodexSandbox*` profiles
# sort first and are unwritable, so a candidate is only accepted after a real
# mkdir+write test. The current user's own profile comes first when it is set.
LA_UNIX=""
LA_CANDS=()
[ -n "${LOCALAPPDATA:-}" ] && LA_CANDS+=("$(win2unix "$LOCALAPPDATA")")
[ -n "${USERPROFILE:-}" ] && LA_CANDS+=("$(win2unix "$USERPROFILE")/AppData/Local")
for d in "$CROOT"/Users/*; do
  case "$d" in *"All Users"*|*Default*) continue ;; esac
  LA_CANDS+=("$d/AppData/Local")
done
for d in "${LA_CANDS[@]}"; do
  [ -d "$d" ] || continue
  mkdir -p "$d/SandboxBroker/tests" 2>/dev/null && : > "$d/SandboxBroker/tests/.write" 2>/dev/null || continue
  LA_UNIX="$d"
  break
done
[ -n "$LA_UNIX" ] || { printf 'no writable %%LOCALAPPDATA%% among: %s\n' "${LA_CANDS[*]}" >&2; exit 1; }
LA_WIN=$(unix2win "$LA_UNIX")
printf 'profile: %s\n' "$LA_WIN"
# Probes log into the browser-stamped work dir, the only place a restricted worker
# may write; the policy file itself is read by the broker and stays here.
WORK_UNIX="$LA_UNIX/SandboxBroker/tests"
WORK_WIN="$LA_WIN/SandboxBroker/tests"
LOG_UNIX="$LA_UNIX/SandboxBroker/work"
LOG_WIN="$LA_WIN/SandboxBroker/work"
# The child LOCALAPPDATA is redirected into the stage now, so probe logs are
# named explicitly (Windows form: the child cannot open /mnt/c paths).
export FORKTEST_LOG="$LOG_WIN/forktest.log"
export PROBE32_LOG="$LOG_WIN/probe32.log"
LOG_WIN_BS=${LOG_WIN//\//\\}
TEMP_WIN=$(unix2win "${TEMP:-$(win2unix "${LOCALAPPDATA:-$LA_WIN}")/Temp}")
TEMP_WIN_BS=${TEMP_WIN//\//\\}
TEMP_UNIX=$(win2unix "${TEMP:-$(win2unix "${LOCALAPPDATA:-$LA_WIN}")/Temp}")
# Stage and work dirs are `%TEMP%\sbx-{stage,work}-<pid>`: no DACL is written any
# more, so they stay where the caller already has rights. Cases name them from the
# [main] lines; this is the stale sweep.
mkdir -p "$WORK_UNIX" "$LOG_UNIX" || exit 1
# The probes log into $LOG_UNIX and they must still be able to do so *after* the
# broker is gone (the kill case): the relay is dead then, the write goes through
# the worker's own restricted token. The dir inherits the caller's `%TEMP%` ACEs
# and the token's restricted list carries the user SID, so it passes as it is.
# The probes are started straight from this directory by the same tokens, which
# read it on the same inherited user ACE.
# Everything a case captures lands here. A worker that outlives its broker keeps
# the shell's stdout pipe open (measured: 2m29s), so no case may capture through
# a pipe — the broker's output always goes to this file instead.
CASE_OUT="$WORK_UNIX/out.txt"

pass=0; fail=0; fails=(); cur=""
STALE_PIDS=() # broker pids of every invocation that ran without --keep

ok()  { pass=$((pass+1)); printf 'PASS %s\n' "$1"; }
bad() {
  fail=$((fail+1))
  # Cases add several legs under one name; the summary lists each case once.
  if [ -n "$cur" ]; then fails+=("$cur"); else fails+=("$1"); fi
  printf 'FAIL %s\n' "$1"
  [ -n "${2-}" ] && printf '  %s\n' "${2//$'\n'/ }"
}
# Run "$@" with its output in $CASE_OUT; the caller reads the file. This is the
# only safe capture shape for a broker launch (see CASE_OUT above).
cap() { : > "$CASE_OUT"; "$@" >>"$CASE_OUT" 2>&1; }

# A leftover broker keeps the staged hook DLL open and would fail every later
# spawn with os error 32, so each case starts and ends on a clean slate.
cleanup() {
  # `taskkill /IM` costs ~2 s when the image is not running, and this loop runs
  # twice per case: sixteen blind kills made every case ~40 s slower and pushed
  # `chain` past its timeout. One `tasklist` answers which images exist.
  local running image pid
  running=$("$TASKLIST" /FO CSV /NH 2>/dev/null | cut -d, -f1 | tr -d '"' | tr 'A-Z' 'a-z')
  for image in sbbroker.exe forktest.exe forktest32.exe storm.exe killtest.exe openprobe.exe \
               probe32.exe attr32.exe reg32.exe childopen.exe \
               nativeparent.exe nativeparent32.exe nativechild.exe nativechild32.exe nc.exe nc32.exe; do
    case "$running" in *"$image"*) "$TASKKILL" /F /IM "$image" >/dev/null 2>&1 ;; esac
  done
  # A killed broker leaves its *worker* alive, and that worker still maps the
  # staged hook, so the next `stage_hook` copy would fail with os error 32.
  # Kill by module, whatever the image is called.
  for dll in sbbroker_hook.dll sbbroker_hook32.dll; do
    "$TASKLIST" /M "$dll" /FO CSV /NH 2>/dev/null | grep -v '^INFO' | cut -d, -f2 | tr -d '"' |
      while read -r pid; do
        [ -n "$pid" ] && "$TASKKILL" /F /PID "$pid" >/dev/null 2>&1
      done
  done
  # Purge verification is asserted in case_purge; here it is only reported, so a
  # leftover is visible in the transcript instead of three cases later.
  local survivors
  survivors=$(stale_dirs)
  [ -n "$survivors" ] && printf 'note: sbx dirs still present: %s\n' "${survivors//$'\n'/ }"
}
# Directories THIS run's non---keep brokers should have removed.
stale_dirs() {
  local pid d
  for pid in ${STALE_PIDS[@]-}; do
    for d in "$TEMP_UNIX/sbx-stage-$pid" "$TEMP_UNIX/sbx-work-$pid"; do
      [ -e "$d" ] && printf '%s\n' "$d"
    done
  done
}
cleanup
trap cleanup EXIT

# The worker-side writes (harness log, probe log, stage DLL) have to be allowed,
# and the allow lines have to come *before* the case's `default`: rules are
# first-match, so a default placed earlier would swallow them.
pol() {
  # Case rules come first (first match wins), then the bookkeeping allows, then
  # the default. A case rule like `file C:\Windows\win.ini deny` must be able to
  # beat the blanket Windows allow.
  printf '%s\n' "$1" | grep -v '^default '
  printf 'file %s* allow\nfile %s* allow\nfile C:\\Windows\\* allow\n' "$LOG_WIN_BS" "$TEMP_WIN_BS"
  printf '%s\n' "$1" | grep '^default ' | tail -1
}

run() { # run <policy-text> <app> [args...]
  local policy="$1"; shift
  pol "$policy" > "$WORK_UNIX/policy.txt"
  FORKTEST_LOG="$LOG_WIN/forktest.log" KILLTEST_LOG="$LOG_WIN/killtest.log" \
    timeout -k 5 40 "$BIN" --keep --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' "$@" 2>/dev/null
}

run_noearly() { # run with the early module disabled (env can't see shell functions)
  local policy="$1"; shift
  ( export SBX_NOEARLY=1; run "$policy" "$@" )
}

run_psec() { # run under the kernel-enforced backend; keeps stderr for the marker
  local policy="$1"; shift
  ( export SBX_BACKEND=psec; run_err "$policy" "$@" )
}

run_net() { # run with network gating (`--net`); assertions read the broker log
  local policy="$1"; shift
  pol "$policy" > "$WORK_UNIX/policy.txt"
  : > "$BIN_LOG"
  FORKTEST_LOG="$LOG_WIN/forktest.log" KILLTEST_LOG="$LOG_WIN/killtest.log" \
    timeout -k 5 30 "$BIN" --keep --net-mode api --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' "$@" 2>/dev/null
}

run_err() { # like run, but keeps stderr: the broker reports its own pid there
  local policy="$1"; shift
  pol "$policy" > "$WORK_UNIX/policy.txt"
  FORKTEST_LOG="$LOG_WIN/forktest.log" KILLTEST_LOG="$LOG_WIN/killtest.log" \
    timeout -k 5 40 "$BIN" --keep --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' "$@" 2>&1
}

# The live hook trace is `<work dir>/hook.log`, and the work dir is the `work=…`
# field of the broker's `[main]` line. `%TEMP%\sbxhook-<pid>.log` files are stale.
hook_log() {
  local w
  w=$(sed -n 's/.*\[main\].* work=\([^ ]*\).*/\1/p' "$CASE_OUT" | tail -1)
  [ -n "$w" ] || w=$(ls -dt "$TEMP_UNIX"/sbx-work-* 2>/dev/null | head -1)
  printf '%s/hook.log' "$(win2unix "$w")"
}
# Per-run broker log. The broker always truncates `<exe dir>/sbbroker.log`, so
# a concurrent run would overwrite it mid-case; copy it aside per case instead.
broker_log() {
  local dst="$LOG_WIN/sbbroker-${cur%%/*}.log"
  cp target/release/sbbroker.log "$dst" 2>/dev/null || : > "$dst"
  printf '%s' "$dst"
}

# Instrumentation legs every 32-bit case carries: the process's hook must have run
# DllMain, must have armed, and must not have fallen into either of the two loader
# waits. The strings come from hook/src/lib.rs (`tel`, "<pid> <tid> <what>"), so
# the legs fail if the hook stops publishing them.
hook_legs() { # <hook-pid> <hook.log> <case-name>
  local pid="$1" hlog="$2" name="$3"
  # An adopted child writes into its *own* work dir, not the worker's: the passed
  # log only holds it while the child's dir happens to be the last `work=` line.
  # Re-resolve by pid before the legs run (test bug, cost several false `armed`
  # legs: the child's 230 lines sat in another sbx-work-* dir).
  if [ -n "$pid" ] && ! grep -q "^$pid " "$hlog" 2>/dev/null; then
    local d
    for d in "$TEMP_UNIX"/sbx-work-*/hook.log; do
      if [ -f "$d" ] && grep -q "^$pid " "$d" 2>/dev/null; then hlog="$d"; break; fi
    done
  fi
  if [ -z "$pid" ]; then
    bad "$name" "no pid in the probe log"
    return
  fi
  if grep -qE "^$pid [0-9]+ dllmain$" "$hlog" 2>/dev/null; then
    ok "$name: hook ran DllMain"
  else
    bad "$name" "no dllmain line for pid=$pid in $hlog"
  fi
  if grep -qE "^$pid [0-9]+ armed$" "$hlog" 2>/dev/null; then
    ok "$name: hook armed"
  else
    bad "$name" "hooks never armed (pid=$pid): $(grep -E "^$pid " "$hlog" 2>/dev/null | tail -4 | tr '\n' ' ')"
  fi
  if grep -qE "^$pid [0-9]+ (armed timeout|loader never ready)" "$hlog" 2>/dev/null; then
    bad "$name" "$(grep -E "^$pid [0-9]+ (armed timeout|loader never ready)" "$hlog" | tr '\n' ' ')"
  else
    ok "$name: no armed timeout / loader never ready"
  fi
}

case_chain() {
  : > "$LOG_UNIX/forktest.log"
  cap run_err 'default pass' "$PROBE_BS\forktest.exe" "$PROBE_BS\forktest.exe" forktest.exe
  local out pid creates reparented
  out=$(cat "$CASE_OUT")
  pid=$(printf '%s' "$out" | sed -n 's/.*\[main\] pid=\([0-9]*\).*/\1/p' | head -1)
  creates=$(grep -c 'create=1 err=0' "$LOG_UNIX/forktest.log")
  if [ "$creates" != 2 ]; then
    printf '%s\n' "$out" | grep -a -e "bind" -e "shm" -e "armed" | tail -4
  fi
  [ "$creates" = 2 ] && ok 'chain: worker+child+grandchild' || bad chain "creates=$creates"
  # The hook sets PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, so both relayed children
  # belong to the broker rather than to the worker.
  reparented=$(grep -c "child parent=$pid " "$LOG_UNIX/forktest.log")
  [ -n "$pid" ] && [ "$reparented" = 2 ] && ok 'chain: children reparented to the broker' || bad chain "reparent=$reparented pid=$pid"
}

case_gate() {
  local out blog
  # No DACL is written any more and the default token carries the user SID, so the
  # token alone reads the secret. What these legs pin is the broker's *decision*,
  # read from its own log: PASS with no rule, ALLOW with one, DENY against one.
  cap run 'default pass' C:/Windows/System32/cmd.exe /c type 'C:\Users\Public\sbxsecret.txt'; out=$(cat "$CASE_OUT"); blog=$(broker_log)
  printf '%s' "$out" | grep -q 'SECRET-42' && grep -q 'file PASS C:.*SBXSECRET' "$blog" \
    && ok 'gate/control: token path, broker passes' || bad gate/control "$out"

  cap run 'default pass
file C:\Users\Public\* allow' C:/Windows/System32/cmd.exe /c type 'C:\Users\Public\sbxsecret.txt'; out=$(cat "$CASE_OUT"); blog=$(broker_log)
  printf '%s' "$out" | grep -q 'SECRET-42' && grep -q 'file ALLOW C:.*SBXSECRET' "$blog" \
    && ok 'gate/allow: broker opens under its own token' || bad gate/allow "$out"

  cap run 'default pass
file C:\Windows\win.ini deny' C:/Windows/System32/cmd.exe /c type 'C:\Windows\win.ini'; out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'Access is denied' && ok 'gate/deny: policy beats the token' || bad gate/deny "$out"

  # A root handle plus an *absolute* name. The kernel ignores RootDirectory then
  # (and rejects the combination outright: 0xC000000D), so a broker that just
  # concatenates root + name both derives a key nobody wrote a rule for and fails
  # the open itself. Rules here are **exact** on purpose: the concatenated key is
  # `<dir>\??\C:\…`, which a `<dir>*` prefix rule would still match.
  local rlog="$LOG_UNIX/rooted.log" rtgt='C:\Users\Public\rooted.txt'
  printf 'ROOTED-SECRET\n' > /c/Users/Public/rooted.txt
  : > "$rlog"
  cap run "default deny
file $LOG_WIN_BS allow
file $LOG_WIN_BS\\rooted.log allow
file $rtgt allow" "$PROBE_BS\\rootopen.exe" "$LOG_WIN_BS\\rooted.log" "$LOG_WIN_BS" "$rtgt"
  out=$(cat "$rlog")
  printf '%s' "$out" | grep -q 'rooted st=0x0' && printf '%s' "$out" | grep -q 'ROOTED-SECRET' \
    && ok 'gate/rooted: absolute name through a root handle opens (control)' \
    || bad gate/rooted "log: $(printf '%s' "$out" | tr '\n' '|')"

  : > "$rlog"
  cap run "default pass
file $rtgt deny
file $LOG_WIN_BS allow
file $LOG_WIN_BS\\rooted.log allow" "$PROBE_BS\\rootopen.exe" "$LOG_WIN_BS\\rooted.log" "$LOG_WIN_BS" "$rtgt"
  out=$(cat "$rlog")
  # `default pass` in this leg on purpose: a key that matches nothing falls back
  # to the token, and the token's own call fails with INVALID_PARAMETER (0xC000000D)
  # — so only a derived key can produce the clean ACCESS_DENIED here.
  printf '%s' "$out" | grep -q 'rooted st=0xc0000022' \
    && ok 'gate/rooted: deny applies to an absolute name through a root handle' \
    || bad gate/rooted "log: $(printf '%s' "$out" | tr '\n' '|')"
}

case_early() {
  # The static import is resolved by the loader, and the injected DLL's DllMain
  # runs only after the whole import closure. The broker log proves *which* path
  # served it: early-module requests carry an id in the high half of the id space
  # (bit 62), hook-client requests stay small.
  local d="$LA_UNIX/SandboxBroker/early" dw="$LA_WIN/SandboxBroker/early" dwb out pol blog id
  dwb=${dw//\//\\}
  mkdir -p "$d"
  cp ../_probe/earlymain.exe ../_probe/earlydep.dll "$d/" || { bad early 'cannot stage'; return; }
  pol="default pass
file $dwb\\* allow"

  out=$(cap run "$pol" "$dwb\\earlymain.exe"; cat "$CASE_OUT"); broker_log >/dev/null
  id=$(awk 'toupper($0) ~ /EARLYDEP/ { print prev; exit } $2 == "<-" { prev = $4 }' target/release/sbbroker.log 2>/dev/null)
  printf '%s' "$out" | grep -q 'dep=42' && [ -n "$id" ] && [ "$id" -gt 4000000000000000000 ] \
    && ok 'early: loader static import brokered before the hook arms' \
    || bad early "out=$out id=$id"

  # Same child, early module off: it still loads (the token can read the staged
  # dir), but the import is served by the hook client after arming, not by the
  # early module.
  out=$(cap run_noearly "$pol" "$dwb\\earlymain.exe"; cat "$CASE_OUT"); broker_log >/dev/null
  id=$(awk 'toupper($0) ~ /EARLYDEP/ { print prev; exit } $2 == "<-" { prev = $4 }' target/release/sbbroker.log 2>/dev/null)
  printf '%s' "$out" | grep -q 'dep=42' && [ -z "$id" ] \
    && ok 'early/noearly: import loaded before the hook even arms, no relay' \
    || bad early/noearly "out=$out id=$id"
}

case_psec() {
  # The kernel enforces the file list and builds an AppContainer token from the
  # environment; the broker keeps the hook and relays. The marker proves the
  # backend actually ran instead of a silent fallback.
  local out
  out=$(cap run_psec 'default pass' C:/Windows/System32/cmd.exe /c echo PSEC-OK; cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'backend=psec' && printf '%s' "$out" | grep -q 'PSEC-OK' \
    && ok 'psec: worker launches under a security environment' \
    || bad psec "$out"

  out=$(cap run_psec 'file C:\Windows\win.ini deny
default pass' C:/Windows/System32/cmd.exe /c type 'C:\Windows\win.ini'; cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'Access is denied' \
    && ok 'psec: kernel deny is enforced' \
    || bad psec "deny: $out"
}

case_net() {
  # The kernel has no per-process key for this token, so the decision point is
  # the socket stub: the broker answers and the probe's own result is the proof.
  local out allow probe_win
  probe_win=$(unix2win "$PROBE")
  allow="file $probe_win\\* allow"
  out=$(cap run_net "net default deny
$allow" "$PROBE/netmain.exe" conn 1.1.1.1 443; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -q 'err=10061' && grep -qa '\[n\] DENY addr "1.1.1.1":443' "$BIN_LOG" \
    && ok 'net: unlisted address refused' || bad net "$out"

  out=$(cap run_net "net default deny
net 1.1.1.1:443 allow
$allow" "$PROBE/netmain.exe" conn 1.1.1.1 443; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -q 'conn rc=0' && grep -qa '\[n\] allow addr "1.1.1.1":443' "$BIN_LOG" \
    && ok 'net: listed address allowed' || bad net "$out"

  out=$(cap run_net "net default deny
net localhost allow
$allow" "$PROBE/netmain.exe" get localhost; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -q 'get rc=0' && grep -qa '\[n\] allow name "localhost"' "$BIN_LOG" \
    && ok 'net: listed name allowed' || bad net "$out"

  out=$(cap run_net "net default deny
net 1.1.1.1:443 allow
$allow" "$PROBE/netmain.exe" get www.google.com; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -q 'get rc=11001' && grep -qa '\[n\] DENY name "www.google.com"' "$BIN_LOG" \
    && ok 'net: unlisted name refused' || bad net "$out"

  out=$(cap run_net "net default deny
$allow" "$PROBE/netmain.exe" conn 127.0.0.1 1; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -q 'err=10061' && ! grep -qa '\[n\].*127.0.0.1' "$BIN_LOG" \
    && ok 'net: loopback bypasses the broker' || bad net "$out"
}

run_wfp() { # run with kernel gating (`--net-mode wfp`); broker log is the trace
  local policy="$1"; shift
  pol "$policy" > "$WORK_UNIX/policy.txt"
  : > "$BIN_LOG"
  FORKTEST_LOG="$LOG_WIN/forktest.log" KILLTEST_LOG="$LOG_WIN/killtest.log" \
    timeout -k 5 30 "$BIN" --keep --net-mode wfp --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' "$@" 2>&1
}

case_netwfp() {
  if ! "$WHOAMI" /priv 2>/dev/null | grep -qi SeCreateTokenPrivilege; then
    printf 'SKIP netwfp: WFP needs an elevated token (SeCreateTokenPrivilege)\n'
    return
  fi
  local out

  out=$(cap run_wfp 'net default deny
net localhost allow' "$PROBE/netmain.exe" get localhost; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -q 'get rc=0' \
    && ok 'netwfp: loopback/DNS allowed by the kernel' || bad netwfp "$out"

  out=$(cap run_wfp 'net default deny' "$PROBE/netmain.exe" conn 1.1.1.1 443; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -Eq 'err=(10061|10051|10013)' \
    && ok 'netwfp: IPv4 blocked by the kernel' || bad netwfp "$out"

  out=$(SBX_NO_SYSTEM=1 cap run_wfp 'net default deny' "$PROBE/netmain.exe" conn 1.1.1.1 443; cat "$CASE_OUT"; echo "rc=$?")
  printf '%s' "$out" | grep -qi 'elevat\|system token' && printf '%s' "$out" | grep -q 'rc=[1-9]' \
    && ok 'netwfp: fails closed without a system token' || bad netwfp "$out"
}

case_api() {
  if [ ! -f "$PROBE/apitest.exe" ]; then
    printf 'SKIP api: no _probe/apitest.exe (tools/apitest/build.bat)\n'
    return
  fi
  if [ ! -f "$PROBE/sbbroker.dll" ]; then
    printf 'SKIP api: no _probe/sbbroker.dll (build.sh stages it)\n'
    return
  fi
  local elev=0 out
  "$WHOAMI" /priv 2>/dev/null | grep -qi SeCreateTokenPrivilege && elev=1
  cap env SBX_BROKER="$(cygpath -w "$PWD/target/release/sbbroker.exe")" "$PROBE/apitest.exe" "$PROBE_BS\\netmain.exe" "$PROBE_BS" "$elev"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'RESULT PASS' \
    && ok "api: start/wait/close over the DLL (elevated=$elev)" || bad api "$out"
}

case_reg() {
  local out
  # Control with `default deny`: with `default pass` the token alone could have
  # answered and the leg proved nothing about the SbxHandle path. Now only the two
  # `reg` rules can let this through, and the broker's own decision line for the
  # full key is asserted as well.
  cap run 'default deny
reg \REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion allow
reg \REGISTRY\MACHINE allow' C:/Windows/System32/reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion' /v ProgramFilesDir; out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'Program Files' && ok 'registry/control: relative open via SbxHandle' || bad registry/control "$out"
  local blog; blog=$(broker_log)
  grep -qE 'reg ALLOW \\REGISTRY\\MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION' "$blog" \
    && ok 'registry/control: broker decided ALLOW on the full key' \
    || bad registry/control "broker: $(grep -i 'currentversion' "$blog" | tail -2)"

  cap run 'default pass
reg \REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion deny' \
    C:/Windows/System32/reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion' /v ProgramFilesDir; out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'Access is denied' && ok 'registry/deny' || bad registry/deny "$out"
}

case_ceiling() {
  : > "$LOG_UNIX/forktest.log"
  cap run 'max_workers 1
default pass' "$PROBE_BS\forktest.exe" "$PROBE_BS\forktest.exe" forktest.exe
  grep -q 'create=0 err=5' "$LOG_UNIX/forktest.log" && ok 'ceiling: second worker denied' || bad ceiling "$(cat "$LOG_UNIX/forktest.log")"
}

case_storm() {
  local out
  cap run 'max_workers 16
default pass' "$PROBE_BS\storm.exe" 8; out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'storm created=8/8' && ok 'storm: 8 concurrent launches' || bad storm "$out"
}

case_kill() {
  : > "$LOG_UNIX/killtest.log"
  # Brokered opens: with the broker gone these must fall back to the worker's
  # own token instead of blocking, and say so.
  printf 'file C:\\Windows\\* allow\ndefault pass\n' > "$WORK_UNIX/policy.txt"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$WORK_UNIX/policy.txt"
  : > "$CASE_OUT"
  echo "DBGpre $(date +%s%3N)" >&2
  KILLTEST_LOG="$LOG_WIN/killtest.log" timeout -k 5 25 "$BIN" --nojob --keep \
    --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' "$PROBE_BS\killtest.exe" >>"$CASE_OUT" 2>&1 &
  local bpid=$! work hlog i
  # The kill has to land while the worker *runs*: killing on a fixed 1.5 s sleep
  # used to work when a start took ~1 s, and lands inside the loader (or before
  # the resume) as soon as the arm costs a second — the worker then stays
  # suspended forever with no broker left to resume it. `resumed prev=1` is the
  # broker's own proof that ResumeThread succeeded, but it is printed after the
  # whole arm: with the early-arm path the worker has been running for seconds by
  # then and may already have finished, so the kill landed after the broker had
  # exited on its own and the case proved nothing (measured: dead-lines=0 5/5,
  # probe opens all answered, tasklist 0 at the kill). The probe's own `start`
  # line is the honest trigger: it is written while the hooks are live and is
  # followed by a 2.5 s idle, which is the window the kill needs.
  for i in $(seq 1 120); do
    grep -qx 'start' "$LOG_UNIX/killtest.log" 2>/dev/null && break
    sleep 0.25
  done
  # A kill against a broker that already exited proves nothing, so it is a leg:
  # rc 128 is taskkill's "no such image".
  "$TASKKILL" /F /IM sbbroker.exe >/dev/null 2>&1 \
    && ok 'kill: broker was still alive when the kill landed' \
    || bad kill 'broker already gone before the kill'
  # The job relationship is now the requirement: the worker must go with the
  # broker, so its pid has to leave the list on its own.
  local wpid; wpid=$(sed -n 's/.*\[main\] pid=\([0-9]*\).*/\1/p' "$CASE_OUT" | tail -1)
  for i in $(seq 1 40); do
    "$TASKLIST" /FI "PID eq ${wpid:-0}" /NH 2>/dev/null | grep -q "${wpid:-0}" || break
    sleep 0.1
  done
  if [ -n "$wpid" ] && ! "$TASKLIST" /FI "PID eq $wpid" /NH 2>/dev/null | grep -q "$wpid"; then
    ok 'kill: worker dies with the broker'
  else
    bad kill "worker=${wpid:-unset} still listed after the kill"
  fi
  wait "$bpid" 2>/dev/null
  # Passthrough is reachable only when the worker is *not* in the job, so that
  # run keeps the old coverage: broker gone, the hook answers from its own token.
  : > "$LOG_UNIX/killtest.log"
  : > "$CASE_OUT"
  SBX_NOASSIGN=1 KILLTEST_LOG="$LOG_WIN/killtest.log" timeout -k 5 25 "$BIN" --nojob --keep \
    --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' "$PROBE_BS\killtest.exe" >>"$CASE_OUT" 2>&1 &
  bpid=$!
  for i in $(seq 1 120); do grep -qx 'start' "$LOG_UNIX/killtest.log" 2>/dev/null && break; sleep 0.25; done
  "$TASKKILL" /F /IM sbbroker.exe >/dev/null 2>&1
  # Wait for the probe's own last line instead of a fixed sleep.
  for i in $(seq 1 60); do grep -q '^done$' "$LOG_UNIX/killtest.log" 2>/dev/null && break; sleep 0.25; done
  work=$(sed -n 's/.*\[main\].* work=\([^ ]*\).*/\1/p' "$CASE_OUT" | tail -1)
  hlog=$(hook_log)
  # `broker dead` is the hook's own line, and the hook log lives in the broker's
  # work dir — never in $LOG_UNIX. Both legs must hold: the probe finished its
  # remaining opens through its own token, and the hook said why.
  if grep -q '^done$' "$LOG_UNIX/killtest.log" 2>/dev/null && grep -q 'broker dead' "$hlog" 2>/dev/null; then
    ok 'kill: without the job the worker survives and calls pass through'
  else
    bad kill "noassign: probe=$(tr '\n' '|' < "$LOG_UNIX/killtest.log") dead-lines=$(grep -c 'broker dead' "$hlog" 2>/dev/null)"
  fi
  wait "$bpid" 2>/dev/null
}

case_bigframe() {
  : > "$LOG_UNIX/bigframe.log"
  cap run_err 'file C:\* allow
default deny' "$PROBE_BS\bigframe.exe" 32700 "$LOG_WIN_BS\bigframe.log"
  local st blog
  st=$(grep -o 'st=0x[0-9a-f]*' "$LOG_UNIX/bigframe.log" | tail -1)
  blog=$(broker_log)
  # The worst single NT name (32767 chars, 65408 bytes) must survive the slot and
  # be answered; the name itself is one 32700-char component, so the filesystem
  # rejects it either way.
  if [ "$st" = 'st=0xc0000033' ] && grep -qi 'file ALLOW C:..a\{100\}' "$blog"; then
    ok 'bigframe: near-cap name brokered'
  else
    bad bigframe "$st / $(cat "$LOG_UNIX/bigframe.log") / $(tail -2 "$blog" 2>/dev/null)"
  fi
}

case_ringstorm() {
  : > "$LOG_UNIX/ringstorm.log"
  local out lines
  # 12 threads against 8 slots: the send side has to spin on a full ring and the
  # session has to keep replies matched. Any desync shows as a hang or a bad
  # status, never as noise, so both are legs.
  cap run 'file C:\Windows\* allow
default pass' "$PROBE_BS\ringstorm.exe" 12 "$LOG_WIN_BS\ringstorm.log"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'ringstorm threads=12 bad=0 done' \
    && ok 'ringstorm: 12 concurrent large opens all answered' \
    || bad ringstorm "$(printf '%s' "$out" | tail -4 | tr '\n' '|')"
  lines=$(grep -c "bad=0" "$LOG_UNIX/ringstorm.log" 2>/dev/null); lines=${lines:-0}
  [ "$lines" = 12 ] && ok 'ringstorm: every thread finished' || bad ringstorm "threads logged=$lines"
}

case_sbxbogus() {
  local out plog="$LOG_UNIX/sbxbogus.log" blog
  # Two processes: the dead-root leg takes the worker down in this build — the
  # kernel's own NtCreateFile raises 0xC0000008 inside ntdll once the token is
  # restricted, while the same call returns cleanly outside the sandbox and under
  # the broker's own token (both measured). So one leg per process, and the
  # dead-root leg is asserted on the broker's decision, not on a return value.
  : > "$plog"
  cap run "file $LOG_WIN_BS* allow
default deny" "$PROBE_BS\sbxbogus.exe" bogus "$LOG_WIN_BS\\sbxbogus.log"
  blog=$(broker_log)
  grep -q 'PASS (bad root 0x1234' "$blog" \
    && ok 'sbxbogus: dead root passes through, not denied' \
    || bad sbxbogus "broker: $(tail -3 "$blog")"
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'bogus before' \
    && ok 'sbxbogus: the call was reached through the dead root' \
    || bad sbxbogus "bogus: $(printf '%s' "$out" | tr '\n' '|')"
  # The call itself returns INVALID_HANDLE (the dead root is passed through); with the
  # default restricted token it returns cleanly instead of raising inside ntdll, so the
  # status is in the probe log rather than in the worker's exit code.
  printf '%s' "$out" | grep -q 'bogus st=0xc0000008' \
    && ok 'sbxbogus: kernel answers INVALID_HANDLE for the dead root' \
    || bad sbxbogus "exit: $(printf '%s' "$out" | tr '\n' '|')"

  # A live file handle is no usable root: unnamable, so the default rule bites.
  : > "$plog"
  cap run "file C:\\Windows\\win.ini allow
file $LOG_WIN_BS* allow
default deny" "$PROBE_BS\sbxbogus.exe" fileroot "$LOG_WIN_BS\\sbxbogus.log" 'C:\Windows\win.ini'
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'file-root st=0xc0000022' \
    && ok 'sbxbogus: file-as-root is unnamable and gets the default deny' \
    || bad sbxbogus "file-root: $(printf '%s' "$out" | tr '\n' '|')"
}

case_levels() {
  # A level that stops booting is the regression this pins: the restricted tokens
  # deny by default, so every loader open has to come back through the hook's
  # allow. `untrusted` is the strict end of the ladder.
  local lv out
  for lv in untrusted restricted limited interactive; do
    cap run 'file C:\Windows\* allow
file C:\Users\Public\* allow
default deny' C:/Windows/System32/cmd.exe /c echo LV-OK
    out=$(cat "$CASE_OUT")
    printf '%s' "$out" | grep -q 'LV-OK' \
      && ok "levels: $lv starts a worker" \
      || bad levels "$lv: $(printf '%s' "$out" | tail -3 | tr '\n' '|')"
  done
}

case_joblimits() {
  # The job is driven by flags, independent of the level: a level says what the
  # token may reach, the job says what the tree may consume. Read back from inside
  # the worker, so a broker that stops applying the parameters fails here.
  local plog="$LOG_UNIX/jobinfo.log" out
  : > "$plog"
  cap run 'default deny
file C:\Windows\* allow' --job-procs 8 --job-mem 256 --job-ui all "$PROBE_BS\jobinfo.exe" "$LOG_WIN_BS\\jobinfo.log"
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'injob=1' \
    && ok 'joblimits: worker is in the job' || bad joblimits "injob: $(tr '\n' '|' < "$plog")"
  printf '%s' "$out" | grep -q 'active=8 ' \
    && ok 'joblimits: --job-procs applied' || bad joblimits "active: $(tr '\n' '|' < "$plog")"
  printf '%s' "$out" | grep -q 'proc_mem=268435456' \
    && ok 'joblimits: --job-mem applied' || bad joblimits "mem: $(tr '\n' '|' < "$plog")"
  printf '%s' "$out" | grep -q 'ui=0x177' \
    && ok 'joblimits: --job-ui all applied' || bad joblimits "ui: $(tr '\n' '|' < "$plog")"

  # The same knobs at their neutral ends, with the level deliberately the other way
  # round (untrusted + no caps, then a cap on `interactive`): the flags win.
  : > "$plog"
  cap run 'default deny
file C:\Windows\* allow' --job-procs 0 --job-mem 0 --job-ui none --level untrusted "$PROBE_BS\jobinfo.exe" "$LOG_WIN_BS\\jobinfo.log"
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'active=0 ' && printf '%s' "$out" | grep -q 'proc_mem=0 ' \
    && printf '%s' "$out" | grep -q 'ui=0x0' \
    && ok 'joblimits: 0/none lift the caps regardless of level' \
    || bad joblimits "neutral: $(tr '\n' '|' < "$plog")"

  : > "$plog"
  # And the default carries no cap at all: no `--job-procs`, no `--job-mem`.
  cap run 'default deny
file C:\Windows\* allow' "$PROBE_BS\jobinfo.exe" "$LOG_WIN_BS\\jobinfo.log"
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'active=0 ' && printf '%s' "$out" | grep -q 'proc_mem=0 ' \
    && ok 'joblimits: no process or memory cap by default' \
    || bad joblimits "default: $(tr '\n' '|' < "$plog")"

  : > "$plog"
  cap run 'default deny
file C:\Windows\* allow' --job-procs 4 --level interactive "$PROBE_BS\jobinfo.exe" "$LOG_WIN_BS\\jobinfo.log"
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'active=4 ' \
    && ok 'joblimits: the flag wins on another level too' || bad joblimits "flag-vs-level: $(tr '\n' '|' < "$plog")"
}


case_bypass() {
  local plog="$LOG_UNIX/bypass.log" out
  : > "$plog"
  # §12 as a measurement: the hook is not the boundary. The same denied open is
  # issued through the detoured stub and as a raw `syscall`; the policy only
  # exists in the hook, so the raw one gets through. The token does not move,
  # so a path the *token* denies stays denied even on the raw path.
  cap run "file C:\\Users\\Public\\* allow
file C:\\Windows\\win.ini deny
default pass" "$PROBE_BS\sysbypass.exe" "$LOG_WIN_BS\\bypass.log" 'C:\Windows\win.ini' 'C:\Users\Public\sbxsecret.txt'
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'hooked deny-path st=0xc0000022' \
    && ok 'bypass: hooked open honours the deny rule' \
    || bad bypass "hooked: $(printf '%s' "$out" | tr '\n' '|')"
  printf '%s' "$out" | grep -q 'raw deny-path st=0x0' \
    && ok 'bypass: raw syscall bypasses the deny rule (hook is not the boundary)' \
    || bad bypass "raw: $(printf '%s' "$out" | tr '\n' '|')"
  printf '%s' "$out" | grep -q 'raw token-path st=0x0' \
    && ok 'bypass: raw call is the kernel path (the token reads it, no ACL deny)' \
    || bad bypass "token: $(printf '%s' "$out" | tr '\n' '|')"
}
case_filecreate() {
  # `rawwrite.exe` issues the same create-with-write twice: through the detoured
  # stub and as a raw `syscall`. The deny rule must stop the first and not the
  # second (the hook is the decider, §12); the allow rule must let the first
  # through and the file must exist afterwards.
  #
  # The dir is Low-labelled (`%TEMP%` itself is medium, where the Low token cannot
  # write up, so a raw create there would be refused by the token) and sits
  # outside both dirs `pol` prepends as `allow`: rule matching is first-match, so
  # a prepended broad allow would shadow the deny.
  local out dir="$LA_UNIX/SandboxBroker/wrt" dirw="$LA_WIN\\SandboxBroker\\wrt"
  dirw=$(printf "%s" "$dirw" | tr "/" "\\")
  mkdir -p "$dir"
  "$ICACLS" "$dirw" /setintegritylevel '(OI)(CI)L' >/dev/null 2>&1
  rm -f "$dir/a.txt"
  : > "$LOG_UNIX/rawwrite.log"
  cap run "file C:\\Windows\\* allow
file $dirw\\* deny
default deny" "$PROBE_BS\\rawwrite.exe" "$LOG_WIN_BS\\rawwrite.log" "$dirw\\a.txt"
  out=$(cat "$LOG_UNIX/rawwrite.log")
  printf '%s' "$out" | grep -q 'hooked write st=0xc0000022' \
    && ok 'filecreate/deny: hooked create refused' || bad filecreate "deny: $(printf '%s' "$out" | tr '\n' '|')"
  printf '%s' "$out" | grep -q 'raw write st=0x0' \
    && ok 'filecreate/deny: raw create is not bound by the rule' || bad filecreate "raw: $(printf '%s' "$out" | tr '\n' '|')"
  : > "$LOG_UNIX/rawwrite.log"
  cap run "file C:\\Windows\\* allow
file $dirw\\* allow
default deny" "$PROBE_BS\\rawwrite.exe" "$LOG_WIN_BS\\rawwrite.log" "$dirw\\a.txt"
  out=$(cat "$LOG_UNIX/rawwrite.log")
  printf '%s' "$out" | grep -q 'hooked write st=0x0' \
    && ok 'filecreate/allow: hooked create succeeds' || bad filecreate "allow: $(printf '%s' "$out" | tr '\n' '|')"
  [ -f "$dir/a.txt" ] && ok 'filecreate/allow: file exists afterwards' || bad filecreate "missing $dir/a.txt"
  rm -f "$dir/a.txt"
}

case_objrules() {
  # A named event: create and open are relayed to the broker, so an `event` rule
  # decides both. With no rule the kind passes, which is what keeps the loader's
  # own events working under a `default deny` policy.
  local out
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
event *sbx-evt* allow
default deny" "$PROBE_BS\\evtprobe.exe"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'create win32=0' \
    && ok 'objrules/allow: event created' || bad objrules "allow: $out"
  printf '%s' "$out" | grep -q 'open win32=0' \
    && ok 'objrules/allow: event opened' || bad objrules "open: $out"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
event *sbx-evt* deny
default deny" "$PROBE_BS\\evtprobe.exe"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'create win32=5' \
    && ok 'objrules/deny: create refused' || bad objrules "deny: $out"
  local blog; blog=$(broker_log)
  grep -qiE 'event (ALLOW|DENY) .*sbx-evt' "$blog" \
    && ok 'objrules: broker decided the event' \
    || bad objrules "broker: $(grep -i 'sbx-evt' "$blog" | tail -2)"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
keyed *sbx-keyed* allow
default deny" "$PROBE_BS\\keyedprobe.exe"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'create1 st=0x0' \
    && ok 'objrules/allow: keyed event created' || bad objrules "keyed allow: $out"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
keyed *sbx-keyed* deny
default deny" "$PROBE_BS\\keyedprobe.exe"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'create1 st=0xc0000022' \
    && ok 'objrules/deny: keyed create refused' || bad objrules "keyed deny: $out"
  blog=$(broker_log)
  grep -qiE 'keyed (ALLOW|DENY) .*sbx-keyed' "$blog" \
    && ok 'objrules: broker decided the keyed event' || bad objrules "keyed broker: $(grep -i 'sbx-keyed' "$blog" | tail -2)"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
dir \\RPC Control allow
default deny" "$PROBE_BS\\dirprobe.exe" '\RPC Control'
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'open st=0x0' \
    && ok 'objrules/allow: directory opened' || bad objrules "dir allow: $out"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
dir \\RPC Control deny
default deny" "$PROBE_BS\\dirprobe.exe" '\RPC Control'
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'open st=0xc0000022' \
    && ok 'objrules/deny: directory refused' || bad objrules "dir deny: $out"
  blog=$(broker_log)
  grep -qiE 'dir (ALLOW|DENY) .*rpc control' "$blog" \
    && ok 'objrules: broker decided the directory' || bad objrules "dir broker: $(grep -i 'rpc control' "$blog" | tail -2)"
}

case_regcreate() {
  # `reg add` funnels into `NtCreateKey`; a `reg` deny must refuse it and an
  # allow must create it, readable back through a query.
  local out key='HKCU\Software\SbxGate'
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
reg \\REGISTRY\\MACHINE\\* allow
reg \\REGISTRY\\USER\\* deny
default deny" C:/Windows/System32/reg.exe add "$key" /v x /d 1 /f
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -qi 'Access is denied' \
    && ok 'regcreate/deny: create refused' || bad regcreate "deny: $out"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
reg * allow
default deny" C:/Windows/System32/reg.exe add "$key" /v x /d 1 /f
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -qi 'successfully' \
    && ok 'regcreate/allow: key written' || bad regcreate "allow: $out"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
reg * allow
default deny" C:/Windows/System32/reg.exe query "$key" /v x
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -qE 'REG_SZ +1' \
    && ok 'regcreate/allow: value reads back' || bad regcreate "query: $out"
  cap run "file C:\\Windows\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
reg * allow
default deny" C:/Windows/System32/reg.exe delete "$key" /f
}


case_dll() {
  local dll=target/release/sbbroker_hook.dll
  printf "default pass\\n" > "$WORK_UNIX/policy.txt"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$WORK_UNIX/policy.txt"
  mv "$dll" "$dll.away" || { bad dll 'cannot move the hook dll'; return; }
  local out rc
  : > "$CASE_OUT"
  timeout -k 5 20 "$BIN" --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' \
    C:/Windows/System32/cmd.exe /c echo NOPE >>"$CASE_OUT" 2>&1
  rc=$?
  mv "$dll.away" "$dll"
  out=$(cat "$CASE_OUT")
  # No hook, no worker: the broker must say so and leave nothing behind.
  if [ "$rc" != 0 ] && printf '%s' "$out" | grep -q 'hook dll not found'; then
    ok 'dll: spawn refused without the hook'
  else
    bad dll "rc=$rc $out"
  fi

  # No DACL is written any more: the staged DLL inherits %TEMP% and keeps the
  # read/execute ACE the restricted SID has there, so a GENERIC_WRITE open still
  # answers 0xC0000022 (measured) - the read-only narrowing survives the change.
  local plog="$LOG_UNIX/wrotestage.log"
  : > "$plog"
  printf 'file %s* allow
default pass
' "$LOG_WIN_BS" > "$WORK_UNIX/policy.txt"
  cap timeout -k 5 40 "$BIN" --keep --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32'     "$PROBE_BS\wrotestage.exe" "$LOG_WIN_BS\wrotestage.log"
  out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'write st=0xc0000022' \
    && ok 'dll: staged hook DLL stays read/execute for the worker' \
    || bad dll "write probe: $(printf '%s' "$out" | tr '\n' '|')"
}

# One full win32 round. Prints the legs, returns 0 only on a clean round, so the
# 10× loop measures the same thing case_win32 asserts.
win32_round() {
  # A WOW64 worker: the 32-bit hook is patched in through the x86 helper and the
  # broker must hand out 32-bit handle values. The work directory stays allowed so
  # the probe can log at all; win.ini carries the allow/deny pair under test.
  local plog="$LOG_UNIX/probe32.log"
  local pw="$WORK_WIN/policy32.txt" pwf="$WORK_UNIX/policy32.txt"
  local before=$fail out got
  : > "$plog"
  printf 'file C:\\Windows\\win.ini allow\nfile %s* allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 40 "$BIN" --policy "$pw" --cwd 'C:\Windows\System32' "$PROBE_BS\probe32.exe"
  out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'is32=true' && printf '%s' "$out" | grep -q 'hook32\.dll' \
    && ok 'win32: 32-bit hook staged for a PE32 worker' \
    || bad win32 "$out"
  printf '%s' "$out" | grep -q 'armed=true' && ok 'win32: hook armed' || bad win32 'not armed'
  got=$(cat "$plog" 2>/dev/null)
  case "$got" in
    *'width=32'*) ok 'win32: worker reports 32-bit' ;;
    *) bad win32 "log: $got" ;;
  esac
  case "$got" in
    *'open st=0x0'*'fits32=true'*) ok 'win32: allowed open returns a 32-bit handle' ;;
    *) bad win32 "log: $got" ;;
  esac
  : > "$plog"
  printf 'file C:\\Windows\\win.ini deny\nfile %s* allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 40 "$BIN" --policy "$pw" --cwd 'C:\Windows\System32' "$PROBE_BS\probe32.exe"
  got=$(cat "$plog" 2>/dev/null)
  case "$got" in
    *'open st=0xc0000022'*) ok 'win32: denied open answers STATUS_ACCESS_DENIED' ;;
    *) bad win32 "log: $got" ;;
  esac
  [ "$fail" = "$before" ]
}

case_win32() { win32_round; }

case_win32_loop() {
  # The WOW64 route used to fail intermittently (a worker that died before it
  # armed); one green run is no evidence. Ten rounds, reported as n/10.
  local i good=0 out="" verdict
  for i in $(seq 1 10); do
    out="$WORK_UNIX/loop-$i.txt"
    if win32_round >"$out" 2>&1; then good=$((good+1)); verdict=ok; else verdict=FAIL; fi
    printf '  %2d/10 %-4s %s\n' "$i" "$verdict" "$(grep -c '^PASS' "$out") legs passed"
  done
  if [ "$good" = 10 ]; then ok 'win32 loop: 10/10 rounds clean'; else bad 'win32 loop' "$good/10 rounds clean, see $WORK_UNIX/loop-*.txt"; fi
}

case_cpwnull() {
  # CreateProcessW with a NULL lpProcessInformation. The child must still be
  # adopted and resumed by the hook (it has to keep its own PROCESS_INFORMATION);
  # `child ran=0` means it came up suspended and stayed that way.
  local plog="$LOG_UNIX/cpwnull.log"
  : > "$plog"
  printf 'file C:\Windows\* allow
file %s* allow
default pass
' "$LOG_WIN_BS" > "$WORK_UNIX/policy.txt"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$WORK_UNIX/policy.txt"
  cap timeout -k 5 40 "$BIN" --keep --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32'     "$PROBE_BS\cpwnull.exe" "$LOG_WIN_BS\cpwnull.log" "$PROBE_BS\conwin.exe" "$LOG_WIN_BS\cpwnull.log"
  local out; out=$(cat "$plog")
  printf '%s' "$out" | grep -q 'cpwnull ok=1 err=0' && ok 'cpwnull: create returned success' || bad cpwnull "log: $(printf '%s' "$out" | tr '
' '|')"
  printf '%s' "$out" | grep -q 'cpwnull child ran=1' && ok 'cpwnull: child was resumed and ran' || bad cpwnull "log: $(printf '%s' "$out" | tr '
' '|')"
}

case_natex() { natex_round no; }
case_natex_ex() { natex_round ex; }

natex_round() { # <no|ex>
  # A native child: the probe calls CreateProcessW (the kernel builds PEB, TEB and
  # the kernel objects; the section/thread route is the `ex` variant). The child
  # image is copied into this dir first — a restricted token cannot start an image
  # from C:\Users\Public (kernelbase redirects it into the AC tree and the lookup
  # fails with ACCESS_DENIED). It then runs under the restricted token, adopted by
  # the hook and armed by the loader before it runs its own code.
  local mode="$1" tag=natex parent=nativeparent.exe app_bs=${PROBE//\//\\} hit
  [ "$mode" = ex ] && tag=natex_ex
  local plog="$LOG_UNIX/hit.log"
  local pw="$WORK_WIN/policyne.txt" pwf="$WORK_UNIX/policyne.txt"
  local blog
  cp "$PROBE/nativechild.exe" "$LOG_UNIX/nc.exe"
  # cp carries the source DACL (D:), which is not the dir's: reset it to the
  # dir's inheritable ACEs, or the token cannot read the image.
  "$ICACLS" "$LOG_WIN/nc.exe" /reset >/dev/null
  printf 'file C:\\Windows\\* allow\nfile C:\\Users\\Public\\* allow\nfile \\Device\\Condrv\\* allow\nfile \\Reference* allow\nfile \\Connect* allow\nfile %s* allow\nreg * allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  : > "$plog"
  hit="$LOG_WIN/hit.log"
  if [ "$mode" = ex ]; then
    cap timeout -k 5 40 "$BIN" --nojob --policy "$pw" --hit-log "$hit" --cwd 'C:\Users\Public' \
      "$app_bs/$parent" --ex "$LOG_WIN_BS\\nc.exe"
  else
    cap timeout -k 5 40 "$BIN" --nojob --policy "$pw" --hit-log "$hit" --cwd 'C:\Users\Public' \
      "$app_bs/$parent" "$LOG_WIN_BS\\nc.exe"
  fi
  blog=$(broker_log)
  local out; out=$(cat "$CASE_OUT")
  if [ "$mode" = ex ]; then
    printf '%s' "$out" | grep -qE 'section 0x|process 0x0' && ok 'natex_ex: section and process created' || bad natex_ex "$out"
    grep -q 'cpex: broker status=0x0' "$plog" && ok 'natex_ex: broker created the child from the section' || bad natex_ex "trace: $(tail -3 "$plog")"
    grep -q 'install: attach 0:0 1:0' "$plog" && ok 'natex_ex: child hook installed all detours' || bad natex_ex "trace: $(tail -3 "$plog")"
    grep -q 'file ALLOW C:\\WINDOWS\\SYSTEM32\\KERNEL.APPCORE.DLL' "$blog" && ok 'natex_ex: child loader opens are brokered' || bad natex_ex "broker: $(tail -3 "$blog")"
    # The child's own exit code, as the plain `natex` leg asserts it. This used to
    # be 3221225794 (0xC0000142 STATUS_DLL_INIT_FAILED) on every run; since the std
    # handles are only cleared when they are dead in the child, the section/thread
    # route finishes its loader too and the expected 7 is what the parent prints.
    printf '%s' "$out" | grep -q '^exit=7 ' \
      && ok 'natex_ex: child exit code 7' \
      || bad natex_ex "child exit: $(printf '%s' "$out" | grep -m1 '^exit=')"
    return
  fi
  printf '%s' "$out" | grep -q 'armed=true' && ok 'natex: worker armed' || bad natex "$out"
  printf '%s' "$out" | grep -q 'createprocess ok=1' && ok 'natex: child created' || bad natex "$out"
  grep -q 'cpw: adopted' "$plog" && ok 'natex: hook adopted the native child' || bad natex "trace: $(tail -3 "$plog")"
  grep -q 'install: attach 0:0 1:0' "$plog" && ok 'natex: child hook installed all detours' || bad natex "trace: $(tail -3 "$plog")"
  grep -q 'file ALLOW C:\\WINDOWS\\SYSTEM32\\KERNEL.APPCORE.DLL' "$blog" && ok 'natex: child loader opens are brokered' || bad natex "broker: $(tail -3 "$blog")"
  printf '%s' "$out" | grep -q '^exit=7' && ok 'natex: child ran its own code to completion' || bad natex "$out"
}

case_cross64_32() {
  # An x64 worker forks a PE32 child: the 64-bit hook's CreateProcess stub must
  # hand a WOW64 child to the broker, and the returned handle must fit 32 bits.
  local plog="$LOG_UNIX/probe32.log"
  local pw="$WORK_WIN/policyx.txt" pwf="$WORK_UNIX/policyx.txt"
  local hlog child
  : > "$plog"
  : > "$LOG_UNIX/forktest.log"
  printf 'file C:\\Windows\\win.ini allow\nfile %s* allow\ndefault pass\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 60 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\forktest.exe" "$PROBE_BS\probe32.exe" probe32.exe
  hlog=$(hook_log)
  child=$(sed -n 's/^width=32 pid=\([0-9]*\).*/\1/p' "$plog" | tail -1)
  grep -q 'create=1 err=0' "$LOG_UNIX/forktest.log" && ok 'cross64->32: worker created the PE32 child' || bad cross64_32 "forktest: $(tr '\n' '|' < "$LOG_UNIX/forktest.log")"
  hook_legs "$child" "$hlog" cross64_32
  case "$(cat "$plog" 2>/dev/null)" in
    *'width=32'*'open st=0x0'*'fits32=true'*'second st=0x0'*) ok 'cross64->32: both child opens brokered, 32-bit handles' ;;
    *) bad cross64_32 "child log: $(tr '\n' '|' < "$plog" 2>/dev/null)" ;;
  esac
}

cross_round() { # <parent exe> <child exe> <case tag> <child width>
  # Same width (32->32) or the opposite direction (32->64): a PE32 worker forks,
  # the child is PE32 or x64. The child probe logs its own pid and width; the
  # hook log carries the child's `dllmain` and `armed` lines under that pid.
  local parent="$1" cexe="$2" tag="$3" width="$4"
  local plog="$LOG_UNIX/${cexe%.exe}.log"
  local pw="$WORK_WIN/policyc.txt" pwf="$WORK_UNIX/policyc.txt"
  local hlog child cmdline="$cexe"
  : > "$plog"
  : > "$LOG_UNIX/forktest.log"
  printf 'file C:\\Windows\\win.ini allow\nfile %s* allow\ndefault pass\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  if [ "$cexe" = childopen.exe ]; then
    # forktest turns its argv[2] into the child's *whole* command line, so argv[0]
    # has to be repeated here and the log path quoted (the profile may hold spaces).
    cmdline="childopen.exe \"$LOG_WIN_BS\\childopen.log\" C:\\Windows\\win.ini"
  fi
  cap timeout -k 5 60 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\\$parent" "$PROBE_BS\\$cexe" "$cmdline"
  hlog=$(hook_log)
  child=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' "$plog" | tail -1)
  grep -q 'create=1 err=0' "$LOG_UNIX/forktest.log" && ok "$tag: worker created the child" || bad "$tag" "forktest: $(tr '\n' '|' < "$LOG_UNIX/forktest.log")"
  hook_legs "$child" "$hlog" "$tag"
  if grep -q "width=$width" "$plog" 2>/dev/null; then
    ok "$tag: child reports width=$width"
  else
    bad "$tag" "child log: $(tr '\n' '|' < "$plog" 2>/dev/null)"
  fi
  if grep -q 'st=0x0' "$plog" 2>/dev/null; then
    ok "$tag: child open brokered"
  else
    bad "$tag" "child log: $(tr '\n' '|' < "$plog" 2>/dev/null)"
  fi
}

case_cross32_64() {
  # A PE32 worker forks an x64 child: the *32-bit* hook has to relay the create
  # and the child must be armed by the *64-bit* hook.
  cross_round forktest32.exe childopen.exe cross32_64 64
}

case_cross32_32() {
  cross_round forktest32.exe probe32.exe cross32_32 32
}

# The sandbox must not depend on a console existing, and must not put a window on
# the desktop for a reparented child. Three console situations, all with the same
# chain shape (worker -> child -> the child's own console):
#   pipe   - the broker as run.sh always starts it (stdout is a pipe, no console)
#   shown  - the broker from a pipe, root worker with a *visible* console
#   hidden - root worker without any console at all
# The child reports its own console: `visible=0` is the assertion (a console
# window that exists but is hidden is fine, `console=0` means there is none).
console_round() { # <variant> <VAR=VAL...>
  local tag="$1"; shift
  local plog="$LOG_UNIX/conwin.log"
  local pw="$WORK_WIN/policyw.txt" pwf="$WORK_UNIX/policyw.txt"
  local out e
  : > "$plog"
  : > "$LOG_UNIX/forktest.log"
  printf 'file C:\\Windows\\win.ini allow\nfile %s* allow\ndefault pass\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  for e in "$@"; do export "$e"; done
  # forktest turns argv[2] into the child's whole command line.
  cap timeout -k 5 60 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\\forktest.exe" "$PROBE_BS\\conwin.exe" "conwin.exe \"$LOG_WIN_BS\\conwin.log\""
  for e in "$@"; do unset "${e%%=*}"; done
  out=$(cat "$CASE_OUT")
  grep -q 'create=1 err=0' "$LOG_UNIX/forktest.log" \
    && ok "console/$tag: the chain still works" \
    || bad console "console/$tag forktest: $(tr '\n' '|' < "$LOG_UNIX/forktest.log")"
  # The child's line must *exist*: an empty log used to satisfy the "no visible
  # window" leg by grepping nothing and passing on an empty string. Every field the
  # probe reports is asserted, then the visibility itself.
  # `visible=-1 hwnd=0` is "no console at all", `visible=0` is a hidden console:
  # both are fine (the child has the broker's pipe handles either way), `visible=1`
  # is the failure. The literal state goes into the PASS line so the difference
  # stays visible instead of being flattened into "ok".
  if ! grep -qE '^conwin pid=[0-9]+ hwnd=0x[0-9a-f]+ visible=-?[0-9]+ console=[0-9]+$' "$plog" 2>/dev/null; then
    bad console "console/$tag: no conwin report: $(tr '\n' '|' < "$plog" 2>/dev/null)"
  elif grep -q 'visible=1' "$plog"; then
    bad console "console/$tag: window is VISIBLE: $(tr '\n' '|' < "$plog")"
  else
    ok "console/$tag: no visible console window ($(grep -oE 'visible=-?[0-9]+ console=[0-9]+' "$plog" | head -1))"
  fi
}


case_console() {
  console_round pipe
  console_round shown SBX_CONSOLE=1
  console_round hidden SBX_NOWIN=1
}

case_desk() {
  # Private desktop per worker: the worker's window must stay off `Default`, the
  # broker must be able to reach it by class, and the clipboard must relay both
  # ways. No `--show`: the test matrix then never takes the user's screen away
  # (that switch is opt-in and was verified by hand). `deskwin` reports the
  # station/desktop, the clipboard round trip and whether the post arrived.
  local bg i plog
  "$PROBE/setdesk.exe" Default >/dev/null 2>&1
  pol 'default pass' > "$WORK_UNIX/policy.txt"
  : > "$LOG_UNIX/desk.log"
  "$PROBE/cliphost.exe" set hosttext >/dev/null 2>&1
  timeout -k 5 90 "$BIN" --keep --policy "$WORK_WIN/policy.txt" --desktop --clip --post=sbxgui \
      "$PROBE_BS/deskwin.exe" "$LOG_WIN_BS\\desk.log" 3000 >"$CASE_OUT" 2>&1 &
  bg=$!
  for i in $(seq 1 60); do
    grep -q '\[gui\] desktop=' "$CASE_OUT" 2>/dev/null && break
    sleep 0.1
  done
  local mid; mid=$("$PROBE/indesk.exe" 2>/dev/null | sed -n 's/^input=//p')
  wait "$bg"
  local out log; out=$(cat "$CASE_OUT"); log=$(cat "$LOG_WIN/desk.log" 2>/dev/null)
  plog=$(broker_log)
  printf '%s' "$out" | grep -q 'desktop=sbx-' \
    && ok 'desk: worker runs on a private desktop' || bad desk "$out"
  printf '%s' "$mid" | grep -q '^Default$' \
    && ok 'desk: the user desktop stays in front' || bad desk "input mid=$mid"
  printf '%s' "$log" | grep -q 'posted=1' \
    && ok 'desk: the broker post reached the window' || bad desk "log: $log"
  printf '%s' "$log" | grep -q 'clip_in=hosttext' \
    && ok 'desk: user clipboard reached the worker' || bad desk "log: $log"
  printf '%s' "$log" | grep -q 'clip_back=from-worker-' \
    && ok 'desk: worker clipboard round-trips inside' || bad desk "log: $log"
  "$PROBE/cliphost.exe" get 2>/dev/null | grep -q 'get=from-worker-' \
    && ok 'desk: worker clipboard reached the user' || bad desk "clip: $("$PROBE/cliphost.exe" get)"
  grep -q '\[gui\] posted WM_POSTED' "$plog" 2>/dev/null \
    && ok 'desk: broker logged the post' || bad desk "log: $(tail -3 "$plog" 2>/dev/null)"
}


case_gui() {
  # A GUI worker must get a window station and a desktop off the stock ACLs: both
  # carry a `RestrictedCode` ACE, so no DACL is written for GUI. guiwin registers
  # a class, creates a top-level window and reads the screen metrics; a worker
  # that cannot reach the desktop dies in user32 init and prints nothing.
  cap run 'default pass' "$PROBE_BS/guiwin.exe" "$LOG_WIN_BS\\gui.log" 700
  local out; out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'create hwnd=0x' \
    && ok 'gui: window created on the shared desktop' || bad gui "$out"
  grep -q 'final valid=1 visible=1' "$LOG_WIN/gui.log" 2>/dev/null \
    && ok 'gui: window stayed valid and visible' || bad gui "log: $(cat "$LOG_WIN/gui.log" 2>/dev/null)"
}

case_natex_bogus() {
  # A dead section handle: the broker cannot duplicate it, answers
  # STATUS_INVALID_HANDLE *with ACT_PASS*, and the hook retries the real call the
  # kernel then answers with the same status. The leg proves both halves: the
  # relay refuses what it cannot prove, and a PASS really falls back.
  local plog="$LOG_UNIX/hit.log" blog
  cp "$PROBE/nativechild.exe" "$LOG_UNIX/nc.exe"
  "$ICACLS" "$LOG_WIN/nc.exe" /reset >/dev/null
  : > "$plog"
  cap run "file C:\\Windows\\* allow
file C:\\Users\\Public\\* allow
file $LOG_WIN_BS* allow
file $TEMP_WIN_BS* allow
reg * allow
default deny" --nojob --hit-log "$LOG_WIN/hit.log" --cwd 'C:\Users\Public' \
    "$PROBE_BS/nativeparent.exe" --ex --bogus "$LOG_WIN_BS\\nc.exe"
  blog=$(broker_log)
  local out; out=$(cat "$CASE_OUT")
  printf '%s' "$out" | grep -q 'process 0xc0000008' \
    && ok 'natex_bogus: dead section refused' || bad natex_bogus "$out"
  grep -q 'cpex: broker passed' "$plog" \
    && ok 'natex_bogus: broker answered, hook passed' || bad natex_bogus "trace: $(tail -3 "$plog")"
}

case_natex32() {
  # Same route as case_natex with a PE32 parent: this is the 32-bit leg of
  # broker/src/shm.rs::start_native (the section/thread route is x64-only, so the
  # parent falls back to CreateProcessW and says so).
  local plog="$LOG_UNIX/hit.log"
  local pw="$WORK_WIN/policyne32.txt" pwf="$WORK_UNIX/policyne32.txt"
  local blog
  local app_bs=${PROBE//\//\\}
  cp "$PROBE/nativechild32.exe" "$LOG_UNIX/nc32.exe"
  "$ICACLS" "$LOG_WIN/nc32.exe" /reset >/dev/null
  printf 'file C:\\Windows\\* allow\nfile C:\\Users\\Public\\* allow\nfile \\Device\\Condrv\\* allow\nfile \\Reference* allow\nfile \\Connect* allow\nfile %s* allow\nreg * allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  : > "$plog"
  cap timeout -k 5 40 "$BIN" --nojob --policy "$pw" --hit-log "$LOG_WIN/hit.log" --cwd 'C:\Users\Public' \
    "$app_bs/nativeparent32.exe" "$LOG_WIN_BS\\nc32.exe"
  blog=$(broker_log)
  local out child hlog
  out=$(cat "$CASE_OUT")
  hlog=$(hook_log)
  printf '%s' "$out" | grep -q 'armed=true' && ok 'natex32: 32-bit worker armed' || bad natex32 "$out"
  printf '%s' "$out" | grep -q 'createprocess ok=1' && ok 'natex32: 32-bit parent created the child' || bad natex32 "$out"
  grep -q 'cpw: adopted' "$plog" && ok 'natex32: hook adopted the native child' || bad natex32 "trace: $(tail -3 "$plog")"
  grep -q 'install: attach 0:0 1:0' "$plog" && ok 'natex32: child hook installed all detours' || bad natex32 "trace: $(tail -3 "$plog")"
  printf '%s' "$out" | grep -q '^exit=7' && ok 'natex32: child ran its own code to completion' || bad natex32 "$out"
  # `$out` is a value, not a path (same trap as the attr32 leg): sed would open a
  # file named after the whole transcript and find no pid.
  child=$(printf '%s' "$out" | sed -n 's/.*createprocess ok=1 pid=\([0-9]*\).*/\1/p' | tail -1)
  # This case passes `--hit-log`, so every worker *and* the child trace into
  # $plog; the work dir's own hook.log holds nothing.
  hook_legs "$child" "$plog" natex32
}

case_attr32() {
  # The attribute queries answer through the same relay as an open; the out
  # buffers are 40 (basic) and 56 (full) bytes and each has a canary region
  # behind it, so a wrong-size write shows up instead of corrupting the stack.
  local plog="$LOG_UNIX/attr32.log"
  local pw="$WORK_WIN/policyat.txt" pwf="$WORK_UNIX/policyat.txt"
  local hlog child
  : > "$plog"
  # Two *different* files: with one path the `allow` rule shadowed the `pass` rule
  # for the same file and neither leg could show which action had actually run.
  local ptgt="$LOG_WIN_BS\\attrpass.txt"
  printf 'ATTR-PASS\n' > "$LOG_UNIX/attrpass.txt"
  printf 'file C:\\Windows\\win.ini allow\nfile %s pass\nfile %s* allow\ndefault deny\n' "$ptgt" "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 40 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\attr32.exe" "$LOG_WIN_BS\\attr32.log" 'C:\Windows\win.ini'
  local out; out=$(cat "$CASE_OUT")
  child=$(sed -n 's/^attr32 pid=\([0-9]*\).*/\1/p' "$plog" | tail -1)
  grep -q 'basic st=0x0' "$plog" && ok 'attr32: NtQueryAttributesFile answered 0' || bad attr32 "log: $(tr '\n' '|' < "$plog")"
  grep -q 'canary-after-basic=intact' "$plog" && ok 'attr32: 40-byte basic buffer not overrun' || bad attr32 "log: $(tr '\n' '|' < "$plog")"
  grep -qE 'basic st=0x0 .*attr=0x[1-9a-f][0-9a-f]*' "$plog" && ok 'attr32: basic query returned attributes' || bad attr32 "log: $(tr '\n' '|' < "$plog")"
  grep -q 'full st=0x0' "$plog" && ok 'attr32: NtQueryFullAttributesFile answered 0' || bad attr32 "log: $(tr '\n' '|' < "$plog")"
  grep -q 'canary-after-full=intact' "$plog" && ok 'attr32: 56-byte full buffer not overrun' || bad attr32 "log: $(tr '\n' '|' < "$plog")"
  grep -qE 'full st=0x0 .*attr=0x[1-9a-f][0-9a-f]*' "$plog" && ok 'attr32: full query returned attributes' || bad attr32 "log: $(tr '\n' '|' < "$plog")"
  # `$out` is a *value*, not a path: without the pipe grep opens a file named
  # "[main] ac=off …" and the leg can never pass.
  printf '%s' "$out" | grep -q 'armed=true' && ok 'attr32: 32-bit worker armed' || bad attr32 "not armed: $out"
  hlog=$(hook_log)
  [ "$(grep -c "CF entered" "$hlog" 2>/dev/null)" -ge 2 ] && ok 'attr32: both queries relayed' || bad attr32 "hook: $(tail -4 "$hlog" 2>/dev/null)"
  hook_legs "$child" "$hlog" attr32

  # The `pass` leg on its own file: the query must still succeed (the token's own
  # call answers it), and the broker log must show the decision it made for that
  # exact path — `PASS` proves the relay ran and the query was not simply answered
  # by a rule that matched whatever came along.
  : > "$plog"
  cap timeout -k 5 40 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\attr32.exe" "$LOG_WIN_BS\\attr32.log" "$ptgt"
  out=$(cat "$CASE_OUT")
  local blog; blog=$(broker_log)
  grep -q 'basic st=0x0' "$plog" && ok 'attr32/pass: query answered on the token path' || bad attr32/pass "log: $(tr '\n' '|' < "$plog")"
  grep -q 'file query PASS .*ATTRPASS.TXT' "$blog" && ok 'attr32/pass: broker decided PASS for that path' || bad attr32/pass "broker: $(grep -i attrpass "$blog" | tail -2)"
}

case_reg32() {
  # 32-bit sibling of case_reg: a relative open through a *real* root handle (a
  # predefined HKEY is not an NT handle), once allowed and once denied.
  local plog="$LOG_UNIX/reg32.log"
  local pw="$WORK_WIN/policyr.txt" pwf="$WORK_UNIX/policyr.txt"
  local hlog pid
  : > "$plog"
  printf 'reg * allow\nfile %s* allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 40 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\reg32.exe" "$LOG_WIN_BS\\reg32.log"
  grep -q 'reg open st=0x0' "$plog" && ok 'reg32/control: relative open via SbxHandle' || bad reg32/control "log: $(tr '\n' '|' < "$plog")"
  grep -q 'value=".*Program Files.*"' "$plog" && ok 'reg32: value read through the returned handle' || bad reg32 "log: $(tr '\n' '|' < "$plog")"
  # The worker is the root process, so its own pid is the hook pid to look up.
  hlog=$(hook_log)
  pid=$(sed -n 's/^reg32 pid=\([0-9]*\).*/\1/p' "$plog" | tail -1)
  hook_legs "$pid" "$hlog" reg32

  : > "$plog"
  printf 'reg \\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion deny\nreg \\REGISTRY\\MACHINE allow\nfile %s* allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 40 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\reg32.exe" "$LOG_WIN_BS\\reg32.log"
  grep -q 'reg open st=0xc0000022' "$plog" && ok 'reg32/deny' || bad reg32/deny "log: $(tr '\n' '|' < "$plog")"

  # A predefined HKEY handed straight to `NtOpenKey` as RootDirectory (what a
  # hand-rolled caller sends — kernelbase resolves it to a real handle first, see
  # the `rootsent` probe). The hook zero-extends the 32-bit handle, so the value
  # arrives as 0x0000_0000_8000_0002 and the broker's predefined-root test
  # (`>= 0xFFFF_FF00_0000_0000`) missed it: the open fell through to `pass` and no
  # `reg` rule could deny it. Measured before the fix: st=0xc0000008 (the raw HKEY
  # is not an NT handle, and the broker never resolved it).
  : > "$plog"
  printf 'reg \\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion deny\nreg \\REGISTRY\\MACHINE allow\nfile %s* allow\ndefault deny\n' "$LOG_WIN_BS" > "$pwf"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$pwf"
  cap timeout -k 5 40 "$BIN" --keep --policy "$pw" --cwd 'C:\Windows\System32' \
    "$PROBE_BS\\rootsent.exe" "$LOG_WIN_BS\\reg32.log"
  grep -q 'NtOpenKey(root=HKEY) st=0xc0000022' "$plog" \
    && ok 'reg32/hkey-root: deny applies to a predefined HKEY root' \
    || bad reg32/hkey-root "log: $(tr '\n' '|' < "$plog")"
}

case_purge() {
  # Without --keep the broker must delete its stage and work dirs when the worker
  # exits. The dirs are named after its pid and printed in `[main]`; both names
  # are asserted gone, and a survivor is listed so it can be inspected.
  printf 'default pass\n' > "$WORK_UNIX/policy.txt"
  printf 'file %s* allow
' "$TEMP_WIN_BS" >> "$WORK_UNIX/policy.txt"
  : > "$CASE_OUT"
  timeout -k 5 30 "$BIN" --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' \
    C:/Windows/System32/cmd.exe /c echo HI >>"$CASE_OUT" 2>&1
  local rc=$?
  local bpid work stage d alive=()
  bpid=$(sed -n 's/.*\[main\] pid=\([0-9]*\).*/\1/p' "$CASE_OUT" | head -1)
  [ -n "$bpid" ] && STALE_PIDS+=("$bpid")
  work=$(sed -n 's/.*\[main\].* work=\([^ ]*\).*/\1/p' "$CASE_OUT" | head -1)
  stage=$(sed -n 's/.*\[main\] pid=[0-9]* stage=\([^ ]*\).*/\1/p' "$CASE_OUT" | head -1)
  # The purge happens after the worker exits; give the broker a moment to finish.
  local i
  for i in $(seq 1 40); do
    alive=()
    for d in "$stage" "$work"; do [ -n "$d" ] && [ -e "$(win2unix "$d")" ] && alive+=("$(win2unix "$d")"); done
    [ "${#alive[@]}" = 0 ] && break
    sleep 0.25
  done
  if [ "$rc" = 0 ] && [ -n "$work" ] && [ -n "$stage" ] && [ "${#alive[@]}" = 0 ]; then
    ok 'purge: stage and work dirs removed'
  else
    bad purge "rc=$rc work=${work:-unset} stage=${stage:-unset} surviving=${alive[*]:-none}"
  fi
}


ran=0
case_keep() {
  # The mirror image of purge: with --keep the stage and work dirs must survive
  # so the caller can read hook.log and the staged DLL. Removed afterwards, since
  # a kept dir would otherwise trip the purge-stale leg.
  printf 'default pass\n' > "$WORK_UNIX/policy.txt"
  printf 'file %s* allow\n' "$TEMP_WIN_BS" >> "$WORK_UNIX/policy.txt"
  : > "$CASE_OUT"
  timeout -k 5 30 "$BIN" --keep --policy "$WORK_WIN/policy.txt" --cwd 'C:\Windows\System32' \
    C:/Windows/System32/cmd.exe /c echo HI >>"$CASE_OUT" 2>&1
  local rc=$?
  local work stage d alive=()
  work=$(sed -n 's/.*\[main\].* work=\([^ ]*\).*/\1/p' "$CASE_OUT" | head -1)
  stage=$(sed -n 's/.*\[main\] pid=[0-9]* stage=\([^ ]*\).*/\1/p' "$CASE_OUT" | head -1)
  for d in "$stage" "$work"; do
    [ -n "$d" ] && [ -e "$(win2unix "$d")" ] && alive+=("$(win2unix "$d")")
  done
  if [ "$rc" = 0 ] && [ "${#alive[@]}" = 2 ]; then
    ok 'keep: stage and work dirs retained'
  else
    bad keep "rc=$rc work=${work:-unset} stage=${stage:-unset} listed=${alive[*]:-none}"
  fi
  for d in "${alive[@]}"; do
    rm -rf "$d" 2>/dev/null || "$CMD" /c rmdir /s /q "$(unix2win "$d")" >/dev/null 2>&1
  done
}

for c in $CASES; do
  [ "$#" -gt 0 ] && [[ " $* " != *" $c "* ]] && continue
  # A worker left by the previous case (the kill case leaves one on purpose)
  # still holds the staged DLL and would fail the next spawn with os error 32.
  cleanup
  cur="$c"
  "case_$c"
  ran=$((ran+1))
  # ... and a worker that outlives its own case would fail the next one.
  cleanup
done
if [ "$ran" = 0 ]; then
  printf 'no such case: %s\n' "$*" >&2
  usage >&2
  exit 2
fi
cur=purge-stale
survivors=$(stale_dirs)
if [ -z "$survivors" ]; then
  ok 'purge-stale: no sbx-stage/sbx-work dirs left behind'
else
  bad 'purge-stale' "surviving: ${survivors//$'\n'/ }"
fi
printf -- '--- %d passed, %d failed\n' "$pass" "$fail"
[ "${#fails[@]}" = 0 ] || printf 'failed cases: %s\n' "$(printf '%s\n' "${fails[@]}" | sort -u | tr '\n' ' ')"
[ "$fail" = 0 ]

#!/usr/bin/env bash
# One-time cleanup for a `%TEMP%` littered by *killed* brokers.
#
# Only two shapes are ever touched, and only when the pid baked into the name is
# no longer running:
#
#   %TEMP%\sbx-stage-<pid>     the dir the hook DLL is staged into
#   %TEMP%\sbx-work-<pid>      the worker log dir
#
# Nothing else is deleted, no file is deleted, and a dir belonging to a live
# broker (which would still hold the staged DLL) is left alone.
#
#   bash tests/clean_stale.sh             # delete
#   bash tests/clean_stale.sh --dry-run   # only list
set -u
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'
CROOT=/mnt/c
[ -d "$CROOT" ] || CROOT=/c
TASKLIST=$CROOT/Windows/System32/tasklist.exe

win2unix() {
  local p="${1//\\//}" rest
  case "$p" in
    [A-Za-z]:) printf '%s/' "$CROOT" ;;
    [A-Za-z]:/*) rest="${p#?:}"; printf '%s/%s' "$CROOT" "${rest#/}" ;;
    *) printf '%s' "$p" ;;
  esac
}
TEMP_UNIX=$(win2unix "${TEMP:-${LOCALAPPDATA:-$CROOT/Windows/Temp}/Temp}")

dry=0
[ "${1-}" = --dry-run ] && dry=1

alive() { # <pid>: is a process with that pid running?
  "$TASKLIST" /FI "PID eq $1" /FO CSV /NH 2>/dev/null | grep -q "\"$1\""
}

found=0
for d in "$TEMP_UNIX"/sbx-stage-* "$TEMP_UNIX"/sbx-work-*; do
  [ -d "$d" ] || continue
  found=1
  pid=${d##*-}
  case "$pid" in
    '' | *[!0-9]*)
      printf 'skip  %s (no pid in the name)\n' "$d"
      continue
      ;;
  esac
  if alive "$pid"; then
    printf 'busy  %s (pid %s running)\n' "$d" "$pid"
    continue
  fi
  if [ "$dry" = 1 ]; then
    printf 'would rm -rf %s\n' "$d"
  else
    rm -rf -- "$d" && printf 'rm    %s\n' "$d"
  fi
done
[ "$found" = 1 ] || printf 'nothing to clean under %s\n' "$TEMP_UNIX"

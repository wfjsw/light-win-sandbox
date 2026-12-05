#!/usr/bin/env bash
# Builds both hook widths, the broker, and the WOW64 patch helper; the DLLs and
# the helper are staged next to the broker exe, which is where it loads them.
#
#   bash build.sh
#
# Requires the vendored Detours built for both widths once:
#   'C:\Windows\System32\cmd.exe' /c ..\_artifacts\gate\build32.bat   (x86 detours.lib; run from this directory)
set -eu
cd "$(dirname "$0")"
CARGO=$(command -v cargo 2>/dev/null || ls /mnt/c/Users/*/.cargo/bin/cargo.exe 2>/dev/null | head -1)
"$CARGO" build --release
"$CARGO" build --release --target i686-pc-windows-msvc -p hook
cp -f target/i686-pc-windows-msvc/release/sbbroker_hook.dll target/release/sbbroker_hook32.dll
if [ ! -f target/release/sbxpatch32.exe ]; then
    'C:\Windows\System32\cmd.exe' /c "tools\patch32\build.bat"
fi
'C:\Windows\System32\cmd.exe' /c "tools\early\build.bat"
"$CARGO" build --release --example apitest
# The example is the broker lib in another exe: its hooks resolve next to it.
cp -f target/release/sbbroker_hook.dll target/release/sbbroker_hook32.dll target/release/sbbroker_early.dll target/release/examples/ 2>/dev/null || true
echo "built sbbroker.exe + sbbroker_hook{,_32}.dll + sbxpatch32.exe + sbbroker_early.dll + examples/apitest.exe"

@echo off
rem Builds sbxpatch32.exe: the x86 Detours host that patches a WOW64 child's
rem import table (a 64-bit Detours refuses a 32-bit image).
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x86 || exit /b 2
cd /d %~dp0 || exit /b 3
cl /nologo /MT /O2 /I ..\..\..\vendors\Detours\include patch32.c /link ..\..\..\vendors\Detours\lib.X86\detours.lib /out:..\..\target\release\sbxpatch32.exe || exit /b 4
rem The Detours resources ask for elevation; the broker is not elevated.
mt -nologo -manifest patch32.manifest -outputresource:..\..\target\release\sbxpatch32.exe;#1 || exit /b 5
echo PATCH32-DONE

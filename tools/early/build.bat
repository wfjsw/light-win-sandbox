@echo off
rem Builds sbbroker_early.dll: the freestanding x64 module the broker maps into a
rem suspended child before its loader runs. No CRT, imports only ntdll, no TLS.
rem The PE carries relocations (/FIXED:NO) and an export the broker resolves.
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 || exit /b 2
cd /d %~dp0 || exit /b 3
cl /nologo /c /O2 /GS- /Gs9999999 /W3 early.c || exit /b 4
link /nologo /DLL /NODEFAULTLIB /ENTRY:DllMain /MACHINE:X64 /INCREMENTAL:NO /FIXED:NO /DYNAMICBASE /MANIFEST:NO /SECTION:.data,ERW /OUT:..\..\target\release\sbbroker_early.dll early.obj ntdll.lib || exit /b 5
del early.obj
echo EARLY-DONE

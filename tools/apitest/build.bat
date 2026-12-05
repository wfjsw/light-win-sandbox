@echo off
rem API probe: drives the DLL's exported start/wait/close. Built next to the
rem other probes (..\..\..\_probe); build.sh stages sbbroker.dll beside it.
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 || exit /b 2
cd /d %~dp0 || exit /b 3
cl /nologo /O2 /I..\..\include main.c /link /OUT:..\..\..\_probe\apitest.exe || exit /b 4
del *.obj >nul 2>&1
echo APITEST-DONE

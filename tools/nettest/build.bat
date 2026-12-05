@echo off
rem Socket probe for the --net case: one call per invocation, exit code is the
rem verdict. Built next to the other probes (..\..\..\_probe).
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 || exit /b 2
cd /d %~dp0 || exit /b 3
cl /nologo /O2 main.c ws2_32.lib /link /OUT:..\..\..\_probe\netmain.exe || exit /b 4
del *.obj >nul 2>&1
echo NETTEST-DONE

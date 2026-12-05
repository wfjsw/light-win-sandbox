@echo off
rem Builds the early-boot import probe into ..\..\_probe: earlymain.exe statically
rem imports earlydep.dll, so the loader must resolve a DLL from wherever the test
rem staged it (a directory the lowbox token cannot read).
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 || exit /b 2
cd /d %~dp0 || exit /b 3
cl /nologo /O2 /LD dep.c /link /OUT:..\..\..\_probe\earlydep.dll || exit /b 4
cl /nologo /O2 main.c /link dep.lib /OUT:..\..\..\_probe\earlymain.exe || exit /b 5
del *.obj *.lib *.exp >nul 2>&1
echo EARLYTEST-DONE

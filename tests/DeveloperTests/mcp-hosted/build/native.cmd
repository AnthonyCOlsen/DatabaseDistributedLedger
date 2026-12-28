@echo off
setlocal
call "%VSROOT%\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 -winsdk=10.0.26100.0 -vcvars_ver=14.52 -no_logo || exit /b 1
if not "%VCToolsVersion%"=="14.52.37025" exit /b 1
if not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 1
if /I not "%WindowsSdkDir%"=="%ProgramFiles(x86)%\Windows Kits\10\" exit /b 1
set "expected=%VSROOT%\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64"
for %%T in (cl.exe link.exe lib.exe nmake.exe dumpbin.exe) do (
  if exist ".\%%T" exit /b 1
  if /I not "%%~$PATH:T"=="%expected%\%%T" exit /b 1
)
set "src=%BUILD_SOURCE%"
set "interop=%src%\src\UserDimensions.Ledger\NativeInterop"
set "CL=/experimental:deterministic /Brepro /pathmap:%src%=X:\src /pathmap:%BUILD_HOME%=X:\out"
set "_CL_="
set "LINK="
set "_LINK_=/Brepro /INCREMENTAL:NO /PDBALTPATH:%%_PDB%%"
if "%1"=="fixtures" goto fixtures
if "%1"=="generate" goto generate
if "%1"=="reader" goto reader
if not "%1"=="pair" exit /b 1
cl @common.rsp /c "%interop%\RegisteredWalWindowsProjector.c" /Foprojector.obj || exit /b 1
link.exe /NODEFAULTLIB:msvcrt /DEBUG /NOLOGO /MACHINE:x64 /DLL /DEF:projector.def /OUT:sqlite3.projector.dll projector.obj advapi32.lib || exit /b 1
cl @common.rsp /DUDDL_WAL_TARGET_READER=1 /c sqlite3.c /Foreader.obj || exit /b 1
goto dll
:reader
cl @common.rsp /DUDDL_WAL_TARGET_READER=1 /DUDDL_MCP_EMBEDDED_READER=1 /FIpin.h /c sqlite3.c /Foreader.obj || exit /b 1
:dll
link.exe /NODEFAULTLIB:msvcrt /DEBUG /NOLOGO /MACHINE:x64 /DLL /DEF:sqlite3.def /OUT:sqlite3.dll reader.obj advapi32.lib || exit /b 1
dumpbin /exports sqlite3.dll > exports.txt || exit /b 1
exit /b 0
:generate
if not "%GENERATORS%"=="APPROVED_BUILD_TOOLS_ONLY" exit /b 1
nmake /nologo /f "%src%\build\WindowsWal.mak" TOP=%src%\src\sqlite PLATFORM=x64 UDDL_NATIVE=1 USE_CRT_DLL=0 OPTIMIZATIONS=0 USE_RC=0 "OPTS=-DSQLITE_ENABLE_API_ARMOR=1 -DSQLITE_ENABLE_STAT4=1" sqlite3.c sqlite3.h sqlite3.def || exit /b 1
exit /b 0
:fixtures
cl /nologo /TC /std:c11 /W4 /WX /I. /Fohelper.obj "%src%\tools\ai\uddl-mcp\embedded_win.c" /Feuddl-embedded-read.exe /link bcrypt.lib || exit /b 1
cl /nologo /W4 /WX /TC /std:c11 /MT "%~dp0..\proof\job.c" /Foproof.obj /Fejob.exe || exit /b 1
cl /nologo /W4 /WX /TC /std:c11 /MT "%~dp0..\supervisor\job.c" /Fonorth.obj /Fenorth-job.exe || exit /b 1
lib /nologo /machine:x64 /def:sqlite3.def /name:sqlite3.dll /out:seed.lib || exit /b 1
cl /nologo /W4 /TC /std:c11 /MT /I. retained\snapshot.c /Fosnapshot.obj /Fesnapshot-seed.exe /link seed.lib || exit /b 1
cl @common.rsp /DUDDL_WAL_TARGET_READER=1 /DUDDL_MCP_EMBEDDED_READER=1 /FIpin.h /c harness.c /Foharness.obj || exit /b 1
link.exe /NODEFAULTLIB:msvcrt /NOLOGO /MACHINE:x64 /SUBSYSTEM:CONSOLE /OUT:probe.exe harness.obj advapi32.lib || exit /b 1
exit /b 0

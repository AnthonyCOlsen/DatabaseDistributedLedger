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
if not defined BUILD_HOME exit /b 1
if not defined BUILD_SOURCE exit /b 1
cd /d "%BUILD_HOME%\native" || exit /b 1
cl /nologo /W4 /WX /MT /TC /std:c11 /c stage-unit.c /Fostage-unit.obj || exit /b 1
cl /nologo /W4 /WX /MT /TP /std:c++20 /EHsc /c observer-entry.cpp /Foobserver-entry.obj || exit /b 1
link.exe /NOLOGO /MACHINE:x64 /SUBSYSTEM:CONSOLE /OUT:observer.exe observer-entry.obj stage-unit.obj kernel32.lib psapi.lib bcrypt.lib "%WindowsSdkDir%Lib\10.0.26100.0\um\x64\OneCore.lib" || exit /b 1
cl /nologo /W4 /WX /TC /std:c11 /MT proof-job.c WorkerOffer.c /Fejob.exe || exit /b 1
cl @common.rsp /DUDDL_WAL_TARGET_READER=1 /DUDDL_MCP_EMBEDDED_READER=1 /FIpin.h /c harness.c /Foharness.obj || exit /b 1
link.exe /NODEFAULTLIB:msvcrt /NOLOGO /MACHINE:x64 /SUBSYSTEM:CONSOLE /OUT:probe.exe harness.obj advapi32.lib || exit /b 1
exit /b 0

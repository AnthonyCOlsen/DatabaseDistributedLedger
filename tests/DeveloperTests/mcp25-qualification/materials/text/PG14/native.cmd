@echo off
setlocal
if not "%PG09_MODE%"=="MEASURE_ONLY" exit /b 87
set "VSCMD_SKIP_SENDTELEMETRY=1"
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
if not defined BUILD_HOME exit /b 1
if not defined BUILD_SOURCE exit /b 1
set "CL=/experimental:deterministic /Brepro /pathmap:%src%=X:\src /pathmap:%BUILD_HOME%=X:\out"
set "_CL_="
set "LINK="
set "_LINK_=/Brepro /INCREMENTAL:NO /PDBALTPATH:%%_PDB%%"
cd /d "%BUILD_HOME%\native" || exit /b 1
if "%~1"=="C.wrapper" goto CW
if "%~1"=="D.wrapper" goto DW
if "%~1"=="C.observer" goto OBS
if "%~1"=="D.observer" goto OBS
exit /b 87
:CW
cl /nologo /W4 /WX /MT /TC /std:c11 "%src%\owner-job.c" /Fejob.exe || exit /b 1
exit /b 0
:DW
cl /nologo /W4 /WX /MT /TC /std:c11 "%src%\typed-job.c" /Fejob.exe || exit /b 1
exit /b 0
:OBS
cl /nologo /W4 /WX /MT /TC /std:c11 /c "%src%\stage-unit.c" /Fostage-unit.obj || exit /b 1
cl /nologo /W4 /WX /MT /TP /std:c++20 /EHsc /c "%src%\observer-entry.cpp" /Foobserver-entry.obj || exit /b 1
link.exe /NOLOGO /WX /MACHINE:x64 /SUBSYSTEM:CONSOLE /OUT:observer.exe observer-entry.obj stage-unit.obj kernel32.Lib psapi.lib bcrypt.lib "%WindowsSdkDir%Lib\10.0.26100.0\um\x64\OneCore.Lib" || exit /b 1
exit /b 0

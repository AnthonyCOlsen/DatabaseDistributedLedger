@echo off
setlocal
if not "%MCP_PAIR%"=="COMPILE_ONLY" exit /b 87
if not "%VSCMD_SKIP_SENDTELEMETRY%"=="1" exit /b 87
call "%MCP_VS%\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 -no_logo >nul
if errorlevel 1 exit /b 1
rem SET LIB emits both LIB and LIBPATH.
for %%V in (VCToolsInstallDir VCToolsVersion WindowsSdkDir WindowsSDKVersion INCLUDE LIB PATH) do set %%V
exit /b 0

@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
cl /nologo /EHsc /std:c++17 /O2 /W3 /DUNICODE /D_UNICODE /Fe:qos_policy.exe qos_policy.cpp ^
  ole32.lib oleaut32.lib wbemuuid.lib iphlpapi.lib ws2_32.lib advapi32.lib shell32.lib
if errorlevel 1 exit /b 1
echo Built: %~dp0qos_policy.exe

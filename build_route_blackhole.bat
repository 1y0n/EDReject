@echo off
setlocal EnableExtensions

cd /d "%~dp0"

set "VCVARS="
for %%E in (Enterprise Professional Community BuildTools) do (
  if exist "%ProgramFiles%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=%ProgramFiles%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat"
    goto :found
  )
  if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat"
    goto :found
  )
  if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2019\%%E\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\2019\%%E\VC\Auxiliary\Build\vcvars64.bat"
    goto :found
  )
)

echo [错误] 未找到 vcvars64.bat，请先安装 Visual Studio C++ 生成工具。
exit /b 1

:found
echo [*] 使用: %VCVARS%
call "%VCVARS%" || exit /b 1

cl /nologo /EHsc /W4 /utf-8 /DUNICODE /D_UNICODE route_blackhole.cpp /Fe:route_blackhole.exe /link iphlpapi.lib ws2_32.lib advapi32.lib
if errorlevel 1 (
  echo [错误] 编译失败
  exit /b 1
)

echo [完成] %~dp0route_blackhole.exe
exit /b 0

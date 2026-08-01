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

set "WD=third_party\WinDivert\WinDivert-2.2.2-A"
if not exist "%WD%\include\windivert.h" (
  echo [错误] 未找到 WinDivert 头文件: %WD%\include\windivert.h
  echo        请从 https://github.com/basil00/WinDivert/releases 下载 WinDivert-2.2.2-A.zip
  echo        并解压到 third_party\WinDivert\
  exit /b 1
)
if not exist "%WD%\x64\WinDivert.lib" (
  echo [错误] 未找到 %WD%\x64\WinDivert.lib
  exit /b 1
)

cl /nologo /EHsc /std:c++17 /W4 /utf-8 /DUNICODE /D_UNICODE /I"%WD%\include" divert_reject.cpp /Fe:divert_reject.exe /link /LIBPATH:"%WD%\x64" WinDivert.lib iphlpapi.lib ws2_32.lib advapi32.lib
if errorlevel 1 (
  echo [错误] 编译失败
  exit /b 1
)

copy /Y "%WD%\x64\WinDivert.dll" ".\" >nul
copy /Y "%WD%\x64\WinDivert64.sys" ".\" >nul

echo [完成] %~dp0divert_reject.exe
echo [完成] 已复制 WinDivert.dll / WinDivert64.sys 到同目录
exit /b 0

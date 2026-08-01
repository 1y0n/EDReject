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

cl /nologo /EHsc /std:c++17 /W4 /utf-8 /DUNICODE /D_UNICODE nrpt_block.cpp /Fe:nrpt_block.exe /link advapi32.lib crypt32.lib
if errorlevel 1 (
  echo [错误] 编译失败
  exit /b 1
)

if not exist "edr_domains.txt" (
  echo [警告] 未找到 edr_domains.txt，无参运行时将失败；请保留列表文件与 exe 同目录
) else (
  echo [完成] %~dp0edr_domains.txt
)

echo [完成] %~dp0nrpt_block.exe
exit /b 0

@echo off
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
"%CSC%" /nologo /codepage:65001 /target:winexe /optimize+ /out:LineGuard.exe ^
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
  /r:System.Security.dll /r:System.ServiceProcess.dll /r:System.Web.Extensions.dll ^
  LineGuard.cs
if errorlevel 1 exit /b 1
powershell -NoProfile -Command "Move-Item -Force 'LineGuard.exe' (Join-Path '%~dp0' ([string][char]0x56DE + [char]0x7DDA + [char]0x30AC + [char]0x30FC + [char]0x30C9 + '.exe'))"
echo OK

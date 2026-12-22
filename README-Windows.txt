evaVx Windows Package

Requirements:
- Windows 10 or later, 64-bit.
- PowerShell.
- Required MinGW runtime DLLs if they are not already installed.

INSTALL
1. Extract the package.
2. Open PowerShell in the extracted evavx-windows directory.
3. Run:
   Set-ExecutionPolicy -Scope Process Bypass
   .\Install-EvaVx.ps1

ADMINISTRATOR PASSWORD
Set this in the PowerShell session used to start evaVx:
   $env:EVAVX_ADMIN_PASSWORD = "ReplaceWithAUniqueLongPassword"

Use a unique password of at least 14 characters.

START
   & "$env:LOCALAPPDATA\Programs\evaVx\scripts\start.ps1"

WEB CONSOLE
   http://127.0.0.1:8080

RUNTIME DATA
   %LOCALAPPDATA%\Programs\evaVx\data\live

AUTH DATABASE
   %LOCALAPPDATA%\Programs\evaVx\data\auth\users.db

The package contains cross-compiled Windows binaries. Cross-compilation
and PowerShell syntax checks do not prove Windows runtime compatibility.
Validate installation, collection, authentication, API behavior and
shutdown on a Windows 10 machine before production use.

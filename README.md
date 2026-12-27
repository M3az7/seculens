# SecuLens

Security health check for Windows 10 and 11, with an English and Arabic interface.

## What it does

- Checks updates, antivirus, firewall, encryption, accounts, network, hardening, browsers, logging, signs of compromise, disk health and restore points.
- Explains each issue: the evidence found, the likely root cause, the fix steps and a command to verify the fix.
- Maps the results to NCA ECC (indicative) and CIS Controls v8.
- Compares each scan with the earlier reports of the same computer.
- Shows results in English or Arabic, in a dark or light theme.
- Opens previous reports, and searches and filters issues and installed software.
- Sorts the software list by name, version, publisher or status: click a column title, click again to reverse.
- Uninstalls programs you added, one at a time and only after you confirm, using the program's own uninstaller. Windows components, drivers and shared runtimes are protected.
- Exports the report to PDF (uses the installed Microsoft Edge or Google Chrome, offline).
- Saves an HTML and a JSON report in `Documents\SecuLens Reports`.

The scan is read-only: it changes no Windows settings and installs nothing. Reports stay on the computer. The app only remembers the chosen theme, in `%LOCALAPPDATA%\SecuLens\settings.txt`, and keeps `last-error.log` there if a scan fails.

If the administrator prompt is approved with another account, browsers, folders and personal settings are still checked for the signed-in user.

## Build

You need Windows with .NET Framework 4.x. No other tools are required.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

This creates `SecuLens.exe` in the project folder.

## Run as administrator

1. Open `SecuLens.exe`.
2. Tick the consent box and press **Start scan**.
3. Approve the Windows administrator prompt. Full results need administrator rights.

To run the script without the app, open PowerShell as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\SecuLens-Agent.ps1 -OutputDir C:\Temp
```

Only scan devices that you own or are authorized to check.
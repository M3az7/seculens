<div align="center">

<img src="docs/images/icon.png" width="96" alt="SecuLens icon">

# SecuLens

**Security health check for Windows 10 and 11, in English and Arabic**

[Download](https://github.com/M3az7/seculens/releases/latest) · [Features](#features) · [What it checks](#what-it-checks) · [Build](#build) · [بالعربية](#بالعربية)

<img src="docs/images/overview-en-dark.png" width="860" alt="SecuLens dashboard in the dark theme">

</div>

SecuLens scans a Windows computer, gives it a security score out of 100, and explains how to fix every issue it finds. The scan is read-only and the results stay on the computer.

> All screenshots use invented sample data.

## Features

- **Security score** out of 100, with the issues in order of priority.
- **125 checks**, from Windows updates and antivirus to signs of compromise and disk health.
- **Clear explanations** for each issue: the evidence, the likely root cause, the fix steps and a command to verify the fix.
- **Compliance indicators** for NCA ECC and CIS Controls v8 (indicative, not a formal assessment).
- **Comparison** with earlier scans of the same computer: fixed, new and still open issues.
- **Installed software list** that you can search and sort by name, version, publisher or status.
- **Uninstall button** for programs you added. It asks you first and uses the program's own uninstaller. Windows components, drivers and shared runtimes are protected.
- **Reports** in HTML, PDF and JSON.
- **English and Arabic**, with dark and light themes.

## Screenshots

| Start | Issues and how to fix them |
|:---:|:---:|
| <img src="docs/images/start-en-dark.png" width="300" alt="Start screen"> | <img src="docs/images/issues-en-dark.png" width="520" alt="Issue with root cause, evidence and fix steps"> |

| Installed software | Changes since the last scan |
|:---:|:---:|
| <img src="docs/images/software-en-dark.png" width="420" alt="Software list sorted by status, with the uninstall button"> | <img src="docs/images/changes-en-dark.png" width="420" alt="Score trend and fixed issues"> |

| Compliance indicators | Light theme |
|:---:|:---:|
| <img src="docs/images/compliance-en-light.png" width="420" alt="NCA ECC and CIS Controls v8 results"> | <img src="docs/images/overview-en-light.png" width="420" alt="Dashboard in the light theme"> |

| Report in English | Report in Arabic |
|:---:|:---:|
| <img src="docs/images/report-en.png" width="420" alt="HTML report in English, dark"> | <img src="docs/images/report-ar.png" width="420" alt="HTML report in Arabic, light"> |

## What it checks

| Area | Examples |
|---|---|
| Updates | Windows support status, security updates, pending restart, BIOS age, free space |
| Antivirus and EDR | Active antivirus, Microsoft Defender settings, attack surface reduction, monitoring agents |
| Firewall and network | Firewall profiles, Remote Desktop, SMB, LLMNR, NTLM, Wi-Fi, DNS encryption, proxy detection (WPAD), Bluetooth |
| Encryption | BitLocker, recovery key backup, Secure Boot, TPM |
| Accounts and identity | Administrators, password policy, lockout, blank passwords, inactive accounts, Windows Hello |
| Hardening | LSASS protection, Credential Guard, AutoRun, vulnerable drivers, Thunderbolt DMA protection |
| Signs of compromise | Run box attacks, modified shortcuts, hidden accounts, scheduled tasks, background downloads (BITS), WMI, hosts file |
| Ransomware | Backups, restore points, deleted shadow copies, Controlled Folder Access, SmartScreen |
| Software, browsers and Office | Known-exploited and unsupported software, browser versions and extensions, macros |
| Data | Exposed secret files (names only), saved passwords (names only), camera and microphone use, disk health |
| Logging | Failed sign-ins, log size, PowerShell and process auditing |

## Download and run

1. Download `SecuLens.exe` or the ZIP file from the [latest release](https://github.com/M3az7/seculens/releases/latest).
2. Open `SecuLens.exe`, tick the consent box and press **Start scan**.
3. Approve the Windows administrator prompt. Full results need administrator rights.

The file is not code-signed, so Windows SmartScreen may show a warning.

To run the script without the app, open PowerShell as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\SecuLens-Agent.ps1 -OutputDir C:\Temp
```

**Requirements:** Windows 10 or 11 with .NET Framework 4.x, which is part of Windows. PDF export uses the installed Microsoft Edge or Google Chrome, offline.

## Privacy

- The scan changes no Windows settings and installs nothing.
- Reports are saved only in `Documents\SecuLens Reports`. The app does not upload them.
- Reports describe the computer in detail, so share them with care.
- Passwords are never read. Suspicious commands are described without copying their text.
- The app remembers the chosen theme in `%LOCALAPPDATA%\SecuLens\settings.txt`, and keeps `last-error.log` there if a scan fails.

If the administrator prompt is approved with another account, browsers, folders and personal settings are still checked for the signed-in user. Saved Windows passwords cannot be checked in that case.

## Build

You need Windows with .NET Framework 4.x. No other tools are required.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

This creates `SecuLens.exe` in the project folder.

| Path | Content |
|---|---|
| `SecuLens-Agent.ps1` | The scanner: checks, score, compliance and HTML report |
| `gui/` | The Windows app (C#, WinForms) |
| `build.ps1`, `build/` | Build script and icon |

Only scan devices that you own or are authorized to check.

---

<div dir="rtl">

## بالعربية

يفحص برنامج **SecuLens** أمان أجهزة Windows 10 و11، ويعطي الجهاز درجة من 100، ويشرح طريقة حل كل مشكلة. الفحص للقراءة فقط، والنتائج تبقى على جهازك.

<div align="center">
<img src="docs/images/overview-ar-dark.png" width="820" alt="لوحة المعلومات بالعربية">
<br><br>
<img src="docs/images/compromise-ar-dark.png" width="820" alt="صفحة مؤشرات الاختراق بالعربية">
</div>

### المزايا

- درجة أمان من 100، مع ترتيب المشاكل حسب الأولوية.
- 125 فحصًا تشمل التحديثات والحماية والشبكة والحسابات ومؤشرات الاختراق وصحة القرص.
- شرح لكل مشكلة: الأدلة والسبب وخطوات الحل وأمر للتحقق.
- مؤشرات امتثال استرشادية لضوابط NCA ECC وCIS Controls v8.
- مقارنة مع الفحوص السابقة للجهاز نفسه.
- قائمة برامج مع البحث والترتيب، وزر إلغاء تثبيت للبرامج التي نزّلتها أنت فقط.
- تقارير HTML وPDF وJSON، بالعربية والإنجليزية، وبمظهر داكن أو فاتح.

### طريقة الاستخدام

1. نزّل البرنامج من [آخر إصدار](https://github.com/M3az7/seculens/releases/latest).
2. افتح `SecuLens.exe`، وفعّل مربع الموافقة، ثم اضغط **ابدأ الفحص**.
3. وافق على طلب صلاحيات المدير للحصول على نتائج كاملة.

البرنامج غير موقّع رقميًا، فقد يعرض Windows SmartScreen تحذيرًا. افحص فقط الأجهزة التي تملكها أو المصرّح لك بفحصها.

</div>

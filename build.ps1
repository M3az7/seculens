# Builds SecuLens.exe with the C# compiler that ships with the .NET Framework.
$ErrorActionPreference = 'Stop'
$csc = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$tmp = Join-Path $env:TEMP ("seculens-" + [guid]::NewGuid().ToString('N') + ".ps1")
Push-Location $PSScriptRoot
try {
    # The embedded script uses CRLF line endings
    $text = [IO.File]::ReadAllText("$PSScriptRoot\SecuLens-Agent.ps1") -replace "`r?`n", "`r`n"
    [IO.File]::WriteAllText($tmp, $text, [Text.Encoding]::ASCII)
    & $csc /nologo /target:winexe /platform:anycpu /optimize /out:SecuLens.exe /win32icon:build\app.ico "/resource:$tmp,agent.ps1" `
        /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Core.dll gui\*.cs
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed ($LASTEXITCODE)" }
    Write-Host 'Built SecuLens.exe'
} finally {
    Pop-Location
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
}
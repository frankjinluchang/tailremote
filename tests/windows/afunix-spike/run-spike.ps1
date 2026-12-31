<#
.SYNOPSIS
  Build and run the Windows AF_UNIX admin-channel ACL proof (R2 gate).

.DESCRIPTION
  CI entry point (GitHub windows-latest, elevated PowerShell):
    ./tests/windows/afunix-spike/run-spike.ps1 -Build -AutoUsers -RequireMultiUser -Keep

  Local two-account VM (elevated, two existing local accounts, second must be
  a standard non-admin user):
    ./run-spike.ps1 -Build -AuthorizedUser truser1 -AuthorizedPassword '<pw>' `
                    -SecondUser truser2 -SecondPassword '<pw>' -RequireMultiUser

  -AutoUsers creates two temporary standard local users (TrSpike<random>),
  runs the authorized/intruder child tests, and removes them on exit. The
  wrapper also removes any newly created TrSpike* account left behind if the
  program crashes. Passwords are generated in-process; none are hardcoded.

  The program exits 0 only when all checks pass (fail == 0). Under
  -RequireMultiUser a skipped multi-user run is a FAIL. The wrapper exits
  with the program's exit code (124 on timeout, 2 on non-elevated AutoUsers).

  Artifacts (predictable, for CI upload):
    <script dir>/artifacts/spike.log         program stdout+stderr
    <script dir>/artifacts/build.log         cl build output (with -Build)
    <script dir>/artifacts/inspect-acl.txt   ACL dump of the kept work dir (-Keep)
    <script dir>/artifacts/summary.txt       run metadata + exit code
  Executable:
    <script dir>/build/afunix_acl_spike.exe
#>
[CmdletBinding()]
param(
    [switch]$Build,
    [string]$ExePath,
    [switch]$AutoUsers,
    [switch]$RequireMultiUser,
    [switch]$SkipMultiUser,
    [switch]$Keep,
    [string]$Dir,
    [string]$AuthorizedUser,
    [string]$AuthorizedPassword,
    [string]$SecondUser,
    [string]$SecondPassword,
    [string]$ClientGet,
    [string]$LogPath,
    [string]$ArtifactsDir,
    [int]$TimeoutSeconds = 900
)

$ErrorActionPreference = 'Stop'
$here = [System.IO.Path]::GetFullPath((Split-Path -Parent $MyInvocation.MyCommand.Path))
$buildDir = Join-Path $here 'build'
$objDir = Join-Path $buildDir 'obj'
if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $here 'artifacts' }
$ArtifactsDir = [System.IO.Path]::GetFullPath($ArtifactsDir)
New-Item -ItemType Directory -Force -Path $ArtifactsDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$artifactsSpikeLog = Join-Path $ArtifactsDir 'spike.log'
if (-not $LogPath) { $LogPath = Join-Path $here ("spike-" + $stamp + ".log") }
$LogPath = [System.IO.Path]::GetFullPath($LogPath)
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LogPath) | Out-Null
$buildLogPath = Join-Path $ArtifactsDir 'build.log'
$inspectPath = Join-Path $ArtifactsDir 'inspect-acl.txt'
$summaryPath = Join-Path $ArtifactsDir 'summary.txt'
$buildBatchPath = Join-Path $ArtifactsDir 'build.cmd'
foreach ($stale in @($LogPath, $artifactsSpikeLog, $buildLogPath, $inspectPath, $summaryPath, $buildBatchPath)) {
    if (Test-Path -LiteralPath $stale) { Remove-Item -Force -LiteralPath $stale }
}

function Write-Utf8([string]$path, [string]$text) {
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
}
function Write-Log([string]$text) {
    Write-Utf8 $LogPath $text
    if ($artifactsSpikeLog -ne $LogPath) { Write-Utf8 $artifactsSpikeLog $text }
}
function Quote-Arg([string]$a) {
    if ($a -match '[\s"]') { return '"' + ($a -replace '"', '\"') + '"' }
    return $a
}
function Format-ArgsForLog([object[]]$items) {
    $out = @()
    for ($i = 0; $i -lt $items.Count; $i++) {
        $a = [string]$items[$i]
        $out += (Quote-Arg $a)
        if (($a -eq '--authorized-password' -or $a -eq '--second-password') -and ($i + 1) -lt $items.Count) {
            $out += '***'
            $i++
        }
    }
    return ($out -join ' ')
}

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$exitCode = 1
$errorMessage = $null
$keptPath = $null
$programRan = $false
$beforeUsers = @()
$argv = @()

if ($AutoUsers -and -not $ClientGet) {
    try {
        $beforeUsers = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -like 'TrSpike*' } |
            Select-Object -ExpandProperty Name)
    } catch {
        $beforeUsers = @()
    }
}

try {
    if (-not $ClientGet -and ($AutoUsers -or $RequireMultiUser) -and -not $elevated) {
        $exitCode = 2
        $errorMessage = '-AutoUsers / -RequireMultiUser require an elevated (Administrator) PowerShell; the runner or VM must run elevated.'
        Write-Host ("ERROR: " + $errorMessage)
        Write-Log ("ERROR: " + $errorMessage + "`n")
    } else {
        if ($Build) {
            $src = Join-Path $here 'afunix_acl_spike.cpp'
            if (-not (Test-Path -LiteralPath $src)) { throw "source not found: $src" }
            New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
            New-Item -ItemType Directory -Force -Path $objDir | Out-Null
            if (-not $ExePath) { $ExePath = Join-Path $buildDir 'afunix_acl_spike.exe' }
            elseif (-not [System.IO.Path]::IsPathRooted($ExePath)) { $ExePath = [System.IO.Path]::GetFullPath($ExePath) }
            if (Test-Path -LiteralPath $ExePath -PathType Container) { throw "ExePath is a directory: $ExePath" }
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ExePath) | Out-Null
            $obj = Join-Path $objDir 'afunix_acl_spike.obj'

            $vcvars = $null
            $vsRoot = ${env:ProgramFiles(x86)}
            if (-not $vsRoot) { $vsRoot = $env:ProgramFiles }
            $vswhere = Join-Path $vsRoot 'Microsoft Visual Studio\Installer\vswhere.exe'
            if (Test-Path -LiteralPath $vswhere) {
                $vs = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
                if ($vs.Count -gt 0 -and $vs[0]) {
                    $candidate = Join-Path ($vs[0].Trim()) 'VC\Auxiliary\Build\vcvars64.bat'
                    if (Test-Path -LiteralPath $candidate) { $vcvars = $candidate }
                }
            }
            $clArgs = 'cl /nologo /std:c++20 /EHsc /W4 /DUNICODE /D_UNICODE "' + $src + '" /Fe:"' + $ExePath + '" /Fo:"' + $obj + '"'
            $batchLines = @('@echo off')
            if ($vcvars) {
                $batchLines += ('call "' + $vcvars + '" >nul')
                $batchLines += 'if errorlevel 1 exit /b 1'
                Write-Host ("building via " + $vcvars)
            } elseif (Get-Command cl.exe -ErrorAction SilentlyContinue) {
                Write-Host 'building via cl.exe in PATH'
            } else {
                throw 'MSVC cl.exe not found (vswhere/vcvars64.bat or cl.exe in PATH). Install Visual Studio C++ build tools.'
            }
            $batchLines += ($clArgs + ' > "' + $buildLogPath + '" 2>&1')
            $batchLines += 'exit /b %ERRORLEVEL%'
            Write-Utf8 $buildBatchPath ($batchLines -join "`r`n")
            & cmd.exe /c ('"' + $buildBatchPath + '"')
            $buildExit = $LASTEXITCODE
            if (Test-Path -LiteralPath $buildLogPath) {
                Get-Content -LiteralPath $buildLogPath -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
            }
            if ($buildExit -ne 0) { throw "cl build failed (exit $buildExit); see $buildLogPath" }
            if (-not (Test-Path -LiteralPath $ExePath)) { throw "build reported success but exe is missing: $ExePath" }
        }
        if (-not $ExePath) { $ExePath = Join-Path $buildDir 'afunix_acl_spike.exe' }
        elseif (-not [System.IO.Path]::IsPathRooted($ExePath)) { $ExePath = [System.IO.Path]::GetFullPath($ExePath) }
        if (-not (Test-Path -LiteralPath $ExePath)) { throw "exe not found: $ExePath (use -Build or -ExePath)" }

        if ($ClientGet) {
            $argv = @('--client-get', $ClientGet)
        } else {
            if ($AutoUsers) { $argv += '--auto-users' }
            if ($RequireMultiUser) { $argv += '--require-multi-user' }
            if ($SkipMultiUser) { $argv += '--skip-multi-user' }
            if ($Keep) { $argv += '--keep' }
            if ($Dir) {
                $d = $Dir
                if (-not [System.IO.Path]::IsPathRooted($d)) { $d = [System.IO.Path]::GetFullPath($d) }
                $argv += @('--dir', $d)
            }
            if ($AuthorizedUser) { $argv += @('--authorized-user', $AuthorizedUser) }
            if ($AuthorizedPassword) { $argv += @('--authorized-password', $AuthorizedPassword) }
            if ($SecondUser) { $argv += @('--second-user', $SecondUser) }
            if ($SecondPassword) { $argv += @('--second-password', $SecondPassword) }
        }

        $argLine = ($argv | ForEach-Object { Quote-Arg ([string]$_) }) -join ' '
        $displayArgLine = Format-ArgsForLog $argv
        Write-Host ("running: {0} {1}" -f $ExePath, $displayArgLine)
        Write-Host ("elevated: {0}; artifacts: {1}" -f $elevated, $ArtifactsDir)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ExePath
        $psi.Arguments = $argLine
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.WorkingDirectory = $here
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $programRan = $true
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $timeoutMs = [Math]::Max(1, $TimeoutSeconds) * 1000
        $timedOut = $false
        if (-not $proc.WaitForExit($timeoutMs)) {
            $timedOut = $true
            try { $proc.Kill() } catch { }
            $proc.WaitForExit()
        }
        $stdout = $outTask.Result
        $stderr = $errTask.Result
        $exitCode = if ($timedOut) { 124 } else { $proc.ExitCode }
        if ($timedOut) { $errorMessage = "timed out after $TimeoutSeconds seconds" }
        elseif ($exitCode -ne 0 -and -not $errorMessage) { $errorMessage = "program exited with code $exitCode" }
        $text = $stdout
        if ($stderr) { $text += "`n--- stderr ---`n" + $stderr }
        if ($timedOut) { $text += "`nERROR: timed out after $TimeoutSeconds seconds`n" }
        Write-Log $text
        Write-Host $text
        if ($stdout -match '(?m)^INFO artifacts kept under (.+?)\r?$') { $keptPath = $Matches[1].Trim() }
        elseif ($Keep -and $stdout -match '(?m)^INFO base: (.+?)\r?$') { $keptPath = $Matches[1].Trim() }
        if ($keptPath -and (Test-Path -LiteralPath $keptPath)) {
            $inspectScript = Join-Path $here 'inspect-acl.ps1'
            if (Test-Path -LiteralPath $inspectScript) {
                try {
                    $psExe = $null
                    if (Get-Command powershell.exe -ErrorAction SilentlyContinue) { $psExe = 'powershell.exe' }
                    elseif (Get-Command pwsh -ErrorAction SilentlyContinue) { $psExe = 'pwsh' }
                    if ($psExe) {
                        & $psExe -NoProfile -ExecutionPolicy Bypass -File $inspectScript -BaseDir $keptPath 2>&1 |
                            Out-File -FilePath $inspectPath -Encoding utf8
                    } else {
                        & $inspectScript -BaseDir $keptPath *>&1 | Out-String | Out-File -FilePath $inspectPath -Encoding utf8
                    }
                    Write-Host ("inspect dump: " + $inspectPath)
                } catch {
                    Write-Host ("inspect-acl failed: " + $_.Exception.Message)
                }
            }
        }
    }
} catch {
    $errorMessage = $_.Exception.Message
    if ($exitCode -eq 0 -or $exitCode -eq 1) { $exitCode = 1 }
    Write-Host ("ERROR: " + $errorMessage)
    try { Add-Content -LiteralPath $LogPath -Value ("ERROR: " + $errorMessage) -ErrorAction SilentlyContinue } catch { }
    try {
        if ($artifactsSpikeLog -ne $LogPath) {
            Add-Content -LiteralPath $artifactsSpikeLog -Value ("ERROR: " + $errorMessage) -ErrorAction SilentlyContinue
        }
    } catch { }
} finally {
    if ($AutoUsers -and -not $ClientGet -and $programRan) {
        try {
            $after = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'TrSpike*' } |
                Select-Object -ExpandProperty Name)
            foreach ($n in $after) {
                if ($beforeUsers -notcontains $n) {
                    try {
                        Remove-LocalUser -Name $n -ErrorAction Stop
                        Write-Host ("cleanup: removed leftover temp user " + $n)
                    } catch {
                        Write-Host ("cleanup: could not remove temp user " + $n + ": " + $_.Exception.Message)
                    }
                }
            }
        } catch {
            Write-Host ("cleanup: temp-user enumeration failed: " + $_.Exception.Message)
        }
    }
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        $summary = @(
            "timestamp_utc: " + [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            "computer: " + $env:COMPUTERNAME
            "os: " + $(if ($os) { "$($os.Caption) build $($os.BuildNumber)" } else { [Environment]::OSVersion.VersionString })
            "elevated: " + $elevated
            "exe: " + $ExePath
            "arguments: " + (Format-ArgsForLog $argv)
            "exit_code: " + $exitCode
            "log: " + $LogPath
            "artifacts_log: " + $artifactsSpikeLog
            "build_log: " + $(if (Test-Path -LiteralPath $buildLogPath) { $buildLogPath } else { '' })
            "inspect_acl: " + $(if (Test-Path -LiteralPath $inspectPath) { $inspectPath } else { '' })
            "kept_path: " + $(if ($keptPath) { $keptPath } else { '' })
            "error: " + $(if ($errorMessage) { $errorMessage } else { '' })
        ) -join "`n"
        Write-Utf8 $summaryPath ($summary + "`n")
    } catch { }
    Write-Host ("ARTIFACTS_DIR=" + $ArtifactsDir)
    Write-Host ("LOG_PATH=" + $LogPath)
    Write-Host ("ARTIFACTS_LOG_PATH=" + $artifactsSpikeLog)
    if (Test-Path -LiteralPath $buildLogPath) { Write-Host ("BUILD_LOG_PATH=" + $buildLogPath) }
    if (Test-Path -LiteralPath $inspectPath) { Write-Host ("INSPECT_PATH=" + $inspectPath) }
    Write-Host ("SUMMARY_PATH=" + $summaryPath)
    if ($keptPath) { Write-Host ("KEPT_PATH=" + $keptPath) }
    Write-Host ("EXIT_CODE=" + $exitCode)
}
exit $exitCode

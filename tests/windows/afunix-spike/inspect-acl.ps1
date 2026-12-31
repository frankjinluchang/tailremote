<#
.SYNOPSIS
  Diagnostic dump for the Windows AF_UNIX spike: OS build, identity, local
  accounts, directory/socket ACLs, and reparse-point tag.

.EXAMPLE
  .\inspect-acl.ps1
  .\inspect-acl.ps1 -Path 'C:\ProgramData\TailRemoteAfunixSpike-1234\run\admin-17581.sock'
#>
[CmdletBinding()]
param(
    [string[]]$Path = @(),
    [string]$BaseDir
)

$ErrorActionPreference = 'Continue'

function Show-Header([string]$t) {
    Write-Output ''
    Write-Output ('==== ' + $t + ' ====')
}

Show-Header 'OS / identity'
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
if ($os) {
    Write-Output ("Caption: {0}" -f $os.Caption)
    Write-Output ("Version: {0}  Build: {1}" -f $os.Version, $os.BuildNumber)
} else {
    Write-Output ("OSVersion: {0}" -f [Environment]::OSVersion.VersionString)
}
Write-Output ("whoami: {0}" -f (& whoami 2>$null))
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Output ("elevated: {0}" -f $elevated)
Write-Output ("PSVersion: {0}" -f $PSVersionTable.PSVersion)

Show-Header 'Local users (temp spike users are named TrSpike*)'
try {
    Get-LocalUser | Select-Object Name, Enabled, Description | Format-Table -AutoSize | Out-String | Write-Output
} catch {
    Write-Output ("Get-LocalUser failed: {0}" -f $_.Exception.Message)
}

if ($BaseDir) {
    if (-not (Test-Path -LiteralPath $BaseDir)) {
        Write-Output ("base dir not found: {0}" -f $BaseDir)
    } else {
        Show-Header ("base dir: {0}" -f $BaseDir)
        Get-ChildItem -LiteralPath $BaseDir -Force -Recurse -ErrorAction SilentlyContinue |
            Select-Object FullName, Attributes, Length | Format-Table -AutoSize | Out-String | Write-Output
        if (-not $Path -or $Path.Count -eq 0) {
            $Path = @(
                (Join-Path $BaseDir 'run'),
                (Join-Path $BaseDir 'run\admin-17581.sock'),
                (Join-Path $BaseDir 'open\admin-17581.sock')
            )
        }
    }
}

foreach ($p in $Path) {
    Show-Header ("path: {0}" -f $p)
    if (-not (Test-Path -LiteralPath $p)) {
        Write-Output '  (missing)'
        continue
    }
    $item = Get-Item -LiteralPath $p -Force
    Write-Output ("  attributes: {0}" -f $item.Attributes)
    Write-Output ("  type:       {0}" -f $item.GetType().FullName)
    Write-Output '--- Get-Acl (SDDL) ---'
    try {
        $acl = Get-Acl -LiteralPath $p
        Write-Output ("  Owner: {0}" -f $acl.Owner)
        Write-Output ("  SDDL:  {0}" -f $acl.Sddl)
        $acl.Access | ForEach-Object {
            Write-Output ("  ACE: {0} | {1} | {2} | inherited={3}" -f $_.IdentityReference, $_.AccessControlType, $_.FileSystemRights, $_.IsInherited)
        }
    } catch {
        Write-Output ("  Get-Acl failed: {0}" -f $_.Exception.Message)
    }
    Write-Output '--- icacls ---'
    & icacls $p 2>&1 | ForEach-Object { Write-Output ("  {0}" -f $_) }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Write-Output '--- fsutil reparsepoint query ---'
        & fsutil reparsepoint query $p 2>&1 | ForEach-Object { Write-Output ("  {0}" -f $_) }
    }
}

Show-Header 'done'

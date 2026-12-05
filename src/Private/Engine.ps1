function Register-AwhCheck {
    <#
        .SYNOPSIS
            Registers an AWS health check. Called by files in src\Checks.
    #>
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('Retirements', 'Networking', 'Security', 'IAM & Identity', 'Data & Storage', 'Compute', 'Cost & Orphans', 'Governance & Resilience')]
        [string]$Category,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][ValidateSet('Info', 'Warning', 'Critical')][string]$Severity,
        [Parameter(Mandatory)][string]$Description,
        [string]$Remediation = '',
        [Parameter(Mandatory)][scriptblock]$Script
    )
    $script:HealthChecks.Add([pscustomobject]@{
            Id          = $Id
            Category    = $Category
            Title       = $Title
            Severity    = $Severity
            Description = $Description
            Remediation = $Remediation
            Script      = $Script
        })
}

function Get-AwhHealthCheck {
    [CmdletBinding()]
    param([string[]]$Id, [string]$Category)
    $script:HealthChecks |
        Where-Object { (-not $Id -or $_.Id -in $Id) -and (-not $Category -or $_.Category -eq $Category) } |
        Select-Object Id, Category, Title, Severity, Description, Remediation
}

function Invoke-AwhHealthCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Inventory,
        [Parameter(Mandatory)][hashtable]$Settings
    )
    $disabled = @($Settings.DisabledChecks)
    foreach ($check in $script:HealthChecks) {
        $result = [ordered]@{
            Id = $check.Id; Category = $check.Category; Title = $check.Title
            Description = $check.Description; Remediation = $check.Remediation
            DefaultSeverity = $check.Severity; Severity = 'Pass'; Status = 'Pass'
            Rows = @(); Error = $null; DurationMs = 0
        }
        if ($check.Id -in $disabled) {
            $result.Status = 'Skipped'; $result.Severity = 'Pass'
            [pscustomobject]$result; continue
        }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $rows = @(& $check.Script $Inventory $Settings | Where-Object { $null -ne $_ })
            if ($rows.Count -gt 0) {
                $worst = $check.Severity
                if ($rows[0].PSObject.Properties['Severity']) {
                    $worst = $rows | ForEach-Object { [string]$_.Severity } |
                        Sort-Object { $script:SeverityRank[$_] } -Descending | Select-Object -First 1
                }
                $result.Severity = $worst
                $result.Status = 'Finding'
                $result.Rows = $rows
            }
        }
        catch {
            $result.Status = 'Error'
            $result.Severity = 'Error'
            $result.Error = $_.Exception.Message
        }
        $sw.Stop()
        $result.DurationMs = [int]$sw.Elapsed.TotalMilliseconds
        [pscustomobject]$result
    }
}

function Get-AwhHealthScore {
    <# Weighted percentage of applicable checks that passed (Critical=5, Warning=3, Info=1). #>
    param([Parameter(Mandatory)][object[]]$Results)
    $scored = $Results | Where-Object { $_.Status -in 'Pass', 'Finding' }
    $total = 0; $lost = 0
    foreach ($r in $scored) {
        $w = $script:SeverityWeight[$r.DefaultSeverity]
        $total += $w
        if ($r.Status -eq 'Finding' -and $r.Severity -ne 'Info') { $lost += $w }
    }
    if ($total -eq 0) { return 100 }
    [int][math]::Round(100 * ($total - $lost) / $total)
}

function Import-AwhSettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path)) { throw "Settings file not found: $Path" }
    $user = Import-PowerShellDataFile -Path $Path
    $defaultsPath = Join-Path $PSScriptRoot '..\..\config\Settings.psd1'
    if (-not (Test-Path $defaultsPath)) { return $user }
    $defaults = Import-PowerShellDataFile -Path $defaultsPath
    foreach ($k in $defaults.Keys) {
        if (-not $user.ContainsKey($k)) { $user[$k] = $defaults[$k]; continue }
        if ($defaults[$k] -is [hashtable] -and $user[$k] -is [hashtable]) {
            foreach ($sub in $defaults[$k].Keys) { if (-not $user[$k].ContainsKey($sub)) { $user[$k][$sub] = $defaults[$k][$sub] } }
        }
    }
    $user
}

function Get-AwhSum {
    param([object[]]$InputObject, [string]$Property)
    $total = 0
    foreach ($o in @($InputObject)) {
        if ($null -eq $o) { continue }
        $v = if ($Property) { $o.$Property } else { $o }
        if ($null -ne $v) { $total += [double]$v }
    }
    $total
}

function ConvertTo-AwhDate {
    param($Value)
    if ($null -eq $Value -or $Value -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    try { [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
    catch { $null }
}

function Get-AwhDaysAgo {
    param($DateValue)
    $d = ConvertTo-AwhDate $DateValue
    if (-not $d) { return -1 }
    [int][math]::Floor(((Get-Date).ToUniversalTime() - $d.ToUniversalTime()).TotalDays)
}

function Get-AwhPrefixSize {
    # AWS reserves 5 IP addresses per subnet CIDR (network, VPC router, DNS, future, broadcast)
    param([string]$Cidr)
    if ($Cidr -notmatch '^\d{1,3}(\.\d{1,3}){3}/(\d{1,2})$') { return 0 }
    $bits = [int]$Matches[2]
    [math]::Max(0, [math]::Pow(2, 32 - $bits) - 5)
}

function ConvertTo-AwhIpRange {
    param([string]$Cidr)
    if ($Cidr -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') { return $null }
    $bytes = ([Net.IPAddress]::Parse($Matches[1])).GetAddressBytes()
    [Array]::Reverse($bytes)
    $ip = [BitConverter]::ToUInt32($bytes, 0)
    $bits = [int]$Matches[2]
    $size = [uint64][math]::Pow(2, 32 - $bits)
    $start = [uint64]($ip - ($ip % $size))
    , @($start, ($start + $size - 1))
}

function Test-AwhCidrOverlap {
    param([string]$A, [string]$B)
    $ra = ConvertTo-AwhIpRange $A; $rb = ConvertTo-AwhIpRange $B
    if (-not $ra -or -not $rb) { return $false }
    ($ra[0] -le $rb[1]) -and ($rb[0] -le $ra[1])
}

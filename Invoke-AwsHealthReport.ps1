#Requires -Version 5.1
<#
.SYNOPSIS
    AWS health, security, as-built documentation and detailed network/security/organization mapping tool.

.DESCRIPTION
    Authenticates to AWS (Profile, Environment, DPAPI CredentialFile, EC2 IMDSv2, or STS AssumeRole for
    multi-account Organizations), collects read-only inventory with zero external AWS modules, runs 45
    enterprise health checks, builds 4 detailed mapping diagrams, and writes:
      - AwsHealthReport.html     findings, health score, Security Hub posture, Network Overview,
                                 Security Exposure & SG Graph, and Organization/Cross-Account Map
      - AwsAsBuilt.html          as-built architecture document with a detailed AZ/subnet/resource
                                 diagram for every VPC (prints cleanly to PDF)
      - AwsAsBuilt.xlsx          one filterable Excel sheet per inventory table (CSV fallback)
      - network-topology.drawio  editable multi-page diagram (diagrams.net / draw.io, exports to Visio VSDX)
      - csv\ and results.json

.EXAMPLE
    .\Invoke-AwsHealthReport.ps1 -SampleData .\samples\sample-inventory.json -ConfigPath .\config\Settings.sample.psd1 -Open

.EXAMPLE
    .\Invoke-AwsHealthReport.ps1 -ConfigPath .\config\Settings.prod.psd1 -ReportType Both -Open
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config/Settings.psd1'),
    [string]$OutputPath,
    [ValidateSet('Health', 'AsBuilt', 'Both')][string]$ReportType,
    [string]$Profile,
    [string]$SampleData,
    [switch]$SaveInventory,
    [switch]$SendEmail,
    [switch]$Open
)

$ErrorActionPreference = 'Stop'
$toolVersion = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'src/AwsHealth.psd1')).ModuleVersion
Import-Module (Join-Path $PSScriptRoot 'src/AwsHealth.psd1') -Force

$settings = Import-AwhSettings -Path $ConfigPath
if ($OutputPath) { $settings.Report.OutputPath = $OutputPath }
if (-not $ReportType) { $ReportType = if ($settings.Report.Type) { [string]$settings.Report.Type } else { 'Health' } }
$outRoot = $settings.Report.OutputPath
if (-not [IO.Path]::IsPathRooted($outRoot)) { $outRoot = Join-Path $PSScriptRoot $outRoot }

$sw = [Diagnostics.Stopwatch]::StartNew()
if ($SampleData) {
    Write-Host "Loading sample AWS inventory: $SampleData" -ForegroundColor Cyan
    $inventory = Import-AwhInventoryJson -Path (Resolve-Path $SampleData).Path
}
else {
    Write-Host "Connecting to AWS ($($settings.Partition), method=$($settings.Auth.Method))..." -ForegroundColor Cyan
    $context = Connect-AwhAccount -Settings $settings -ProfileOverride $Profile
    Write-Host "Authenticated as $($context.CallerArn) (Account $($context.AccountId), Region $($context.Region))" -ForegroundColor DarkCyan
    Write-Host 'Collecting AWS inventory (read-only)...' -ForegroundColor Cyan
    $inventory = Get-AwhInventory -Context $context -Settings $settings
    $context = $null
    foreach ($e in @($inventory.Errors)) { Write-Warning "Collection warning: $e" }
}

Write-Host 'Running AWS health checks...' -ForegroundColor Cyan
$results = @(Invoke-AwhHealthCheck -Inventory $inventory -Settings $settings)
$sw.Stop()

$paths = Export-AwhReport -Results $results -Inventory $inventory -Settings $settings -OutputPath $outRoot -Duration $sw.Elapsed -ToolVersion $toolVersion -ReportType $ReportType
if ($SaveInventory) {
    $inventory | ConvertTo-Json -Depth 14 | Set-Content -Path (Join-Path $paths.Folder 'inventory.json') -Encoding UTF8
}
if (($SendEmail -or $settings.Email.Enabled) -and $ReportType -ne 'AsBuilt') {
    Write-Host 'Sending email summary...' -ForegroundColor Cyan
    Send-AwhReport -Results $results -Settings $settings -HtmlPath $paths.Html
}

$sev = $results | Where-Object Status -eq 'Finding' | Group-Object Severity -NoElement
Write-Host ''
Write-Host ('Findings: ' + (($sev | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join '  ')) -ForegroundColor Yellow
$errors = @($results | Where-Object Status -eq 'Error')
if ($errors) { Write-Warning ('Checks with errors: ' + (($errors | ForEach-Object { "$($_.Id): $($_.Error)" }) -join '; ')) }
Write-Host "Report: $($paths.Folder)" -ForegroundColor Green
if ($Open -or $settings.Report.OpenWhenDone) { foreach ($p in @($paths.Html, $paths.AsBuilt)) { if ($p) { Invoke-Item $p } } }
$paths

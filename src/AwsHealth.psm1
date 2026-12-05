#Requires -Version 5.1
<#
    AwsHealth module
    Authenticate (Profile / Env / DPAPI / IMDSv2 / STS AssumeRole) -> collect once via AWS REST/Query APIs
    -> evaluate 45 health checks against plain objects -> build detailed network, VPC, security-exposure
    and organization mapping graphs -> render health report, as-built document, Excel workbook and draw.io.
    Checks, graph builders and renderers never call AWS, so everything is 100% testable offline.
#>

Set-StrictMode -Version 2.0

$script:HealthChecks = [System.Collections.Generic.List[object]]::new()
$script:SeverityRank = @{ Pass = 0; Info = 1; Warning = 2; Critical = 3; Error = 2 }
$script:SeverityWeight = @{ Info = 1; Warning = 3; Critical = 5 }

foreach ($folder in 'Private', 'Checks') {
    Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' -ErrorAction SilentlyContinue |
        Sort-Object Name |
        ForEach-Object { . $_.FullName }
}

Export-ModuleMember -Function @(
    'Connect-AwhAccount'
    'New-AwhSigV4Headers'
    'Invoke-AwhApi'
    'Get-AwhInventory'
    'Import-AwhInventoryJson'
    'Import-AwhSettings'
    'Get-AwhHealthCheck'
    'Invoke-AwhHealthCheck'
    'Get-AwhHealthScore'
    'Get-AwhTopology'
    'Get-AwhSecurityGraph'
    'Get-AwhOrgGraph'
    'ConvertTo-AwhTopologySvg'
    'ConvertTo-AwhVpcSvg'
    'ConvertTo-AwhSecurityGraphSvg'
    'ConvertTo-AwhOrgGraphSvg'
    'Export-AwhDrawio'
    'ConvertTo-AwhHtmlReport'
    'ConvertTo-AwhAsBuiltHtml'
    'Export-AwhAsBuiltWorkbook'
    'Export-AwhReport'
    'Send-AwhReport'
)

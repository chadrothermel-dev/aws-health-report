@{
    RootModule        = 'AwsHealth.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'b7e3c942-81a4-4f6b-9c2d-3e5f7a8b1c04'
    Author            = 'Chad Rothermel'
    Description       = 'AWS health, security, as-built documentation and detailed network/security/organization mapping diagrams.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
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
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}

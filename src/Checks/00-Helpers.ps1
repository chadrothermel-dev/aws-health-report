<# Shared helper functions for AWS health checks #>

function Test-AwhInScope {
    param($Item, [hashtable]$Settings)
    if ($null -eq $Item) { return $false }
    $ex = if ($Settings.Exclusions) { $Settings.Exclusions } else { @{} }
    $acct = ''
    if ($Item.PSObject.Properties['AccountName']) { $acct = "$($Item.AccountName) $($Item.AccountId)" }
    elseif ($Item.PSObject.Properties['AccountId']) { $acct = [string]$Item.AccountId }
    if ($ex.AccountPattern -and $acct -match $ex.AccountPattern) { return $false }
    if ($ex.RegionPattern -and $Item.PSObject.Properties['Region'] -and $Item.Region -match $ex.RegionPattern) { return $false }
    $name = ''
    foreach ($p in 'Name', 'InstanceId', 'VpcId', 'SubnetId', 'GroupId', 'DbIdentifier', 'UserName', 'RoleName', 'VolumeId', 'EndpointId') {
        if ($Item.PSObject.Properties[$p] -and $Item.$p) { $name = [string]$Item.$p; break }
    }
    if ($ex.ResourcePattern -and $name -match $ex.ResourcePattern) { return $false }
    $true
}

function Select-AwhInScope {
    param($Items, [hashtable]$Settings)
    @($Items | Where-Object { Test-AwhInScope $_ $Settings })
}

function Test-AwhIsProduction {
    param($Item, [hashtable]$Settings)
    $pat = if ($Settings.Governance -and $Settings.Governance.NonProductionPattern) { [string]$Settings.Governance.NonProductionPattern } else { '(?i)non-?prod|dev|test|sandbox|lab' }
    $text = @()
    foreach ($p in 'AccountName', 'Name', 'DbIdentifier', 'VpcId') {
        if ($Item.PSObject.Properties[$p] -and $Item.$p) { $text += [string]$Item.$p }
    }
    if ($Item.PSObject.Properties['Tags'] -and $Item.Tags) {
        $envVal = $null
        if ($Item.Tags -is [hashtable] -and $Item.Tags.ContainsKey('Environment')) { $envVal = $Item.Tags['Environment'] }
        elseif ($Item.Tags.PSObject.Properties['Environment']) { $envVal = $Item.Tags.Environment }
        if ($envVal) { return ($envVal -notmatch $pat) }
    }
    (($text -join ' ') -notmatch $pat)
}

function Get-AwhTagValue {
    param($Tags, [string]$Key)
    if (-not $Tags) { return $null }
    if ($Tags -is [hashtable]) {
        foreach ($k in $Tags.Keys) { if ($k -eq $Key) { return [string]$Tags[$k] } }
        return $null
    }
    $p = $Tags.PSObject.Properties[$Key]
    if ($p) { return [string]$p.Value }
    $null
}

function Test-AwhPortInRange {
    param([int]$FromPort, [int]$ToPort, [string]$Protocol, [int]$Port)
    if ($Protocol -eq '-1' -or $Protocol -eq 'all') { return $true }
    if ($FromPort -lt 0 -or $ToPort -lt 0) { return $false }
    ($Port -ge $FromPort -and $Port -le $ToPort)
}

<#
    Pure-PowerShell AWS API client (Query, JsonRpc, RestJson, RestXml) with:
    - SigV4 signing via New-AwhSigV4Headers
    - Automatic retry with exponential backoff on 429 / Throttling / 5xx
    - Automatic pagination helper across NextToken / Marker
#>

function Get-AwhEndpointUri {
    param(
        [Parameter(Mandatory)][string]$Service,
        [Parameter(Mandatory)][string]$Region,
        [string]$DnsSuffix = 'amazonaws.com',
        [string]$Path = '/',
        [string]$QueryString = '',
        [string]$HostOverride = ''
    )
    $hostName = if ($HostOverride) {
        $HostOverride
    }
    elseif ($Service -in 'iam', 'organizations', 'cloudfront', 'route53', 'wafv2-global') {
        $svc = if ($Service -eq 'wafv2-global') { 'wafv2' } else { $Service }
        if ($DnsSuffix -eq 'amazonaws.com' -and $Region -notlike 'us-gov-*') { "$svc.$DnsSuffix" } else { "$svc.$Region.$DnsSuffix" }
    }
    elseif ($Service -eq 's3') {
        "s3.$Region.$DnsSuffix"
    }
    elseif ($Service -eq 'sts' -and $Region -eq 'us-east-1' -and $DnsSuffix -eq 'amazonaws.com') {
        "sts.$Region.$DnsSuffix"
    }
    else {
        "$Service.$Region.$DnsSuffix"
    }
    if (-not $Path.StartsWith('/')) { $Path = "/$Path" }
    $q = if ($QueryString) { "?$QueryString" } else { '' }
    [uri]"https://$hostName$Path$q"
}

function Invoke-AwhApi {
    <#
        .SYNOPSIS
            Executes a signed AWS API call with automatic throttling / 5xx retry.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Service,
        [string]$Region = '',
        [ValidateSet('Query', 'JsonRpc', 'RestJson', 'RestXml')][string]$Protocol = 'Query',
        [ValidateSet('GET', 'POST', 'HEAD')][string]$Method = 'POST',
        [string]$Path = '/',
        [hashtable]$Parameters = @{},
        [string]$Target = '',
        [string]$Body = '',
        [string]$HostOverride = '',
        [string]$SigningService = '',
        [int]$MaxRetries = 5
    )
    $effRegion = if ($Region) { $Region } else { $Context.Region }
    $signSvc = if ($SigningService) { $SigningService } else { $Service }
    $extra = @{}
    $reqMethod = $Method
    $reqBody = $Body
    $queryStr = ''

    switch ($Protocol) {
        'Query' {
            $reqMethod = 'POST'
            $pairs = foreach ($k in ($Parameters.Keys | Sort-Object)) {
                "$(ConvertTo-AwhUriEncode $k -EncodeSlash)=$(ConvertTo-AwhUriEncode ([string]$Parameters[$k]) -EncodeSlash)"
            }
            $reqBody = $pairs -join '&'
            $extra['Content-Type'] = 'application/x-www-form-urlencoded; charset=utf-8'
        }
        'JsonRpc' {
            $reqMethod = 'POST'
            if (-not $reqBody) { $reqBody = if ($Parameters.Count) { ($Parameters | ConvertTo-Json -Depth 10 -Compress) } else { '{}' } }
            $extra['Content-Type'] = 'application/x-amz-json-1.1'
            if ($Target) { $extra['X-Amz-Target'] = $Target }
        }
        'RestJson' {
            if ($Parameters.Count -and $reqMethod -eq 'GET') {
                $pairs = foreach ($k in ($Parameters.Keys | Sort-Object)) {
                    "$(ConvertTo-AwhUriEncode $k -EncodeSlash)=$(ConvertTo-AwhUriEncode ([string]$Parameters[$k]) -EncodeSlash)"
                }
                $queryStr = $pairs -join '&'
            }
            elseif ($Parameters.Count -and -not $reqBody) {
                $reqBody = $Parameters | ConvertTo-Json -Depth 10 -Compress
                $extra['Content-Type'] = 'application/json'
            }
        }
        'RestXml' {
            if ($Parameters.Count) {
                $pairs = foreach ($k in ($Parameters.Keys | Sort-Object)) {
                    $v = [string]$Parameters[$k]
                    if ($v -eq '') { ConvertTo-AwhUriEncode $k -EncodeSlash }
                    else { "$(ConvertTo-AwhUriEncode $k -EncodeSlash)=$(ConvertTo-AwhUriEncode $v -EncodeSlash)" }
                }
                $queryStr = $pairs -join '&'
            }
        }
    }

    $uri = Get-AwhEndpointUri -Service $Service -Region $effRegion -DnsSuffix $Context.DnsSuffix -Path $Path -QueryString $queryStr -HostOverride $HostOverride

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        $sigRegion = if ($signSvc -in 'iam', 'organizations', 'cloudfront', 'route53' -and $Context.Partition -eq 'aws') { 'us-east-1' } else { $effRegion }
        $headers = New-AwhSigV4Headers -Method $reqMethod -Uri $uri -Service $signSvc -Region $sigRegion `
            -AccessKeyId $Context.AccessKeyId -SecretAccessKey $Context.SecretAccessKey -SessionToken ([string]$Context.SessionToken) `
            -Body $reqBody -ExtraHeaders $extra
        $irmParams = @{
            Method      = $reqMethod
            Uri         = $uri.AbsoluteUri
            Headers     = $headers
            ErrorAction = 'Stop'
        }
        if ($reqBody -and $reqMethod -ne 'GET' -and $reqMethod -ne 'HEAD') { $irmParams['Body'] = $reqBody }

        try {
            return Invoke-RestMethod @irmParams
        }
        catch {
            $statusCode = 0
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
                try { $statusCode = [int]$_.Exception.Response.StatusCode } catch { }
            }
            $msg = $_.Exception.Message
            $retryable = ($statusCode -in 429, 500, 502, 503, 504) -or ($msg -match 'Throttling|RequestLimitExceeded|TooManyRequests|ServiceUnavailable')
            if ($retryable -and $attempt -lt $MaxRetries) {
                $delay = [math]::Min(30, [math]::Pow(2, $attempt - 1))
                Start-Sleep -Seconds $delay
                continue
            }
            # Never leak credentials in thrown errors
            $safeMsg = $msg -replace [regex]::Escape($Context.SecretAccessKey), '[REDACTED]'
            throw "AWS API error ($Service/$effRegion, HTTP $statusCode): $safeMsg"
        }
    }
}

function Invoke-AwhPagedQuery {
    <#
        .SYNOPSIS
            Paginates AWS Query-protocol APIs (EC2, RDS, IAM, ELBv2, etc.) using NextToken or Marker.
    #>
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Service,
        [Parameter(Mandatory)][string]$Region,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Version,
        [hashtable]$ExtraParams = @{},
        [string]$TokenParam = 'NextToken',
        [Parameter(Mandatory)][scriptblock]$ExtractItems,
        [Parameter(Mandatory)][scriptblock]$ExtractToken
    )
    $token = $null
    $items = [System.Collections.Generic.List[object]]::new()
    do {
        $p = @{ Action = $Action; Version = $Version }
        foreach ($k in $ExtraParams.Keys) { $p[$k] = $ExtraParams[$k] }
        if ($token) { $p[$TokenParam] = $token }
        $resp = Invoke-AwhApi -Context $Context -Service $Service -Region $Region -Protocol 'Query' -Parameters $p
        foreach ($it in @(& $ExtractItems $resp)) {
            if ($null -ne $it) { $items.Add($it) }
        }
        $token = [string](& $ExtractToken $resp)
    } while (-not [string]::IsNullOrWhiteSpace($token))
    , $items.ToArray()
}

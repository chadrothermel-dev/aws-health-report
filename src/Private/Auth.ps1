<#
    AWS Authentication & Signature Version 4 (SigV4) signing.
    Zero external modules required: pure .NET SHA256 / HMACSHA256 + REST.
    Supports: Environment variables, ~/.aws/credentials + ~/.aws/config profiles,
    DPAPI-encrypted Clixml credential files, EC2 IMDSv2 instance roles, and
    STS AssumeRole for cross-account / AWS Organizations auditing.
#>

function Get-AwhPartitionInfo {
    param([string]$Partition = 'aws')
    switch ($Partition) {
        'aws-us-gov' { @{ Partition = 'aws-us-gov'; DnsSuffix = 'amazonaws.com'; DefaultRegion = 'us-gov-west-1'; GlobalRegion = 'us-gov-west-1' } }
        'aws-cn'     { @{ Partition = 'aws-cn';     DnsSuffix = 'amazonaws.com.cn'; DefaultRegion = 'cn-north-1'; GlobalRegion = 'cn-north-1' } }
        default      { @{ Partition = 'aws';        DnsSuffix = 'amazonaws.com'; DefaultRegion = 'us-east-1'; GlobalRegion = 'us-east-1' } }
    }
}

function ConvertTo-AwhHex {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return '' }
    ([BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Get-AwhSha256Hex {
    param([string]$Text = '')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        ConvertTo-AwhHex ($sha.ComputeHash($bytes))
    }
    finally { $sha.Dispose() }
}

function Get-AwhHmacSha256 {
    param([byte[]]$Key, [string]$Data)
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
    try { $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Data)) }
    finally { $hmac.Dispose() }
}

function ConvertTo-AwhUriEncode {
    param([string]$Value, [switch]$EncodeSlash)
    if ($null -eq $Value) { return '' }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $sb = [System.Text.StringBuilder]::new()
    foreach ($b in $bytes) {
        $c = [char]$b
        if (($b -ge 0x41 -and $b -le 0x5A) -or ($b -ge 0x61 -and $b -le 0x7A) -or ($b -ge 0x30 -and $b -le 0x39) -or $c -in '-', '_', '.', '~') {
            [void]$sb.Append($c)
        }
        elseif (-not $EncodeSlash -and $c -eq '/') {
            [void]$sb.Append('/')
        }
        else {
            [void]$sb.AppendFormat('%{0:X2}', $b)
        }
    }
    $sb.ToString()
}

function New-AwhSigV4Headers {
    <#
        .SYNOPSIS
            Computes AWS Signature Version 4 headers (Authorization, x-amz-date, x-amz-content-sha256,
            and optional x-amz-security-token) for an HTTP request.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][uri]$Uri,
        [Parameter(Mandatory)][string]$Service,
        [Parameter(Mandatory)][string]$Region,
        [Parameter(Mandatory)][string]$AccessKeyId,
        [Parameter(Mandatory)][string]$SecretAccessKey,
        [string]$SessionToken = '',
        [string]$Body = '',
        [hashtable]$ExtraHeaders = @{},
        [datetime]$Timestamp = [datetime]::UtcNow
    )

    $utc = $Timestamp.ToUniversalTime()
    $amzDate = $utc.ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
    $dateStamp = $utc.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture)
    $payloadHash = Get-AwhSha256Hex $Body

    $hostHeader = if ($Uri.IsDefaultPort) { $Uri.Host.ToLowerInvariant() } else { "$($Uri.Host.ToLowerInvariant()):$($Uri.Port)" }

    $headers = @{
        'host'                 = $hostHeader
        'x-amz-date'           = $amzDate
        'x-amz-content-sha256' = $payloadHash
    }
    if ($SessionToken) { $headers['x-amz-security-token'] = $SessionToken }
    foreach ($k in $ExtraHeaders.Keys) {
        $headers[$k.ToLowerInvariant()] = ([string]$ExtraHeaders[$k]).Trim()
    }

    # Canonical URI
    $rawPath = if ([string]::IsNullOrEmpty($Uri.AbsolutePath)) { '/' } else { $Uri.AbsolutePath }
    $canonicalUri = ConvertTo-AwhUriEncode -Value ([System.Uri]::UnescapeDataString($rawPath))

    # Canonical Query String (sorted by encoded key, then encoded value)
    $qPairs = [System.Collections.Generic.List[string]]::new()
    if ($Uri.Query -and $Uri.Query.Length -gt 1) {
        foreach ($part in $Uri.Query.TrimStart('?').Split('&')) {
            if ([string]::IsNullOrEmpty($part)) { continue }
            $eq = $part.IndexOf('=')
            if ($eq -ge 0) {
                $k = ConvertTo-AwhUriEncode -Value ([System.Uri]::UnescapeDataString($part.Substring(0, $eq))) -EncodeSlash
                $v = ConvertTo-AwhUriEncode -Value ([System.Uri]::UnescapeDataString($part.Substring($eq + 1))) -EncodeSlash
            }
            else {
                $k = ConvertTo-AwhUriEncode -Value ([System.Uri]::UnescapeDataString($part)) -EncodeSlash
                $v = ''
            }
            $qPairs.Add("$k=$v")
        }
        $qPairs.Sort([System.StringComparer]::Ordinal)
    }
    $canonicalQuery = $qPairs -join '&'

    # Canonical Headers & Signed Headers
    $sortedKeys = @($headers.Keys | Sort-Object { $_ } -CaseSensitive)
    $canonicalHeaders = ($sortedKeys | ForEach-Object { "$($_):$(($headers[$_] -replace '\s+', ' ').Trim())`n" }) -join ''
    $signedHeaders = $sortedKeys -join ';'

    $canonicalRequest = @(
        $Method.ToUpperInvariant()
        $canonicalUri
        $canonicalQuery
        $canonicalHeaders
        $signedHeaders
        $payloadHash
    ) -join "`n"

    $credentialScope = "$dateStamp/$Region/$Service/aws4_request"
    $stringToSign = @(
        'AWS4-HMAC-SHA256'
        $amzDate
        $credentialScope
        (Get-AwhSha256Hex $canonicalRequest)
    ) -join "`n"

    $kSecret = [System.Text.Encoding]::UTF8.GetBytes("AWS4$SecretAccessKey")
    $kDate = Get-AwhHmacSha256 -Key $kSecret -Data $dateStamp
    $kRegion = Get-AwhHmacSha256 -Key $kDate -Data $Region
    $kService = Get-AwhHmacSha256 -Key $kRegion -Data $Service
    $kSigning = Get-AwhHmacSha256 -Key $kService -Data 'aws4_request'
    $signature = ConvertTo-AwhHex (Get-AwhHmacSha256 -Key $kSigning -Data $stringToSign)

    $outHeaders = [ordered]@{
        'Authorization'        = "AWS4-HMAC-SHA256 Credential=$AccessKeyId/$credentialScope, SignedHeaders=$signedHeaders, Signature=$signature"
        'x-amz-date'           = $amzDate
        'x-amz-content-sha256' = $payloadHash
    }
    if ($SessionToken) { $outHeaders['x-amz-security-token'] = $SessionToken }
    foreach ($k in $ExtraHeaders.Keys) {
        if ($k.ToLowerInvariant() -notin 'host', 'authorization', 'x-amz-date', 'x-amz-content-sha256', 'x-amz-security-token') {
            $outHeaders[$k] = $ExtraHeaders[$k]
        }
    }
    $outHeaders
}

function Read-AwhIniFile {
    param([string]$Path)
    $sections = @{}
    if (-not $Path -or -not (Test-Path $Path)) { return $sections }
    $cur = ''
    foreach ($raw in (Get-Content -Path $Path -ErrorAction SilentlyContinue)) {
        $line = $raw.Trim()
        if (-not $line -or $line.StartsWith('#') -or $line.StartsWith(';')) { continue }
        if ($line -match '^\[(.+)\]$') {
            $cur = $Matches[1].Trim()
            if (-not $sections.ContainsKey($cur)) { $sections[$cur] = @{} }
        }
        elseif ($cur -and $line -match '^([^=]+?)\s*=\s*(.*)$') {
            $sections[$cur][$Matches[1].Trim()] = $Matches[2].Trim()
        }
    }
    $sections
}

function Get-AwhProfileCredentials {
    param(
        [string]$Profile = 'default',
        [string]$CredentialsFile = '',
        [string]$ConfigFile = ''
    )
    $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }
    if (-not $CredentialsFile) { $CredentialsFile = if ($env:AWS_SHARED_CREDENTIALS_FILE) { $env:AWS_SHARED_CREDENTIALS_FILE } else { Join-Path $homeDir '.aws/credentials' } }
    if (-not $ConfigFile) { $ConfigFile = if ($env:AWS_CONFIG_FILE) { $env:AWS_CONFIG_FILE } else { Join-Path $homeDir '.aws/config' } }

    $credsIni = Read-AwhIniFile $CredentialsFile
    $cfgIni = Read-AwhIniFile $ConfigFile
    $cfgSection = if ($Profile -eq 'default') { $cfgIni['default'] } else { $cfgIni["profile $Profile"] }
    if (-not $cfgSection) { $cfgSection = $cfgIni[$Profile] }
    $credSection = $credsIni[$Profile]

    $region = if ($cfgSection -and $cfgSection['region']) { $cfgSection['region'] } else { '' }
    $roleArn = if ($cfgSection -and $cfgSection['role_arn']) { $cfgSection['role_arn'] } elseif ($credSection -and $credSection['role_arn']) { $credSection['role_arn'] } else { '' }
    $sourceProfile = if ($cfgSection -and $cfgSection['source_profile']) { $cfgSection['source_profile'] } else { '' }
    $externalId = if ($cfgSection -and $cfgSection['external_id']) { $cfgSection['external_id'] } else { '' }

    if ($credSection -and $credSection['aws_access_key_id'] -and $credSection['aws_secret_access_key']) {
        return [pscustomobject]@{
            AccessKeyId     = $credSection['aws_access_key_id']
            SecretAccessKey = $credSection['aws_secret_access_key']
            SessionToken    = [string]$credSection['aws_session_token']
            Region          = $region
            RoleArn         = $roleArn
            ExternalId      = $externalId
            Source          = "Profile:$Profile"
        }
    }
    if ($roleArn -and $sourceProfile) {
        $base = Get-AwhProfileCredentials -Profile $sourceProfile -CredentialsFile $CredentialsFile -ConfigFile $ConfigFile
        if ($base) {
            return [pscustomobject]@{
                AccessKeyId     = $base.AccessKeyId
                SecretAccessKey = $base.SecretAccessKey
                SessionToken    = $base.SessionToken
                Region          = if ($region) { $region } else { $base.Region }
                RoleArn         = $roleArn
                ExternalId      = $externalId
                Source          = "Profile:$Profile (via $sourceProfile)"
            }
        }
    }
    $null
}

function Get-AwhImdsCredentials {
    try {
        $token = Invoke-RestMethod -Method Put -Uri 'http://169.254.169.254/latest/api/token' -Headers @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '21600' } -TimeoutSec 2
        $role = Invoke-RestMethod -Method Get -Uri 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' -Headers @{ 'X-aws-ec2-metadata-token' = $token } -TimeoutSec 2
        $roleName = ($role -split "`n")[0].Trim()
        if (-not $roleName) { return $null }
        $doc = Invoke-RestMethod -Method Get -Uri "http://169.254.169.254/latest/meta-data/iam/security-credentials/$roleName" -Headers @{ 'X-aws-ec2-metadata-token' = $token } -TimeoutSec 2
        [pscustomobject]@{
            AccessKeyId     = $doc.AccessKeyId
            SecretAccessKey = $doc.SecretAccessKey
            SessionToken    = [string]$doc.Token
            Region          = ''
            RoleArn         = ''
            ExternalId      = ''
            Source          = "IMDSv2:$roleName"
        }
    }
    catch { $null }
}

function Invoke-AwhStsAssumeRole {
    param(
        [Parameter(Mandatory)]$BaseContext,
        [Parameter(Mandatory)][string]$RoleArn,
        [string]$SessionName = 'AwsHealthReport',
        [string]$ExternalId = '',
        [int]$DurationSeconds = 3600
    )
    $params = [ordered]@{
        Action          = 'AssumeRole'
        Version         = '2011-06-15'
        RoleArn         = $RoleArn
        RoleSessionName = $SessionName
        DurationSeconds = [string]$DurationSeconds
    }
    if ($ExternalId) { $params['ExternalId'] = $ExternalId }
    $resp = Invoke-AwhApi -Context $BaseContext -Service 'sts' -Region $BaseContext.Region -Protocol 'Query' -Parameters $params
    $creds = $resp.AssumeRoleResponse.AssumeRoleResult.Credentials
    if (-not $creds -or -not $creds.AccessKeyId) { throw "STS AssumeRole failed for $RoleArn" }
    [pscustomobject]@{
        AccessKeyId     = [string]$creds.AccessKeyId
        SecretAccessKey = [string]$creds.SecretAccessKey
        SessionToken    = [string]$creds.SessionToken
        Partition       = $BaseContext.Partition
        DnsSuffix       = $BaseContext.DnsSuffix
        Region          = $BaseContext.Region
        AccountId       = ($RoleArn -split ':')[4]
        RoleArn         = $RoleArn
        Source          = "AssumeRole:$RoleArn"
    }
}

function Connect-AwhAccount {
    <#
        .SYNOPSIS
            Resolves AWS credentials (Env / Profile / DPAPI CredentialFile / IMDSv2) and validates
            the caller identity via sts:GetCallerIdentity. Never logs secrets.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Settings,
        [string]$ProfileOverride = '',
        [switch]$SkipIdentityCheck
    )
    $auth = if ($Settings.Auth) { $Settings.Auth } else { @{} }
    $pInfo = Get-AwhPartitionInfo -Partition ([string]$Settings.Partition)
    $method = if ($auth.Method) { [string]$auth.Method } else { 'Auto' }
    $profileName = if ($ProfileOverride) { $ProfileOverride } elseif ($env:AWS_PROFILE) { $env:AWS_PROFILE } elseif ($auth.Profile) { [string]$auth.Profile } else { 'default' }
    $defaultRegion = if ($env:AWS_DEFAULT_REGION) { $env:AWS_DEFAULT_REGION } elseif ($env:AWS_REGION) { $env:AWS_REGION } elseif ($auth.DefaultRegion) { [string]$auth.DefaultRegion } else { $pInfo.DefaultRegion }

    $resolved = $null
    $tryEnv = {
        if ($env:AWS_ACCESS_KEY_ID -and $env:AWS_SECRET_ACCESS_KEY) {
            [pscustomobject]@{
                AccessKeyId     = $env:AWS_ACCESS_KEY_ID
                SecretAccessKey = $env:AWS_SECRET_ACCESS_KEY
                SessionToken    = [string]$env:AWS_SESSION_TOKEN
                Region          = $defaultRegion
                RoleArn         = ''
                ExternalId      = ''
                Source          = 'Environment'
            }
        }
    }
    $tryCredFile = {
        if ($auth.CredentialXmlFile -and (Test-Path $auth.CredentialXmlFile)) {
            $c = Import-Clixml -Path $auth.CredentialXmlFile
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($c.Password)
            try { $sec = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            [pscustomobject]@{
                AccessKeyId     = $c.UserName
                SecretAccessKey = $sec
                SessionToken    = ''
                Region          = $defaultRegion
                RoleArn         = ''
                ExternalId      = ''
                Source          = 'CredentialFile'
            }
        }
    }

    switch ($method) {
        'Env'            { $resolved = & $tryEnv }
        'Profile'        { $resolved = Get-AwhProfileCredentials -Profile $profileName -CredentialsFile ([string]$auth.CredentialsFile) -ConfigFile ([string]$auth.ConfigFile) }
        'CredentialFile' { $resolved = & $tryCredFile }
        'InstanceRole'   { $resolved = Get-AwhImdsCredentials }
        default {
            $resolved = & $tryEnv
            if (-not $resolved) { $resolved = & $tryCredFile }
            if (-not $resolved) { $resolved = Get-AwhProfileCredentials -Profile $profileName -CredentialsFile ([string]$auth.CredentialsFile) -ConfigFile ([string]$auth.ConfigFile) }
            if (-not $resolved) { $resolved = Get-AwhImdsCredentials }
        }
    }

    if (-not $resolved) {
        throw "No AWS credentials found (Method=$method, Profile=$profileName). Configure ~/.aws/credentials, set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, provide Auth.CredentialXmlFile, or run with -SampleData."
    }

    $ctx = [pscustomobject]@{
        AccessKeyId     = $resolved.AccessKeyId
        SecretAccessKey = $resolved.SecretAccessKey
        SessionToken    = $resolved.SessionToken
        Partition       = $pInfo.Partition
        DnsSuffix       = $pInfo.DnsSuffix
        Region          = if ($resolved.Region) { $resolved.Region } else { $defaultRegion }
        AccountId       = ''
        CallerArn       = ''
        Source          = $resolved.Source
    }

    if ($resolved.RoleArn) {
        $dur = if ($auth.SessionDurationSec) { [int]$auth.SessionDurationSec } else { 3600 }
        $ctx = Invoke-AwhStsAssumeRole -BaseContext $ctx -RoleArn $resolved.RoleArn -SessionName ([string]$auth.SessionName) -ExternalId $resolved.ExternalId -DurationSeconds $dur
    }

    if (-not $SkipIdentityCheck) {
        $idResp = Invoke-AwhApi -Context $ctx -Service 'sts' -Region $ctx.Region -Protocol 'Query' -Parameters @{ Action = 'GetCallerIdentity'; Version = '2011-06-15' }
        $ctx.AccountId = [string]$idResp.GetCallerIdentityResponse.GetCallerIdentityResult.Account
        $ctx.CallerArn = [string]$idResp.GetCallerIdentityResponse.GetCallerIdentityResult.Arn
    }
    $ctx
}

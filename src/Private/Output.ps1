function Export-AwhReport {
    <#
        .SYNOPSIS
            Writes HTML Health Report, As-Built HTML, Excel/CSV workbook, editable multi-page .drawio,
            CSV findings, and JSON into a timestamped folder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Results,
        [Parameter(Mandatory)]$Inventory,
        [Parameter(Mandatory)][hashtable]$Settings,
        [Parameter(Mandatory)][string]$OutputPath,
        [timespan]$Duration = [timespan]::Zero,
        [string]$ToolVersion = '1.0.0',
        [ValidateSet('Health', 'AsBuilt', 'Both')][string]$ReportType = 'Health'
    )
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $dir = Join-Path $OutputPath "AwsHealth-$stamp"
    $null = New-Item -ItemType Directory -Path $dir -Force
    $formats = @($Settings.Report.Formats)
    $out = [ordered]@{ Folder = $dir }

    if ($ReportType -in 'AsBuilt', 'Both') {
        $path = Join-Path $dir 'AwsAsBuilt.html'
        ConvertTo-AwhAsBuiltHtml -Inventory $Inventory -Settings $Settings -ToolVersion $ToolVersion | Set-Content -Path $path -Encoding UTF8
        $out.AsBuilt = $path
        $out.AsBuiltData = Export-AwhAsBuiltWorkbook -Inventory $Inventory -Settings $Settings -Folder $dir
    }
    if ($ReportType -eq 'AsBuilt') { $formats = @($formats | Where-Object { $_ -ne 'Html' }) }
    if ($Settings.Report.Drawio) {
        $out.Drawio = Export-AwhDrawio -Topology (Get-AwhTopology -Inventory $Inventory) -Inventory $Inventory -Settings $Settings -Path (Join-Path $dir 'network-topology.drawio')
    }

    if ('Html' -in $formats) {
        $path = Join-Path $dir 'AwsHealthReport.html'
        ConvertTo-AwhHtmlReport -Results $Results -Inventory $Inventory -Settings $Settings -Duration $Duration -ToolVersion $ToolVersion |
            Set-Content -Path $path -Encoding UTF8
        $out.Html = $path
    }
    if ('Csv' -in $formats) {
        $csvDir = Join-Path $dir 'csv'
        $null = New-Item -ItemType Directory -Path $csvDir -Force
        $Results | Select-Object Id, Category, Title, Status, Severity, @{ n = 'Items'; e = { @($_.Rows).Count } }, Remediation, Error |
            Export-Csv -Path (Join-Path $csvDir '_summary.csv') -NoTypeInformation -Encoding UTF8
        foreach ($r in ($Results | Where-Object { $_.Status -eq 'Finding' })) {
            $r.Rows | Export-Csv -Path (Join-Path $csvDir "$($r.Id).csv") -NoTypeInformation -Encoding UTF8
        }
        $out.Csv = $csvDir
    }
    if ('Json' -in $formats) {
        $path = Join-Path $dir 'results.json'
        [pscustomobject]@{
            GeneratedAt = (Get-Date).ToUniversalTime().ToString('o')
            ToolVersion = $ToolVersion
            Score       = Get-AwhHealthScore -Results $Results
            Accounts    = $Inventory.Accounts
            Results     = $Results | Select-Object Id, Category, Title, Status, Severity, Description, Remediation, Error, DurationMs, Rows
        } | ConvertTo-Json -Depth 8 | Set-Content -Path $path -Encoding UTF8
        $out.Json = $path
    }

    $keep = [int]$Settings.Report.KeepReports
    if ($keep -gt 0) {
        Get-ChildItem -Path $OutputPath -Directory -Filter 'AwsHealth-*' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$keep) } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    [pscustomobject]$out
}

function Send-AwhReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Results,
        [Parameter(Mandatory)][hashtable]$Settings,
        [string]$HtmlPath
    )
    $e = $Settings.Email
    $crit = @($Results | Where-Object { $_.Status -eq 'Finding' -and $_.Severity -eq 'Critical' }).Count
    $warn = @($Results | Where-Object { $_.Status -eq 'Finding' -and $_.Severity -eq 'Warning' }).Count
    if ($e.OnlyWhenFindings -and ($crit + $warn) -eq 0) { Write-Verbose 'No findings; email skipped.'; return }

    $params = @{
        SmtpServer = $e.SmtpServer; Port = [int]$e.Port; UseSsl = [bool]$e.UseSsl
        From = $e.From; To = @($e.To)
        Subject = "$($Settings.Report.Title): $crit critical, $warn warning ($(Get-Date -Format 'yyyy-MM-dd'))"
        Body = ConvertTo-AwhEmailSummary -Results $Results -Settings $Settings
        BodyAsHtml = $true; Encoding = [Text.Encoding]::UTF8; WarningAction = 'SilentlyContinue'
    }
    if ($e.CredentialFile) { $params.Credential = Import-Clixml -Path $e.CredentialFile }
    if ($e.AttachFullReport -and $HtmlPath) { $params.Attachments = $HtmlPath }
    Send-MailMessage @params
}

<#
    AWS As-Built & Architecture Documentation.
    Builds every normalized inventory table once; HTML document, Excel workbook,
    and CSV fallback all render from the same dataset.
#>

function Join-AwhList { param($Value) (@($Value) | Where-Object { $null -ne $_ -and $_ -ne '' }) -join ', ' }

function Get-AwhAsBuiltTable {
    param([Parameter(Mandatory)]$Inventory, [Parameter(Mandatory)][hashtable]$Settings)
    Set-StrictMode -Off
    $i = $Inventory
    $t = [ordered]@{}

    $t['Accounts'] = @($i.Accounts | Where-Object { $_ } | Sort-Object OuName, Name | ForEach-Object {
        $aid = $_.AccountId
        [pscustomobject]@{
            Account = $_.Name; AccountId = $aid; OU = $_.OuName; Management = $_.IsManagement; Email = $_.Email
            VPCs = @($i.Vpcs | Where-Object { $_.AccountId -eq $aid }).Count
            EC2 = @($i.Ec2Instances | Where-Object { $_.AccountId -eq $aid }).Count
            RDS = @($i.RdsInstances | Where-Object { $_.AccountId -eq $aid }).Count
            S3 = @($i.S3Buckets | Where-Object { $_.AccountId -eq $aid }).Count
        }
    })
    $t['VPCs'] = @($i.Vpcs | Where-Object { $_ } | Sort-Object AccountName, Name | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; VPC = $_.Name; VpcId = $_.VpcId; Cidrs = Join-AwhList $_.Cidrs; DefaultVpc = $_.IsDefault; FlowLogs = $_.FlowLogsEnabled; DnsHostnames = $_.DnsHostnames }
    })
    $t['Subnets'] = @($i.Subnets | Where-Object { $_ } | Sort-Object AccountName, VpcId, AvailabilityZone, Name | ForEach-Object {
        $usable = Get-AwhPrefixSize $_.Cidr; $used = [math]::Max(0, $usable - [int]$_.AvailableIps)
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; VpcId = $_.VpcId; Subnet = $_.Name; SubnetId = $_.SubnetId; AZ = $_.AvailabilityZone; Cidr = $_.Cidr; UsedIPs = $used; UsableIPs = $usable; AutoPublicIp = $_.MapPublicIp }
    })
    $t['Transit Gateways'] = @($i.TransitGateways | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Name = $_.Name; TransitGatewayId = $_.TransitGatewayId; ASN = $_.Asn; State = $_.State }
    })
    $t['TGW Attachments'] = @($i.TgwAttachments | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; TGW = $_.TransitGatewayId; Attachment = $_.Name; Type = $_.ResourceType; ResourceId = $_.ResourceId; State = $_.State; RouteTable = $_.RouteTableId }
    })
    $t['VPC Peerings'] = @($i.VpcPeerings | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; PeeringId = $_.PeeringId; Requester = "$($_.RequesterVpcId) ($($_.RequesterAccountId))"; Accepter = "$($_.AccepterVpcId) ($($_.AccepterAccountId))"; Status = $_.Status }
    })
    $t['Site-to-Site VPNs'] = @($i.VpnConnections | Where-Object { $_ } | ForEach-Object {
        $up = @($_.Tunnels | Where-Object { $_.Status -eq 'UP' }).Count
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Name = $_.Name; VpnId = $_.VpnConnectionId; CustomerGateway = $_.CustomerGatewayId; Target = if ($_.TransitGatewayId) { $_.TransitGatewayId } else { $_.VpnGatewayId }; TunnelsUp = "$up/$(@($_.Tunnels).Count)"; State = $_.State }
    })
    $t['Direct Connect'] = @($i.DirectConnectVifs | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Name = $_.Name; VifId = $_.VifId; Type = $_.VifType; Location = $_.Location; Bandwidth = $_.Bandwidth; BgpAsn = $_.BgpAsn; State = $_.State }
    })
    $t['NAT & Firewalls'] = @(
        @($i.NetworkFirewalls | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Kind = 'Network Firewall'; Name = $_.Name; VpcId = $_.VpcId; Detail = "Policy: $($_.PolicyName)"; State = $_.State } }) +
        @($i.NatGateways | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Kind = 'NAT Gateway'; Name = $_.Name; VpcId = $_.VpcId; Detail = "EIP $($_.PublicIp) ($($_.ConnectivityType))"; State = $_.State } })
    )
    $t['VPC Endpoints'] = @($i.VpcEndpoints | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; VpcId = $_.VpcId; Name = $_.Name; Type = $_.EndpointType; Service = $_.ServiceName; PrivateDns = $_.PrivateDnsEnabled; State = $_.State }
    })
    $t['Load Balancers'] = @($i.LoadBalancers | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Name = $_.Name; Type = $_.Type; Scheme = $_.Scheme; VpcId = $_.VpcId; WAF = $_.WafAssociated; MinTls = $_.MinTlsPolicy; HealthyTargets = $_.HealthyTargets }
    })
    $t['CloudFront'] = @($i.CloudFrontDistributions | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; DistributionId = $_.DistributionId; Domain = $_.DomainName; Origin = $_.OriginName; WAF = $_.WafAssociated; MinTls = $_.MinTlsVersion }
    })
    if (-not $Settings.AsBuilt -or $Settings.AsBuilt.IncludeRouteTables) {
        $t['Route Tables'] = @(foreach ($rt in @($i.RouteTables | Where-Object { $_ })) {
            foreach ($ro in @($rt.Routes | Where-Object { $_ })) {
                [pscustomobject]@{ Account = $rt.AccountName; Region = $rt.Region; VpcId = $rt.VpcId; RouteTable = $rt.Name; Main = $rt.IsMain; Destination = $ro.Destination; Target = $ro.Target; State = $ro.State; Subnets = @($rt.SubnetIds).Count }
            }
        })
    }
    if (-not $Settings.AsBuilt -or $Settings.AsBuilt.IncludeSecurityGroups) {
        $t['Security Group Rules'] = @(foreach ($sg in @($i.SecurityGroups | Where-Object { $_ } | Sort-Object AccountName, GroupName)) {
            foreach ($r in @($sg.InboundRules | Where-Object { $_ })) {
                $ports = if ($r.Protocol -eq '-1') { 'ALL' } elseif ($r.FromPort -eq $r.ToPort) { "$($r.FromPort)" } else { "$($r.FromPort)-$($r.ToPort)" }
                [pscustomobject]@{ Account = $sg.AccountName; Region = $sg.Region; VpcId = $sg.VpcId; SecurityGroup = "$($sg.GroupName) ($($sg.GroupId))"; Protocol = if ($r.Protocol -eq '-1') { 'ALL' } else { $r.Protocol }; Ports = $ports; Source = $r.Source; AttachedENIs = $sg.AttachedEnis }
            }
        })
    }
    $t['EC2 Instances'] = @($i.Ec2Instances | Where-Object { $_ } | Sort-Object AccountName, Name | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Name = $_.Name; InstanceId = $_.InstanceId; Type = $_.InstanceType; State = $_.State; AZ = $_.AvailabilityZone; PrivateIp = $_.PrivateIp; PublicIp = $_.PublicIp; IMDSv2 = ($_.ImdsHttpTokens -eq 'required'); SSM = $_.SsmManaged }
    })
    $t['EBS Volumes'] = @($i.EbsVolumes | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Name = $_.Name; VolumeId = $_.VolumeId; Type = $_.VolumeType; SizeGB = $_.SizeGB; State = $_.State; Encrypted = $_.Encrypted; AttachedTo = $_.AttachedInstanceId }
    })
    $t['EKS & ECS'] = @(
        @($i.EksClusters | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Platform = 'EKS'; Name = $_.Name; VersionOrType = $_.Version; NodesOrTasks = $_.NodeCount; PublicApi = $_.PublicEndpoint; Logging = $_.ControlPlaneLogging } }) +
        @($i.EcsServices | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Platform = 'ECS'; Name = $_.Name; VersionOrType = $_.LaunchType; NodesOrTasks = $_.DesiredCount; PublicApi = $false; Logging = $true } })
    )
    $t['Lambda Functions'] = @($i.LambdaFunctions | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Function = $_.Name; Runtime = $_.Runtime; MemoryMB = $_.MemoryMB; VpcId = $_.VpcId }
    })
    $t['RDS & Aurora'] = @($i.RdsInstances | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Database = $_.DbIdentifier; Engine = "$($_.Engine) $($_.EngineVersion)"; Class = $_.InstanceClass; MultiAZ = $_.MultiAZ; Public = $_.PubliclyAccessible; Encrypted = $_.StorageEncrypted; RetentionDays = $_.BackupRetentionDays; DeletionProt = $_.DeletionProtection }
    })
    $t['S3 Buckets'] = @($i.S3Buckets | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Bucket = $_.Name; BlockPublicAccess = $_.PublicAccessBlocked; PublicAcl = $_.PublicAcl; PublicPolicy = $_.PublicPolicy; Encryption = $_.Encryption; Versioning = $_.Versioning; TlsOnly = $_.TlsOnlyPolicy; Logging = $_.LoggingEnabled }
    })
    $t['IAM Users & Roles'] = @(
        @($i.IamUsers | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Kind = 'User'; Name = $_.UserName; MfaOrExtId = $_.MfaEnabled; Detail = "Console=$($_.ConsoleAccess), Keys=$(@($_.AccessKeys).Count)" } }) +
        @($i.IamRoles | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Kind = 'Role'; Name = $_.RoleName; MfaOrExtId = $_.HasExternalId; Detail = "WildcardAdmin=$($_.HasWildcardAdmin), Trusts=$(Join-AwhList $_.TrustedAccounts)" } })
    )
    $t['Security Posture'] = @($i.SecurityHubStandards | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ Account = $_.AccountName; Region = $_.Region; Standard = $_.StandardName; Enabled = $_.Enabled; ScorePct = $_.ScorePct; Critical = $_.CriticalFindings; High = $_.HighFindings }
    })

    $out = [ordered]@{}
    foreach ($k in $t.Keys) { if (@($t[$k]).Count) { $out[$k] = $t[$k] } }
    $out
}

function ConvertTo-AwhAsBuiltHtml {
    <#
        .SYNOPSIS
            Renders the publication-grade AWS As-Built HTML document: cover, TOC, executive summary,
            Organization Map, Enterprise Network Topology, Security Exposure Map, detailed per-VPC
            AZ/Subnet/Resource architecture diagrams, and full configuration tables.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Inventory, [Parameter(Mandatory)][hashtable]$Settings, [string]$ToolVersion = '1.0.0')
    $h = { param($v) ConvertTo-AwhHtmlText $v }
    $ab = if ($Settings.AsBuilt) { $Settings.AsBuilt } else { @{} }
    $title = if ($ab.Title) { [string]$ab.Title } else { 'AWS As-Built & Architecture Report' }
    $maxChips = if ($ab.MaxChipsPerSubnet) { [int]$ab.MaxChipsPerSubnet } else { 16 }
    $tables = Get-AwhAsBuiltTable -Inventory $Inventory -Settings $Settings
    $topology = Get-AwhTopology -Inventory $Inventory
    $secGraph = Get-AwhSecurityGraph -Inventory $Inventory -Settings $Settings
    $orgGraph = Get-AwhOrgGraph -Inventory $Inventory -Settings $Settings
    $now = Get-Date

    $sections = [System.Collections.Generic.List[object]]::new()
    $addSec = { param($id, $t, $lead, [string[]]$names) $sections.Add([pscustomobject]@{ Id = $id; Title = $t; Lead = $lead; Tables = @($names | Where-Object { $tables.Contains($_) }) }) }
    & $addSec 'summary'  'Executive Summary' 'Scope of this AWS environment and key architecture metrics.' @()
    & $addSec 'org'      'AWS Organization & Accounts' 'Account structure, security service posture, and cross-account trust boundaries.' @('Accounts')
    & $addSec 'topology' 'Enterprise Network Topology' 'Transit Gateways, Hub/Spoke VPCs, VPC Peerings, Site-to-Site VPNs, Direct Connect, CloudFront, and PrivateLink.' @()
    & $addSec 'security-map' 'Security Exposure & Trust Chains' 'Attack-surface flow from Internet through public entry points and Security Group trust chains to private data stores.' @()
    & $addSec 'vpcs'     'Per-VPC Detailed Architecture Diagrams' 'One architecture diagram per VPC: AZs, Public/Private/Firewall/Isolated tiers, IPv4 utilization, Route Tables, and every attached AWS resource.' @()
    & $addSec 'network'  'VPCs, Subnets & Routing' 'CIDR allocations, subnet IP usage, Transit Gateways, peerings, and route tables.' @('VPCs', 'Subnets', 'Transit Gateways', 'TGW Attachments', 'VPC Peerings', 'Route Tables')
    & $addSec 'hybrid'   'Hybrid Connectivity, Edge & Endpoints' 'Site-to-Site VPNs, Direct Connect, NAT Gateways, AWS Network Firewall, Load Balancers, CloudFront, and VPC Endpoints.' @('Site-to-Site VPNs', 'Direct Connect', 'NAT & Firewalls', 'Load Balancers', 'CloudFront', 'VPC Endpoints')
    if ($tables.Contains('Security Group Rules')) { & $addSec 'sg' 'Security Group Rules' 'Inbound Security Group rules across all accounts and regions.' @('Security Group Rules') }
    & $addSec 'compute'  'Compute, Containers & Serverless' 'EC2 instances, EBS volumes, EKS clusters, ECS services, and Lambda functions.' @('EC2 Instances', 'EBS Volumes', 'EKS & ECS', 'Lambda Functions')
    & $addSec 'data'     'Databases & Storage' 'RDS/Aurora instances and S3 buckets.' @('RDS & Aurora', 'S3 Buckets')
    & $addSec 'iam-sec'  'IAM & Security Posture' 'IAM users/roles and AWS Security Hub compliance scores.' @('IAM Users & Roles', 'Security Posture')

    $sb = [Text.StringBuilder]::new()
    $add = { param($s) [void]$sb.Append($s) }
    & $add "<!DOCTYPE html><html lang=""en""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1"">"
    & $add "<title>$(& $h $title) - $($now.ToString('yyyy-MM-dd'))</title><style>$(Get-AwhCss)$(Get-AwhAsBuiltCss)$(Get-AwhTopologyCss)</style></head><body class=""doc"">"
    & $add "<div class=""cover""><div class=""wrap""><div class=""org"">$(& $h $Settings.Report.Organization)</div><h1>$(& $h $title)</h1><div class=""sub"">Amazon Web Services architecture, network/security mapping diagrams and resource inventory</div><dl>"
    & $add "<dt>Date</dt><dd>$($now.ToString('MMMM d, yyyy'))</dd>"
    if ($Inventory.OrganizationId) { & $add "<dt>AWS Organization</dt><dd>$(& $h $Inventory.OrganizationId)</dd>" }
    & $add "<dt>Partition</dt><dd>$(& $h $Inventory.Partition)</dd><dt>Accounts</dt><dd>$(@($Inventory.Accounts).Count)</dd><dt>Regions</dt><dd>$(Join-AwhList $Inventory.Regions)</dd>"
    if ($ab.PreparedBy) { & $add "<dt>Prepared by</dt><dd>$(& $h $ab.PreparedBy)</dd>" }
    if ($ab.DocumentVersion) { & $add "<dt>Document version</dt><dd>$(& $h $ab.DocumentVersion)</dd>" }
    & $add "<dt>Data collected</dt><dd>$(& $h (ConvertTo-AwhDate $Inventory.CollectedAt))</dd></dl></div></div><main><div class=""wrap"">"

    & $add "<div class=""card"" style=""margin-top:24px""><h2>Contents</h2><ol class=""toc"">"
    $n = 0; foreach ($s in $sections) { $n++; & $add "<li><span class=""n"">$n.</span><a href=""#$($s.Id)"">$(& $h $s.Title)</a></li>" }
    & $add "</ol></div>"

    $n = 0
    foreach ($s in $sections) {
        $n++
        & $add "<section class=""ab"" id=""$($s.Id)""><h2><span class=""n"">$n</span>$(& $h $s.Title)</h2><p class=""lead"">$(& $h $s.Lead)</p>"
        switch ($s.Id) {
            'summary' {
                $kpis = Get-AwhEnvironmentKpi -Inventory $Inventory
                & $add "<div class=""card""><div class=""facts"">"
                foreach ($k in $kpis.Keys) { & $add "<div><span>$k</span>$($kpis[$k])</div>" }
                & $add "</div></div>"
            }
            'org' { & $add (New-AwhDiagramBlock -SvgHtml (ConvertTo-AwhOrgGraphSvg -OrgGraph $orgGraph) -Hint 'AWS Organization accounts, security controls, and cross-account trusts') }
            'topology' {
                & $add (Get-AwhTopologyLegend)
                & $add (New-AwhDiagramBlock -SvgHtml (ConvertTo-AwhTopologySvg -Topology $topology -LinkToVpcAnchors) -Hint 'Click any VPC box to jump directly to its detailed AZ/Subnet diagram below')
            }
            'security-map' { & $add (New-AwhDiagramBlock -SvgHtml (ConvertTo-AwhSecurityGraphSvg -Graph $secGraph) -Hint 'Internet exposure and Security Group trust chains') }
            'vpcs' {
                & $add (Get-AwhTopologyLegend)
                foreach ($v in @($Inventory.Vpcs | Where-Object { $_ } | Sort-Object AccountName, Name)) {
                    & $add "<div id=""vpc-$($v.VpcId)"">$(New-AwhDiagramBlock -SvgHtml (ConvertTo-AwhVpcSvg -Vpc $v -Index $topology.Index -MaxChips $maxChips) -Hint "$($v.Name) ($($v.VpcId)) · $($v.AccountName) · $($v.Region)")</div>"
                }
            }
        }
        foreach ($tn in $s.Tables) {
            if ($s.Tables.Count -gt 1) { & $add "<h3 class=""sub"">$(& $h $tn)</h3>" }
            & $add (ConvertTo-AwhHtmlTable -Rows @($tables[$tn]))
        }
        & $add "</section>"
    }

    & $add "</div></main><footer><div class=""wrap"">$(& $h $title) &middot; AWS Health Report v$ToolVersion &middot; $($now.ToString('u')) &middot; Print or save as PDF from your browser for a paginated document.</div></footer>"
    & $add "<script>$(Get-AwhScript)</script></body></html>"
    $sb.ToString()
}

function Export-AwhAsBuiltWorkbook {
    param([Parameter(Mandatory)]$Inventory, [Parameter(Mandatory)][hashtable]$Settings, [Parameter(Mandatory)][string]$Folder)
    $tables = Get-AwhAsBuiltTable -Inventory $Inventory -Settings $Settings
    $useExcel = $Settings.AsBuilt -and $Settings.AsBuilt.Excel -and (Get-Module -ListAvailable -Name ImportExcel)
    if ($useExcel) {
        Import-Module ImportExcel -ErrorAction Stop
        $path = Join-Path $Folder 'AwsAsBuilt.xlsx'
        foreach ($k in $tables.Keys) {
            $sheet = ($k -replace '[\[\]\*\?/\\:]', ''); if ($sheet.Length -gt 31) { $sheet = $sheet.Substring(0, 31) }
            @($tables[$k]) | ForEach-Object {
                $o = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $o[$p.Name] = if ($p.Value -is [array]) { Join-AwhList $p.Value } else { $p.Value } }; [pscustomobject]$o
            } | Export-Excel -Path $path -WorksheetName $sheet -AutoSize -FreezeTopRow -BoldTopRow -AutoFilter -TableStyle Medium2 -TableName ('t' + ($sheet -replace '[^A-Za-z0-9]', ''))
        }
        return $path
    }
    $dir = Join-Path $Folder 'asbuilt-csv'
    $null = New-Item -ItemType Directory -Path $dir -Force
    foreach ($k in $tables.Keys) { @($tables[$k]) | Export-Csv -Path (Join-Path $dir (($k -replace '[^A-Za-z0-9]+', '-') + '.csv')) -NoTypeInformation -Encoding UTF8 }
    $dir
}

function Get-AwhAsBuiltCss {
@'
.doc .tbl{max-height:none;overflow-x:auto;overflow-y:visible}
.cover{background:linear-gradient(135deg,var(--brand),var(--brand2));color:#fff;padding:96px 0 72px;border-bottom:6px solid var(--aws)}
.cover .org{font-size:13px;letter-spacing:.14em;text-transform:uppercase;opacity:.8}
.cover h1{font-size:40px;margin:10px 0 8px;font-weight:600;letter-spacing:-.01em}
.cover .sub{font-size:16px;opacity:.9}
.cover dl{display:grid;grid-template-columns:auto 1fr;gap:6px 24px;margin:36px 0 0;font-size:14px}
.cover dt{opacity:.7}.cover dd{margin:0}
.toc{columns:2;column-gap:32px;padding:0;margin:0;list-style:none}
.toc li{padding:5px 0;border-bottom:1px dashed var(--line);break-inside:avoid}
.toc .n{display:inline-block;min-width:34px;color:var(--muted);font-variant-numeric:tabular-nums}
section.ab{margin-top:28px}
section.ab>h2{font-size:22px;margin:0 0 4px;padding-bottom:8px;border-bottom:2px solid var(--line)}
section.ab>h2 .n{color:var(--muted);margin-right:10px;font-weight:500}
section.ab>p.lead{color:var(--muted);margin:6px 0 14px}
h3.sub{font-size:14px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:22px 0 8px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px 24px;margin:0 0 6px}
.facts div{font-size:14px;font-weight:600}.facts div>span:first-child{display:block;color:var(--muted);font-size:11px;font-weight:500;text-transform:uppercase;letter-spacing:.06em}
@page{size:A4 landscape;margin:10mm}
@media print{.cover{page-break-after:always;padding:120px 0}section.ab{page-break-before:always}.toc{columns:1}
.doc .tbl{overflow:visible;border:0}.doc table{font-size:9.5px}.doc th,.doc td{padding:4px 6px}.doc th{position:static}
.doc tr{break-inside:avoid}.doc thead{display:table-header-group}}
@media (max-width:700px){.toc{columns:1}.cover h1{font-size:30px}}
'@
}

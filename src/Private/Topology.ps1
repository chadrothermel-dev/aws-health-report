<#
    AWS Network Topology & Deep Per-VPC Architecture Mapping Engine.
    - View 1: 4-column Enterprise Network Overview (Edge/On-Prem | Transit & Hubs | Spoke VPCs | External & AWS Services)
    - View 2: Deep Per-VPC Architecture & AZ/Subnet Matrix (Tier classification, AZ pills, IP bars, Route Tables,
              Blackhole warnings, Flow Logs, and 18 color-coded AWS resource chip types)
    Everything is computed deterministically from the normalized inventory; nothing calls AWS here.
#>

$script:AwhKinds = [ordered]@{
    ec2    = @{ Code = 'EC2';  Fill = '#1f6feb'; Label = 'EC2 Instance' }
    alb    = @{ Code = 'ALB';  Fill = '#2e7d32'; Label = 'Application Load Balancer' }
    nlb    = @{ Code = 'NLB';  Fill = '#00838f'; Label = 'Network Load Balancer' }
    gwlb   = @{ Code = 'GWLB'; Fill = '#00695c'; Label = 'Gateway Load Balancer' }
    clb    = @{ Code = 'CLB';  Fill = '#b26a00'; Label = 'Classic Load Balancer (Legacy)' }
    rds    = @{ Code = 'RDS';  Fill = '#ad1457'; Label = 'RDS / Aurora Database' }
    eks    = @{ Code = 'EKS';  Fill = '#3949ab'; Label = 'EKS Kubernetes Cluster' }
    ecs    = @{ Code = 'ECS';  Fill = '#5c6bc0'; Label = 'ECS Service' }
    lambda = @{ Code = 'LMB';  Fill = '#ef6c00'; Label = 'Lambda (VPC)' }
    nat    = @{ Code = 'NAT';  Fill = '#0097a7'; Label = 'NAT Gateway' }
    nfw    = @{ Code = 'NFW';  Fill = '#c62828'; Label = 'AWS Network Firewall' }
    tgw    = @{ Code = 'TGW';  Fill = '#0b2545'; Label = 'Transit Gateway' }
    vpce   = @{ Code = 'VPCE'; Fill = '#7b3fe4'; Label = 'VPC Endpoint (PrivateLink)' }
    efs    = @{ Code = 'EFS';  Fill = '#2e7d32'; Label = 'EFS Mount Target' }
    cache  = @{ Code = 'MEM';  Fill = '#d81b60'; Label = 'ElastiCache Cluster' }
    r53    = @{ Code = 'R53';  Fill = '#6a1b9a'; Label = 'Route 53 Resolver' }
    vpn    = @{ Code = 'VPN';  Fill = '#e65100'; Label = 'Site-to-Site VPN' }
    dx     = @{ Code = 'DX';   Fill = '#6a1b9a'; Label = 'Direct Connect' }
    cf     = @{ Code = 'CF';   Fill = '#0277bd'; Label = 'CloudFront Edge' }
    s3     = @{ Code = 'S3';   Fill = '#388e3c'; Label = 'S3 Bucket' }
    eni    = @{ Code = 'ENI';  Fill = '#607d8b'; Label = 'Network Interface' }
    other  = @{ Code = 'AWS';  Fill = '#78909c'; Label = 'Other Resource' }
}

function ConvertTo-AwhSvgText {
    param([string]$Text, [int]$Max = 44)
    if ($null -eq $Text) { return '' }
    if ($Text.Length -gt $Max) { $Text = $Text.Substring(0, $Max - 1) + '…' }
    [System.Net.WebUtility]::HtmlEncode($Text)
}

function New-AwhTopologyIndex {
    param([Parameter(Mandatory)]$Inventory)
    $ix = [ordered]@{
        VpcById       = @{}
        SubnetsByVpc  = @{}
        RtBySubnet    = @{}
        MainRtByVpc   = @{}
        IgwByVpc      = @{}
        NatsByVpc     = @{}
        NatsBySubnet  = @{}
        NfwByVpc      = @{}
        NfwBySubnet   = @{}
        TgwById       = @{}
        TgwAttByVpc   = @{}
        CgwById       = @{}
        VpceByVpc     = @{}
        VpceBySubnet  = @{}
        Ec2BySubnet   = @{}
        LbBySubnet    = @{}
        LbByVpc       = @{}
        RdsBySubnet   = @{}
        RdsByVpc      = @{}
        EksBySubnet   = @{}
        EksByVpc      = @{}
        EcsBySubnet   = @{}
        LmbBySubnet   = @{}
        EfsBySubnet   = @{}
        CacheBySubnet = @{}
        R53BySubnet   = @{}
        R53ZonesByVpc = @{}
        SgByVpc       = @{}
        SgById        = @{}
        EniBySubnet   = @{}
        NaclBySubnet  = @{}
        Overlaps      = @{}
    }
    $addList = {
        param($dict, $k, $val)
        if (-not $k) { return }
        if (-not $dict.ContainsKey($k)) { $dict[$k] = [System.Collections.Generic.List[object]]::new() }
        $dict[$k].Add($val)
    }

    foreach ($v in @($Inventory.Vpcs)) { if ($v -and $v.VpcId) { $ix.VpcById[$v.VpcId] = $v } }
    foreach ($s in @($Inventory.Subnets)) { if ($s -and $s.VpcId) { & $addList $ix.SubnetsByVpc $s.VpcId $s } }
    foreach ($rt in @($Inventory.RouteTables)) {
        if (-not $rt) { continue }
        if ($rt.IsMain -and $rt.VpcId) { $ix.MainRtByVpc[$rt.VpcId] = $rt }
        foreach ($sid in @($rt.SubnetIds)) { if ($sid) { $ix.RtBySubnet[$sid] = $rt } }
    }
    foreach ($g in @($Inventory.InternetGateways)) { if ($g -and $g.VpcId) { $ix.IgwByVpc[$g.VpcId] = $g } }
    foreach ($n in @($Inventory.NatGateways)) {
        if (-not $n) { continue }
        & $addList $ix.NatsByVpc $n.VpcId $n
        & $addList $ix.NatsBySubnet $n.SubnetId $n
    }
    foreach ($fw in @($Inventory.NetworkFirewalls)) {
        if (-not $fw) { continue }
        & $addList $ix.NfwByVpc $fw.VpcId $fw
        foreach ($sid in @($fw.SubnetIds)) { & $addList $ix.NfwBySubnet $sid $fw }
    }
    foreach ($t in @($Inventory.TransitGateways)) { if ($t -and $t.TransitGatewayId) { $ix.TgwById[$t.TransitGatewayId] = $t } }
    foreach ($a in @($Inventory.TgwAttachments)) { if ($a -and $a.ResourceType -eq 'vpc') { & $addList $ix.TgwAttByVpc $a.ResourceId $a } }
    foreach ($c in @($Inventory.CustomerGateways)) { if ($c -and $c.CustomerGatewayId) { $ix.CgwById[$c.CustomerGatewayId] = $c } }
    foreach ($ve in @($Inventory.VpcEndpoints)) {
        if (-not $ve) { continue }
        & $addList $ix.VpceByVpc $ve.VpcId $ve
        foreach ($sid in @($ve.SubnetIds)) { & $addList $ix.VpceBySubnet $sid $ve }
    }
    foreach ($e in @($Inventory.Ec2Instances)) { if ($e -and $e.SubnetId) { & $addList $ix.Ec2BySubnet $e.SubnetId $e } }
    foreach ($lb in @($Inventory.LoadBalancers)) {
        if (-not $lb) { continue }
        & $addList $ix.LbByVpc $lb.VpcId $lb
        foreach ($sid in @($lb.SubnetIds)) { & $addList $ix.LbBySubnet $sid $lb }
    }
    foreach ($db in @($Inventory.RdsInstances)) {
        if (-not $db) { continue }
        & $addList $ix.RdsByVpc $db.VpcId $db
        foreach ($sid in @($db.SubnetIds)) { & $addList $ix.RdsBySubnet $sid $db }
    }
    foreach ($k in @($Inventory.EksClusters)) {
        if (-not $k) { continue }
        & $addList $ix.EksByVpc $k.VpcId $k
        foreach ($sid in @($k.SubnetIds)) { & $addList $ix.EksBySubnet $sid $k }
    }
    foreach ($cs in @($Inventory.EcsServices)) { if ($cs) { foreach ($sid in @($cs.SubnetIds)) { & $addList $ix.EcsBySubnet $sid $cs } } }
    foreach ($fn in @($Inventory.LambdaFunctions)) { if ($fn) { foreach ($sid in @($fn.SubnetIds)) { & $addList $ix.LmbBySubnet $sid $fn } } }
    foreach ($ef in @($Inventory.EfsFileSystems)) { if ($ef) { foreach ($sid in @($ef.MountSubnetIds)) { & $addList $ix.EfsBySubnet $sid $ef } } }
    foreach ($cc in @($Inventory.ElastiCacheClusters)) { if ($cc) { foreach ($sid in @($cc.SubnetIds)) { & $addList $ix.CacheBySubnet $sid $cc } } }
    foreach ($r5 in @($Inventory.Route53Resolvers)) { if ($r5) { foreach ($sid in @($r5.SubnetIds)) { & $addList $ix.R53BySubnet $sid $r5 } } }
    foreach ($z in @($Inventory.Route53Zones)) { if ($z -and $z.IsPrivate) { foreach ($vid in @($z.VpcIds)) { & $addList $ix.R53ZonesByVpc $vid $z } } }
    foreach ($sg in @($Inventory.SecurityGroups)) {
        if (-not $sg) { continue }
        $ix.SgById[$sg.GroupId] = $sg
        & $addList $ix.SgByVpc $sg.VpcId $sg
    }
    foreach ($ni in @($Inventory.NetworkInterfaces)) { if ($ni -and $ni.SubnetId -and $ni.Status -eq 'available') { & $addList $ix.EniBySubnet $ni.SubnetId $ni } }
    foreach ($na in @($Inventory.NetworkAcls)) { if ($na) { foreach ($sid in @($na.SubnetIds)) { $ix.NaclBySubnet[$sid] = $na } } }

    # Detect CIDR overlaps across VPCs
    $vlist = @($Inventory.Vpcs | Where-Object { $_ })
    for ($i = 0; $i -lt $vlist.Count; $i++) {
        for ($j = $i + 1; $j -lt $vlist.Count; $j++) {
            foreach ($a in @($vlist[$i].Cidrs)) {
                foreach ($b in @($vlist[$j].Cidrs)) {
                    if (Test-AwhCidrOverlap $a $b) {
                        $ix.Overlaps[$vlist[$i].VpcId] = $true
                        $ix.Overlaps[$vlist[$j].VpcId] = $true
                    }
                }
            }
        }
    }
    $ix
}

function Get-AwhSubnetTier {
    param($Subnet, $RouteTable, $Index)
    if ($Index.NfwBySubnet.ContainsKey($Subnet.SubnetId)) { return 'FIREWALL' }
    if ($RouteTable) {
        $def = @($RouteTable.Routes | Where-Object { $_.Destination -in '0.0.0.0/0', '::/0' } | Select-Object -First 1)
        if ($def) {
            if ($def.Target -like 'igw-*') { return 'PUBLIC' }
            if ($def.Target -like 'nat-*') { return 'PRIVATE-NAT' }
            if ($def.Target -like 'tgw-*') { return 'PRIVATE-TGW' }
            if ($def.Target -like 'vpce-*') { return 'PRIVATE-FW' }
        }
    }
    if ($Subnet.MapPublicIp) { return 'PUBLIC' }
    'ISOLATED'
}

function Get-AwhSubnetMembers {
    param([Parameter(Mandatory)]$Subnet, [Parameter(Mandatory)]$Index)
    $chips = [System.Collections.Generic.List[object]]::new()
    $sid = $Subnet.SubnetId
    $get = { param($d) if ($d.ContainsKey($sid)) { @($d[$sid] | Where-Object { $_ }) } else { @() } }

    foreach ($fw in (& $get $Index.NfwBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'nfw'; Name = $fw.Name; Detail = "NFW $($fw.PolicyName)"; Alert = $false })
    }
    foreach ($n in (& $get $Index.NatsBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'nat'; Name = $n.Name; Detail = if ($n.PublicIp) { "EIP $($n.PublicIp)" } else { $n.ConnectivityType }; Alert = ($n.State -ne 'available') })
    }
    foreach ($lb in (& $get $Index.LbBySubnet)) {
        $k = switch ($lb.Type) { 'application' { 'alb' } 'network' { 'nlb' } 'gateway' { 'gwlb' } default { 'clb' } }
        $waf = if ($lb.WafAssociated) { 'WAF' } elseif ($lb.Scheme -eq 'internet-facing' -and $lb.Type -eq 'application') { 'NO WAF' } else { '' }
        $chips.Add([pscustomobject]@{ Kind = $k; Name = $lb.Name; Detail = (@($lb.Scheme, $waf) | Where-Object { $_ }) -join ' · '; Alert = ($lb.Scheme -eq 'internet-facing' -and -not $lb.WafAssociated -and $lb.Type -eq 'application') })
    }
    foreach ($e in (& $get $Index.Ec2BySubnet)) {
        $warn = [bool]$e.PublicIp -or ($e.ImdsHttpTokens -ne 'required')
        $det = "$($e.InstanceType) · $($e.PrivateIp)" + $(if ($e.PublicIp) { " [PUB]" }) + $(if ($e.ImdsHttpTokens -ne 'required') { " [IMDSv1]" })
        $chips.Add([pscustomobject]@{ Kind = 'ec2'; Name = $e.Name; Detail = $det; Alert = $warn })
    }
    foreach ($db in (& $get $Index.RdsBySubnet)) {
        $det = "$($db.Engine) $($db.EngineVersion)" + $(if ($db.MultiAZ) { ' · Multi-AZ' } else { ' · 1-AZ' }) + $(if ($db.PubliclyAccessible) { ' [PUB]' })
        $chips.Add([pscustomobject]@{ Kind = 'rds'; Name = $db.DbIdentifier; Detail = $det; Alert = [bool]$db.PubliclyAccessible })
    }
    foreach ($k in (& $get $Index.EksBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'eks'; Name = $k.Name; Detail = "K8s $($k.Version) · $($k.NodeCount) nodes"; Alert = [bool]($k.PublicEndpoint -and (@($k.PublicAccessCidrs) -contains '0.0.0.0/0')) })
    }
    foreach ($cs in (& $get $Index.EcsBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'ecs'; Name = $cs.Name; Detail = "$($cs.LaunchType) · $($cs.DesiredCount) tasks"; Alert = $false })
    }
    foreach ($fn in (& $get $Index.LmbBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'lambda'; Name = $fn.Name; Detail = $fn.Runtime; Alert = $false })
    }
    foreach ($ve in (& $get $Index.VpceBySubnet)) {
        $svc = ($ve.ServiceName -split '\.')[-1]
        $chips.Add([pscustomobject]@{ Kind = 'vpce'; Name = $ve.Name; Detail = "-> $svc ($($ve.EndpointType))"; Alert = ($ve.State -ne 'available') })
    }
    foreach ($cc in (& $get $Index.CacheBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'cache'; Name = $cc.Name; Detail = "$($cc.Engine) $($cc.EngineVersion)"; Alert = (-not $cc.TransitEncrypted) })
    }
    foreach ($ef in (& $get $Index.EfsBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'efs'; Name = $ef.Name; Detail = if ($ef.Encrypted) { 'Encrypted EFS' } else { 'UNENCRYPTED EFS' }; Alert = (-not $ef.Encrypted) })
    }
    foreach ($r5 in (& $get $Index.R53BySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'r53'; Name = $r5.Name; Detail = "$($r5.Direction) Resolver"; Alert = $false })
    }
    foreach ($ni in (& $get $Index.EniBySubnet)) {
        $chips.Add([pscustomobject]@{ Kind = 'eni'; Name = $ni.EniId; Detail = "Detached $($ni.PrivateIp)"; Alert = $false })
    }
    , $chips.ToArray()
}

function Get-AwhTopology {
    <#
        .SYNOPSIS
            Builds the 4-column enterprise AWS network topology graph:
            Col 0: On-Premises / Direct Connect / CloudFront Edge
            Col 1: Transit Gateways & Hub/Inspection VPCs
            Col 2: Spoke & Workload VPCs
            Col 3: External Partner VPCs & AWS PrivateLink / Gateway Services
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Inventory)
    Set-StrictMode -Off
    $ix = New-AwhTopologyIndex -Inventory $Inventory
    $nodes = [ordered]@{}
    $edges = [System.Collections.Generic.List[object]]::new()

    # 1. Transit Gateways (Column 1 - Hub)
    foreach ($t in @($Inventory.TransitGateways)) {
        if (-not $t) { continue }
        $attCnt = @($Inventory.TgwAttachments | Where-Object { $_.TransitGatewayId -eq $t.TransitGatewayId }).Count
        $nodes[$t.TransitGatewayId] = [pscustomobject]@{
            Key = $t.TransitGatewayId; Kind = 'tgw'; Role = 'hub'; Name = $t.Name
            Lines = @("ASN $($t.Asn) | $attCnt attachment(s)", "$($t.AccountName) | $($t.Region)")
            Badges = @('tgw'); Alert = ($t.State -ne 'available'); AnchorId = ''
        }
    }

    # 2. VPCs (classified as hub, spoke, or isolated)
    $peerCount = @{}
    foreach ($p in @($Inventory.VpcPeerings)) {
        if (-not $p) { continue }
        if ($p.RequesterVpcId) { $peerCount[$p.RequesterVpcId] = 1 + [int]$peerCount[$p.RequesterVpcId] }
        if ($p.AccepterVpcId) { $peerCount[$p.AccepterVpcId] = 1 + [int]$peerCount[$p.AccepterVpcId] }
    }
    foreach ($v in @($Inventory.Vpcs)) {
        if (-not $v) { continue }
        $subs = @($ix.SubnetsByVpc[$v.VpcId])
        $azs = @($subs | ForEach-Object { $_.AvailabilityZone } | Where-Object { $_ } | Select-Object -Unique).Count
        $badges = [System.Collections.Generic.List[string]]::new()
        if ($ix.NfwByVpc.ContainsKey($v.VpcId)) { $badges.Add('nfw') }
        if ($ix.NatsByVpc.ContainsKey($v.VpcId)) { $badges.Add('nat') }
        if ($ix.LbByVpc.ContainsKey($v.VpcId)) { $badges.Add('alb') }
        if ($ix.EksByVpc.ContainsKey($v.VpcId)) { $badges.Add('eks') }
        if ($ix.RdsByVpc.ContainsKey($v.VpcId)) { $badges.Add('rds') }
        if ($ix.VpceByVpc.ContainsKey($v.VpcId)) { $badges.Add('vpce') }
        $flTxt = if ($v.FlowLogsEnabled) { 'FL:ON' } else { 'NO-FL' }
        $ovTxt = if ($ix.Overlaps[$v.VpcId]) { ' | CIDR OVERLAP' } else { '' }
        $nodes[$v.VpcId] = [pscustomobject]@{
            Key = $v.VpcId; Kind = 'vpc'; Role = ''; Name = $v.Name
            Lines = @("$(@($v.Cidrs) -join ', ') ($($subs.Count) sub / ${azs}AZ)", "$($v.AccountName) | $($v.Region) | $flTxt$ovTxt")
            Badges = @($badges | Select-Object -First 4); Alert = (-not $v.FlowLogsEnabled -or [bool]$ix.Overlaps[$v.VpcId])
            HasNfw = $ix.NfwByVpc.ContainsKey($v.VpcId); PeerCount = [int]$peerCount[$v.VpcId]
            IsDefault = [bool]$v.IsDefault; AnchorId = "vpc-$($v.VpcId)"
        }
    }

    # 3. TGW Attachments (VPC, VPN, DX, Peering)
    foreach ($a in @($Inventory.TgwAttachments)) {
        if (-not $a -or -not $nodes.Contains($a.TransitGatewayId)) { continue }
        if ($a.ResourceType -eq 'vpc') {
            if (-not $nodes.Contains($a.ResourceId)) {
                $nodes[$a.ResourceId] = [pscustomobject]@{ Key = $a.ResourceId; Kind = 'external'; Role = 'external'; Name = $a.Name; Lines = @("External VPC ($($a.ResourceId))", "Account $($a.ResourceOwnerId)"); Badges = @(); Alert = $false; AnchorId = '' }
            }
            $edges.Add([pscustomobject]@{ From = $a.TransitGatewayId; To = $a.ResourceId; Kind = 'tgw'; State = $a.State; Label = if ($a.RouteTableId) { "TGW ($($a.RouteTableId))" } else { 'TGW attach' } })
        }
    }

    # 4. Cross-Region TGW Peerings
    foreach ($tp in @($Inventory.TgwPeerings)) {
        if (-not $tp) { continue }
        if ($nodes.Contains($tp.RequesterTgwId) -and $nodes.Contains($tp.AccepterTgwId)) {
            $edges.Add([pscustomobject]@{ From = $tp.RequesterTgwId; To = $tp.AccepterTgwId; Kind = 'tgw-peer'; State = $tp.State; Label = 'TGW inter-region peer' })
        }
    }

    # 5. VPC Peerings
    $seenPeers = @{}
    foreach ($p in @($Inventory.VpcPeerings)) {
        if (-not $p -or -not $p.RequesterVpcId -or -not $p.AccepterVpcId) { continue }
        $pk = (@($p.RequesterVpcId, $p.AccepterVpcId) | Sort-Object) -join '|'
        if ($seenPeers[$pk]) { continue }; $seenPeers[$pk] = $true
        foreach ($side in @(@{ Id = $p.RequesterVpcId; Acct = $p.RequesterAccountId; Reg = $p.RequesterRegion }, @{ Id = $p.AccepterVpcId; Acct = $p.AccepterAccountId; Reg = $p.AccepterRegion })) {
            if (-not $nodes.Contains($side.Id)) {
                $nodes[$side.Id] = [pscustomobject]@{ Key = $side.Id; Kind = 'external'; Role = 'external'; Name = "External $($side.Id)"; Lines = @("Outside report scope", "Acct $($side.Acct) | $($side.Reg)"); Badges = @(); Alert = $false; AnchorId = '' }
            }
        }
        $edges.Add([pscustomobject]@{ From = $p.RequesterVpcId; To = $p.AccepterVpcId; Kind = 'peering'; State = $p.Status; Label = "VPC peer ($($p.Name))" })
    }

    # 6. Site-to-Site VPN Connections & Customer Gateways (Column 0 -> Hub/VPC)
    foreach ($vpn in @($Inventory.VpnConnections)) {
        if (-not $vpn) { continue }
        $target = if ($vpn.TransitGatewayId -and $nodes.Contains($vpn.TransitGatewayId)) { $vpn.TransitGatewayId } elseif ($vpn.VpcId -and $nodes.Contains($vpn.VpcId)) { $vpn.VpcId } else { '' }
        if (-not $target) { continue }
        $cgw = $ix.CgwById[$vpn.CustomerGatewayId]
        $cgwKey = if ($cgw) { $cgw.CustomerGatewayId } else { "cgw-$($vpn.VpnConnectionId)" }
        if (-not $nodes.Contains($cgwKey)) {
            $lines = if ($cgw) { @("Peer $($cgw.IpAddress) | BGP ASN $($cgw.BgpAsn)", "Customer Gateway ($($cgw.Region))") } else { @('On-premises site', '') }
            $nodes[$cgwKey] = [pscustomobject]@{ Key = $cgwKey; Kind = 'onprem'; Role = 'edge'; Name = if ($cgw) { $cgw.Name } else { $vpn.Name }; Lines = $lines; Badges = @('vpn'); Alert = $false; AnchorId = '' }
        }
        $tunnels = @($vpn.Tunnels)
        $up = @($tunnels | Where-Object { $_.Status -eq 'UP' }).Count
        $st = if ($tunnels.Count -eq 0) { $vpn.State } elseif ($up -eq $tunnels.Count) { 'available' } elseif ($up -gt 0) { 'degraded' } else { 'down' }
        $lbl = if ($tunnels.Count) { "S2S VPN ($up/$($tunnels.Count) UP)" } else { 'S2S VPN' }
        $edges.Add([pscustomobject]@{ From = $cgwKey; To = $target; Kind = 'vpn'; State = $st; Label = $lbl })
    }

    # 7. Direct Connect Circuits / VIFs (Column 0 -> TGW/VPC)
    foreach ($dx in @($Inventory.DirectConnectVifs)) {
        if (-not $dx) { continue }
        $target = if ($dx.TransitGatewayId -and $nodes.Contains($dx.TransitGatewayId)) { $dx.TransitGatewayId } elseif ($dx.VpcId -and $nodes.Contains($dx.VpcId)) { $dx.VpcId } else { '' }
        if (-not $target) { continue }
        if (-not $nodes.Contains($dx.VifId)) {
            $nodes[$dx.VifId] = [pscustomobject]@{ Key = $dx.VifId; Kind = 'dx'; Role = 'edge'; Name = $dx.Name; Lines = @("$($dx.Location) | $($dx.Bandwidth)", "$($dx.VifType) VIF | BGP ASN $($dx.BgpAsn)"); Badges = @('dx'); Alert = ($dx.State -notin 'available', 'up'); AnchorId = '' }
        }
        $edges.Add([pscustomobject]@{ From = $dx.VifId; To = $target; Kind = 'dx'; State = $dx.State; Label = "DX $($dx.Bandwidth) ($($dx.VifType))" })
    }

    # 8. CloudFront Distributions -> ALB/VPC (Column 0 -> Spoke/Hub)
    foreach ($cf in @($Inventory.CloudFrontDistributions)) {
        if (-not $cf -or -not $cf.OriginVpcId -or -not $nodes.Contains($cf.OriginVpcId)) { continue }
        $cfKey = "cf-$($cf.DistributionId)"
        if (-not $nodes.Contains($cfKey)) {
            $waf = if ($cf.WafAssociated) { 'WAF ON' } else { 'NO WAF' }
            $nodes[$cfKey] = [pscustomobject]@{ Key = $cfKey; Kind = 'cf'; Role = 'edge'; Name = $cf.DomainName; Lines = @("CloudFront $($cf.DistributionId)", "$waf | $($cf.MinTlsVersion)"); Badges = @('cf'); Alert = (-not $cf.WafAssociated); AnchorId = '' }
        }
        $edges.Add([pscustomobject]@{ From = $cfKey; To = $cf.OriginVpcId; Kind = 'cf'; State = 'available'; Label = "HTTPS -> $($cf.OriginName)" })
    }

    # 9. AWS Managed Services reached via VPC Endpoints (Column 3)
    $svcByVpc = @{}
    foreach ($ve in @($Inventory.VpcEndpoints)) {
        if (-not $ve -or -not $nodes.Contains($ve.VpcId)) { continue }
        $shortSvc = ($ve.ServiceName -split '\.')[-1].ToUpperInvariant()
        $svcKey = "awssvc-$shortSvc"
        if (-not $nodes.Contains($svcKey)) {
            $nodes[$svcKey] = [pscustomobject]@{ Key = $svcKey; Kind = 'awssvc'; Role = 'external'; Name = "AWS $shortSvc"; Lines = @("$($ve.EndpointType) Endpoint Target", 'AWS Managed Service'); Badges = @('vpce'); Alert = $false; AnchorId = '' }
        }
        $ek = "$($ve.VpcId)|$svcKey"
        if (-not $svcByVpc[$ek]) {
            $svcByVpc[$ek] = $true
            $edges.Add([pscustomobject]@{ From = $ve.VpcId; To = $svcKey; Kind = 'vpce'; State = $ve.State; Label = $ve.EndpointType })
        }
    }

    # Assign roles for VPCs: hub (has NFW, or >=3 peerings, or VPN/DX direct without TGW), spoke (connected), isolated
    foreach ($n in $nodes.Values) {
        if ($n.Kind -ne 'vpc') { continue }
        $hasDirectEdge = [bool](@($edges | Where-Object { ($_.From -eq $n.Key -or $_.To -eq $n.Key) -and $_.Kind -in 'vpn', 'dx' }).Count)
        $hasAnyLink = [bool](@($edges | Where-Object { ($_.From -eq $n.Key -or $_.To -eq $n.Key) -and $_.Kind -ne 'vpce' }).Count)
        if ($n.HasNfw -or $n.PeerCount -ge 3 -or $hasDirectEdge) { $n.Role = 'hub' }
        elseif ($hasAnyLink) { $n.Role = 'spoke' }
        else { $n.Role = 'isolated' }
    }

    [pscustomobject]@{ Nodes = @($nodes.Values); Edges = @($edges); Index = $ix }
}

function Get-AwhTopologyLayout {
    param([Parameter(Mandatory)]$Topology)
    $boxW = 264; $boxH = 88; $gapY = 22
    $colX = @(24, 372, 720, 1068)
    $edges = @($Topology.Edges)
    $neighbours = { param($key) @($edges | ForEach-Object { if ($_.From -eq $key) { $_.To } elseif ($_.To -eq $key) { $_.From } }) }

    $edgesNodes = @($Topology.Nodes | Where-Object { $_.Role -eq 'edge' })
    $hubs       = @($Topology.Nodes | Where-Object { $_.Role -eq 'hub' } | Sort-Object Kind, Name)
    $spokes     = @($Topology.Nodes | Where-Object { $_.Role -eq 'spoke' })
    $externals  = @($Topology.Nodes | Where-Object { $_.Role -eq 'external' } | Sort-Object Kind, Name)
    $isolated   = @($Topology.Nodes | Where-Object { $_.Role -eq 'isolated' } | Sort-Object Name)

    $pos = @{}
    # Place spokes grouped by first hub
    $sy = 34; $placed = @{}
    $orderedSpokes = foreach ($h in $hubs) {
        foreach ($s in ($spokes | Where-Object { (& $neighbours $_.Key) -contains $h.Key } | Sort-Object Name)) {
            if (-not $placed[$s.Key]) { $placed[$s.Key] = $h.Key; $s }
        }
    }
    $orderedSpokes = @($orderedSpokes) + @($spokes | Where-Object { -not $placed[$_.Key] } | Sort-Object Name)
    foreach ($s in $orderedSpokes) { $pos[$s.Key] = @{ X = $colX[2]; Y = $sy }; $sy += $boxH + $gapY }

    # Place hubs centered near their spokes
    $hy = 34
    foreach ($h in $hubs) {
        $mine = @($orderedSpokes | Where-Object { $placed[$_.Key] -eq $h.Key })
        $target = if ($mine.Count) { [int](($pos[$mine[0].Key].Y + $pos[$mine[-1].Key].Y) / 2) } else { $hy }
        $hy = [math]::Max($hy, $target)
        $pos[$h.Key] = @{ X = $colX[1]; Y = $hy }; $hy += $boxH + $gapY + 26
    }

    # Place edge/on-prem nodes near their target hub/spoke
    $ey = 34
    foreach ($o in ($edgesNodes | Sort-Object { $tk = (& $neighbours $_.Key | Select-Object -First 1); if ($pos[$tk]) { $pos[$tk].Y } else { 99999 } }, Name)) {
        $tk = & $neighbours $o.Key | Select-Object -First 1
        $target = if ($pos[$tk]) { $pos[$tk].Y } else { $ey }
        $ey = [math]::Max($ey, $target)
        $pos[$o.Key] = @{ X = $colX[0]; Y = $ey }; $ey += $boxH + $gapY
    }

    # Place external / AWS service nodes in Col 3
    $xy = 34
    foreach ($ex in $externals) {
        $pos[$ex.Key] = @{ X = $colX[3]; Y = $xy }; $xy += $boxH + $gapY
    }

    $bottom = [math]::Max([math]::Max($sy, $hy), [math]::Max($ey, $xy)) + 26
    $isoTop = $bottom + 36
    $i = 0
    foreach ($n in $isolated) {
        $pos[$n.Key] = @{ X = $colX[$i % 4]; Y = $isoTop + [int][math]::Floor($i / 4) * ($boxH + $gapY) }
        $i++
    }
    $height = if ($isolated.Count) { $isoTop + [math]::Ceiling($isolated.Count / 4) * ($boxH + $gapY) + 14 } else { $bottom }
    $hasCol3 = ($externals.Count -gt 0 -or $isolated.Count -ge 4)
    $width = if ($hasCol3) { $colX[3] + $boxW + 40 } else { $colX[2] + $boxW + 100 }

    $boxes = foreach ($n in $Topology.Nodes) { if ($pos[$n.Key]) { [pscustomobject]@{ Node = $n; X = $pos[$n.Key].X; Y = $pos[$n.Key].Y; W = $boxW; H = $boxH } } }

    # Route edges with distributed anchor points
    $routes = foreach ($e in $edges) {
        $a = $pos[$e.From]; $b = $pos[$e.To]
        if (-not $a -or -not $b) { continue }
        $from = $e.From; $to = $e.To
        if ($a.X -gt $b.X) { $t = $a; $a = $b; $b = $t; $from = $e.To; $to = $e.From }
        if ($a.X -ne $b.X) { $sideA = 'R'; $sideB = 'L' }
        elseif ($a.X -eq $colX[2]) { $sideA = 'R'; $sideB = 'R' }
        else { $sideA = 'L'; $sideB = 'L' }
        [pscustomobject]@{ Edge = $e; A = $a; B = $b; FromKey = $from; ToKey = $to; SideA = $sideA; SideB = $sideB }
    }
    $anchors = @{}
    foreach ($r in $routes) {
        foreach ($end in @(@{ K = $r.FromKey; S = $r.SideA; O = $r.B }, @{ K = $r.ToKey; S = $r.SideB; O = $r.A })) {
            $slot = "$($end.K)|$($end.S)"
            if (-not $anchors[$slot]) { $anchors[$slot] = [System.Collections.Generic.List[object]]::new() }
            $anchors[$slot].Add([pscustomobject]@{ Route = $r; OtherY = $end.O.Y; IsA = ($end.K -eq $r.FromKey) })
        }
    }
    $anchorY = @{}
    foreach ($slot in $anchors.Keys) {
        $list = @($anchors[$slot] | Sort-Object OtherY)
        $idx = 0
        foreach ($item in $list) {
            $idx++
            $box = if ($item.IsA) { $item.Route.A } else { $item.Route.B }
            $anchorY["$([System.Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($item.Route))|$($item.IsA)"] = $box.Y + [int]($boxH * $idx / ($list.Count + 1))
        }
    }
    $bez = { param($p0, $p1, $p2, $p3, $t) $u = 1 - $t; $u*$u*$u*$p0 + 3*$u*$u*$t*$p1 + 3*$u*$t*$t*$p2 + $t*$t*$t*$p3 }
    $links = foreach ($r in $routes) {
        $id = [System.Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($r)
        $y1 = $anchorY["$id|True"]; $y2 = $anchorY["$id|False"]
        $x1 = if ($r.SideA -eq 'R') { $r.A.X + $boxW } else { $r.A.X }
        $x2 = if ($r.SideB -eq 'R') { $r.B.X + $boxW } else { $r.B.X }
        if ($r.SideA -ne $r.SideB) { $c1 = $x1 + ($x2 - $x1) / 2; $c2 = $x2 - ($x2 - $x1) / 2 }
        else {
            $bulge = (46 + [math]::Abs($y2 - $y1) / 6) * $(if ($r.SideA -eq 'R') { 1 } else { -1 })
            $c1 = $x1 + $bulge; $c2 = $x2 + $bulge
        }
        $path = "M $x1 $y1 C $c1 $y1, $c2 $y2, $x2 $y2"
        $lx = & $bez $x1 $c1 $c2 $x2 0.5; $ly = (& $bez $y1 $y1 $y2 $y2 0.5) - 5
        [pscustomobject]@{ Edge = $r.Edge; Path = $path; LabelX = [int]$lx; LabelY = [int]$ly; Anchor = 'middle' }
    }
    [pscustomobject]@{ Boxes = @($boxes); Links = @($links); Width = [int]$width; Height = [int]$height; HasCol3 = $hasCol3; IsolatedTop = $(if ($isolated.Count) { $isoTop } else { 0 }) }
}

function Get-AwhEdgeStyle {
    param($Edge)
    $st = [string]$Edge.State
    $s = switch ($Edge.Kind) {
        'tgw'      { @{ Color = '#1f6feb'; Dash = '';    Width = 2.2 } }
        'tgw-peer' { @{ Color = '#3949ab'; Dash = '';    Width = 3.0 } }
        'peering'  { @{ Color = '#2e7d32'; Dash = '';    Width = 2.0 } }
        'vpn'      { @{ Color = '#e65100'; Dash = '7 4'; Width = 2.2 } }
        'dx'       { @{ Color = '#6a1b9a'; Dash = '';    Width = 3.5 } }
        'cf'       { @{ Color = '#0277bd'; Dash = '5 3'; Width = 2.0 } }
        'vpce'     { @{ Color = '#7b3fe4'; Dash = '3 3'; Width = 1.4 } }
        default    { @{ Color = '#5b6578'; Dash = '';    Width = 1.8 } }
    }
    if ($st -eq 'degraded') { $s.Color = '#d97706'; $s.Dash = '6 3'; $s.Width = 2.6 }
    elseif ($st -and $st -notin 'available', 'active', 'up', 'Connected') { $s.Color = '#c62828'; $s.Dash = '3 4'; $s.Width = 2.6 }
    $s
}

function ConvertTo-AwhTopologySvg {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Topology, [switch]$LinkToVpcAnchors)
    $L = Get-AwhTopologyLayout -Topology $Topology
    $sb = [Text.StringBuilder]::new()
    $add = { param($s) [void]$sb.Append($s) }
    & $add "<svg class=""topo"" xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 $($L.Width) $($L.Height)"" width=""$($L.Width)"" role=""img"" aria-label=""AWS enterprise network topology"">"
    $cols = @(@{ X = 24; T = 'EDGE / ON-PREMISES' }, @{ X = 372; T = 'TRANSIT & HUBS' }, @{ X = 720; T = 'SPOKE & WORKLOAD VPCS' })
    if ($L.HasCol3) { $cols += @{ X = 1068; T = 'EXTERNAL & AWS SERVICES' } }
    foreach ($t in $cols) { & $add "<text x=""$($t.X)"" y=""20"" class=""topo-col"">$($t.T)</text>" }
    if ($L.IsolatedTop) { & $add "<text x=""24"" y=""$($L.IsolatedTop - 12)"" class=""topo-col"">ISOLATED VPCS (NO TGW, PEERING OR HYBRID LINK)</text>" }

    foreach ($k in $L.Links) {
        $st = Get-AwhEdgeStyle $k.Edge
        $dash = if ($st.Dash) { " stroke-dasharray=""$($st.Dash)""" } else { '' }
        $tip = "$($k.Edge.Label) [state: $($k.Edge.State)]"
        & $add "<path d=""$($k.Path)"" fill=""none"" stroke=""$($st.Color)"" stroke-width=""$($st.Width)""$dash><title>$(ConvertTo-AwhSvgText $tip 140)</title></path>"
        $lbl = $k.Edge.Label
        if ($k.Edge.State -and $k.Edge.State -notin 'available', 'active', 'up', 'degraded') { $lbl = "$lbl [$($k.Edge.State)]" }
        if ($lbl -and $k.Edge.Kind -ne 'vpce') {
            & $add "<text x=""$($k.LabelX)"" y=""$($k.LabelY)"" text-anchor=""$($k.Anchor)"" class=""topo-lbl"" style=""fill:$($st.Color)"">$(ConvertTo-AwhSvgText $lbl 34)</text>"
        }
    }

    foreach ($b in $L.Boxes) {
        $n = $b.Node
        $stroke = switch ($n.Kind) { 'tgw' { '#0b2545' } 'onprem' { '#e65100' } 'dx' { '#6a1b9a' } 'cf' { '#0277bd' } 'external' { '#8a94a6' } 'awssvc' { '#7b3fe4' } default { if ($n.Alert) { '#c62828' } elseif ($n.Role -eq 'hub') { '#1f6feb' } else { '#5b6578' } } }
        $dash = if ($n.Kind -in 'external', 'awssvc') { ' stroke-dasharray="5 4"' } else { '' }
        $icon = switch ($n.Kind) { 'tgw' { 'TRANSIT GATEWAY' } 'onprem' { 'ON-PREM SITE' } 'dx' { 'DIRECT CONNECT' } 'cf' { 'CLOUDFRONT' } 'external' { 'EXTERNAL VPC' } 'awssvc' { 'AWS PRIVATELINK' } default { if ($n.Role -eq 'hub') { 'HUB VPC' } elseif ($n.IsDefault) { 'DEFAULT VPC' } else { 'VPC' } } }
        $openA = if ($LinkToVpcAnchors -and $n.AnchorId) { "<a href=""#$($n.AnchorId)"">" } else { '' }
        $closeA = if ($openA) { '</a>' } else { '' }
        & $add "$openA<g class=""topo-node""><title>$(ConvertTo-AwhSvgText "$icon : $($n.Name) — $($n.Lines -join ' | ')" 200)</title>"
        & $add "<rect x=""$($b.X)"" y=""$($b.Y)"" width=""$($b.W)"" height=""$($b.H)"" rx=""9"" class=""topo-box"" stroke=""$stroke"" stroke-width=""$(if ($n.Role -eq 'hub' -or $n.Alert) { 2.5 } else { 1.5 })""$dash/>"
        & $add "<rect x=""$($b.X)"" y=""$($b.Y)"" width=""6"" height=""$($b.H)"" rx=""3"" fill=""$stroke""/>"
        & $add "<text x=""$($b.X + 14)"" y=""$($b.Y + 18)"" class=""topo-kind"">$icon</text>"
        & $add "<text x=""$($b.X + 14)"" y=""$($b.Y + 37)"" class=""topo-name"">$(ConvertTo-AwhSvgText $n.Name 28)</text>"
        $ly = $b.Y + 54
        foreach ($line in @($n.Lines | Select-Object -First 2)) {
            & $add "<text x=""$($b.X + 14)"" y=""$ly"" class=""topo-sub"">$(ConvertTo-AwhSvgText $line 38)</text>"
            $ly += 15
        }
        $bx = $b.X + $b.W - 8
        foreach ($badge in @($n.Badges | Select-Object -First 4)) {
            $kd = $script:AwhKinds[$badge]; if (-not $kd) { continue }
            $bw = 8 + 6.5 * $kd.Code.Length; $bx -= $bw + 4
            & $add "<rect x=""$bx"" y=""$($b.Y + 7)"" width=""$bw"" height=""16"" rx=""4"" fill=""$($kd.Fill)""><title>$($kd.Label)</title></rect><text x=""$($bx + $bw / 2)"" y=""$($b.Y + 19)"" text-anchor=""middle"" class=""topo-badge"">$($kd.Code)</text>"
        }
        & $add "</g>$closeA"
    }
    & $add "</svg>"
    $sb.ToString()
}

function Get-AwhVpcLayout {
    param([Parameter(Mandatory)]$Vpc, [Parameter(Mandatory)]$Index, [int]$MaxChips = 16)
    $chipW = 186; $chipH = 42; $perRow = 4; $leftW = 340; $width = $leftW + $perRow * ($chipW + 10) + 28
    $tierOrder = @{ 'PUBLIC' = 1; 'FIREWALL' = 2; 'PRIVATE-NAT' = 3; 'PRIVATE-TGW' = 4; 'PRIVATE-FW' = 5; 'ISOLATED' = 6 }
    $subs = @($Index.SubnetsByVpc[$Vpc.VpcId] | Where-Object { $_ })
    $enriched = foreach ($s in $subs) {
        $rt = if ($Index.RtBySubnet.ContainsKey($s.SubnetId)) { $Index.RtBySubnet[$s.SubnetId] } else { $Index.MainRtByVpc[$Vpc.VpcId] }
        $tier = Get-AwhSubnetTier -Subnet $s -RouteTable $rt -Index $Index
        [pscustomobject]@{ Subnet = $s; Rt = $rt; Tier = $tier; Order = [int]$tierOrder[$tier] }
    }
    $rows = @(); $y = 84
    foreach ($item in ($enriched | Sort-Object Order, { $_.Subnet.AvailabilityZone }, { $_.Subnet.Name })) {
        $s = $item.Subnet
        $chips = Get-AwhSubnetMembers -Subnet $s -Index $Index
        $shown = @($chips | Select-Object -First $MaxChips)
        $more = $chips.Count - $shown.Count
        $slots = $shown.Count + $(if ($more -gt 0) { 1 } else { 0 })
        $chipRows = [math]::Max(1, [math]::Ceiling($slots / $perRow))
        $h = [math]::Max(104, 16 + $chipRows * ($chipH + 8))
        $usable = Get-AwhPrefixSize $s.Cidr
        $used = [math]::Max(0, $usable - [int]$s.AvailableIps)
        $rows += [pscustomobject]@{ Subnet = $s; Rt = $item.Rt; Tier = $item.Tier; Y = $y; H = $h; Chips = $shown; More = $more; Used = $used; Usable = $usable }
        $y += $h + 10
    }
    [pscustomobject]@{ Vpc = $Vpc; Rows = $rows; Width = $width; Height = $y + 38; LeftW = $leftW; ChipW = $chipW; ChipH = $chipH; PerRow = $perRow }
}

function ConvertTo-AwhVpcSvg {
    <#
        .SYNOPSIS
            Deep per-VPC architecture diagram showing AZs, Public/Private/Firewall/Isolated tiers,
            IPv4 usage bars, Route Table targets & blackhole alerts, Flow Logs, Gateway strips,
            and color-coded chips for every attached AWS resource.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Vpc, [Parameter(Mandatory)]$Index, [int]$MaxChips = 16)
    $L = Get-AwhVpcLayout -Vpc $Vpc -Index $Index -MaxChips $MaxChips
    $sb = [Text.StringBuilder]::new()
    $add = { param($s) [void]$sb.Append($s) }

    & $add "<svg class=""topo"" xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 $($L.Width) $($L.Height)"" width=""$($L.Width)"" role=""img"" aria-label=""VPC $(ConvertTo-AwhSvgText $Vpc.Name 80)"">"
    & $add "<rect x=""4"" y=""4"" width=""$($L.Width - 8)"" height=""$($L.Height - 8)"" rx=""12"" class=""topo-vnet""/>"
    & $add "<text x=""22"" y=""30"" class=""topo-name"">$(ConvertTo-AwhSvgText "$($Vpc.Name) ($($Vpc.VpcId))" 70)</text>"

    # Flow logs & Overlap pills on top-right
    $px = $L.Width - 22
    $flColor = if ($Vpc.FlowLogsEnabled) { '#2e7d32' } else { '#c62828' }
    $flText  = if ($Vpc.FlowLogsEnabled) { 'FLOW LOGS ON' } else { 'NO FLOW LOGS' }
    $px -= 104
    & $add "<rect x=""$px"" y=""14"" width=""104"" height=""20"" rx=""5"" fill=""$flColor""/><text x=""$($px + 52)"" y=""28"" text-anchor=""middle"" class=""topo-badge"">$flText</text>"
    if ($Index.Overlaps[$Vpc.VpcId]) {
        $px -= 114
        & $add "<rect x=""$px"" y=""14"" width=""106"" height=""20"" rx=""5"" fill=""#c62828""/><text x=""$($px + 53)"" y=""28"" text-anchor=""middle"" class=""topo-badge"">CIDR OVERLAP</text>"
    }

    # Sub-header: CIDRs, Account, Region, Gateways & Gateway Endpoints
    $gws = @()
    if ($Index.IgwByVpc.ContainsKey($Vpc.VpcId)) { $gws += "IGW: $($Index.IgwByVpc[$Vpc.VpcId].IgwId)" }
    if ($Index.TgwAttByVpc.ContainsKey($Vpc.VpcId)) { foreach ($ta in @($Index.TgwAttByVpc[$Vpc.VpcId])) { $gws += "TGW: $($ta.TransitGatewayId) ($($ta.State))" } }
    $gwEps = @(if ($Index.VpceByVpc.ContainsKey($Vpc.VpcId)) { $Index.VpceByVpc[$Vpc.VpcId] | Where-Object { $_.EndpointType -eq 'Gateway' } | ForEach-Object { ($_.ServiceName -split '\.')[-1].ToUpper() } })
    if ($gwEps.Count) { $gws += "Gateway VPCE: $($gwEps -join ', ')" }
    $r53z = @(if ($Index.R53ZonesByVpc.ContainsKey($Vpc.VpcId)) { $Index.R53ZonesByVpc[$Vpc.VpcId] | ForEach-Object { $_.Name } })
    if ($r53z.Count) { $gws += "Private DNS: $($r53z -join ', ')" }
    $metaLine = "$(@($Vpc.Cidrs) -join ', ')  |  $($Vpc.AccountName) ($($Vpc.AccountId))  |  $($Vpc.Region)"
    & $add "<text x=""22"" y=""50"" class=""topo-sub"">$(ConvertTo-AwhSvgText $metaLine 145)</text>"
    if ($gws.Count) {
        & $add "<text x=""22"" y=""68"" class=""topo-tiny"" style=""fill:var(--accent)"">$(ConvertTo-AwhSvgText ($gws -join '   ·   ') 165)</text>"
    }

    $tierColors = @{ 'PUBLIC' = '#e65100'; 'FIREWALL' = '#c62828'; 'PRIVATE-NAT' = '#00838f'; 'PRIVATE-TGW' = '#1f6feb'; 'PRIVATE-FW' = '#7b3fe4'; 'ISOLATED' = '#546e7a' }

    foreach ($r in $L.Rows) {
        $s = $r.Subnet
        $tc = $tierColors[$r.Tier]
        & $add "<rect x=""16"" y=""$($r.Y)"" width=""$($L.Width - 32)"" height=""$($r.H)"" rx=""8"" class=""topo-subnet""/>"
        & $add "<rect x=""16"" y=""$($r.Y)"" width=""5"" height=""$($r.H)"" rx=""2"" fill=""$tc""/>"
        & $add "<text x=""30"" y=""$($r.Y + 20)"" class=""topo-sname"">$(ConvertTo-AwhSvgText $s.Name 32)</text>"
        & $add "<text x=""30"" y=""$($r.Y + 36)"" class=""topo-sub"">$(ConvertTo-AwhSvgText "$($s.Cidr)  ·  $($s.AvailabilityZone)" 42)</text>"

        # IPv4 Utilization Bar
        if ($r.Usable -gt 0) {
            $pct = [math]::Min(1, $r.Used / $r.Usable); $barW = 130
            $bcol = if ($pct -ge 0.9) { '#c62828' } elseif ($pct -ge 0.8) { '#d97706' } else { '#2e7d32' }
            & $add "<rect x=""30"" y=""$($r.Y + 45)"" width=""$barW"" height=""6"" rx=""3"" class=""topo-bar""/><rect x=""30"" y=""$($r.Y + 45)"" width=""$([int]($barW * $pct))"" height=""6"" rx=""3"" fill=""$bcol""/>"
            & $add "<text x=""$(38 + $barW)"" y=""$($r.Y + 52)"" class=""topo-tiny"">$($r.Used)/$($r.Usable) IPs ($([int][math]::Round($pct*100))%)</text>"
        }

        # Badges: Tier, Route Table + default target, Blackhole alert, NACL, Auto-Public-IP
        $tags = [System.Collections.Generic.List[object]]::new()
        $tags.Add(@{ T = $r.Tier; C = $tc })
        if ($r.Rt) {
            $def = @($r.Rt.Routes | Where-Object { $_.Destination -in '0.0.0.0/0', '::/0' } | Select-Object -First 1)
            $rtLbl = "RT $($r.Rt.Name)" + $(if ($def) { " -> $($def.Target)" })
            $tags.Add(@{ T = $rtLbl; C = '#1565c0' })
            if (@($r.Rt.Routes | Where-Object { $_.State -eq 'blackhole' }).Count) {
                $tags.Add(@{ T = 'BLACKHOLE ROUTE'; C = '#c62828' })
            }
        }
        if ($Index.NaclBySubnet.ContainsKey($s.SubnetId)) {
            $tags.Add(@{ T = "NACL $($Index.NaclBySubnet[$s.SubnetId].Name)"; C = '#546e7a' })
        }
        if ($s.MapPublicIp) { $tags.Add(@{ T = 'AUTO-PUB-IP'; C = '#d97706' }) }

        $bx = 30; $by = $r.Y + 74
        foreach ($t in $tags) {
            $lbl = if ($t.T.Length -gt 32) { $t.T.Substring(0, 31) + '…' } else { $t.T }
            $tw = 12 + [int](5.4 * $lbl.Length)
            if ($bx + $tw -gt $L.LeftW - 10) { $bx = 30; $by += 18 }
            if ($by + 4 -gt $r.Y + $r.H) { break }
            & $add "<rect x=""$bx"" y=""$($by - 11)"" width=""$tw"" height=""15"" rx=""4"" fill=""$($t.C)"" opacity=""0.15""/><text x=""$($bx + 6)"" y=""$by"" class=""topo-tiny"" style=""fill:$($t.C);font-weight:600"">$([System.Net.WebUtility]::HtmlEncode($lbl))</text>"
            $bx += $tw + 6
        }

        # Attached Resource Chips
        $i = 0
        foreach ($c in $r.Chips) {
            $cx = $L.LeftW + ($i % $L.PerRow) * ($L.ChipW + 10)
            $cy = $r.Y + 8 + [math]::Floor($i / $L.PerRow) * ($L.ChipH + 8)
            $kd = $script:AwhKinds[$c.Kind]; if (-not $kd) { $kd = $script:AwhKinds['other'] }
            $cStroke = if ($c.Alert) { ' stroke="#c62828" stroke-width="1.8"' } else { '' }
            & $add "<g><title>$(ConvertTo-AwhSvgText "$($kd.Label): $($c.Name) — $($c.Detail)" 200)</title>"
            & $add "<rect x=""$cx"" y=""$cy"" width=""$($L.ChipW)"" height=""$($L.ChipH)"" rx=""7"" class=""topo-chip""$cStroke/>"
            & $add "<rect x=""$($cx + 6)"" y=""$($cy + 9)"" width=""34"" height=""24"" rx=""5"" fill=""$($kd.Fill)""/><text x=""$($cx + 23)"" y=""$($cy + 25)"" text-anchor=""middle"" class=""topo-badge"">$($kd.Code)</text>"
            & $add "<text x=""$($cx + 46)"" y=""$($cy + 18)"" class=""topo-cname"">$(ConvertTo-AwhSvgText $c.Name 20)</text>"
            & $add "<text x=""$($cx + 46)"" y=""$($cy + 33)"" class=""topo-tiny"">$(ConvertTo-AwhSvgText $c.Detail 24)</text></g>"
            $i++
        }
        if ($r.More -gt 0) {
            $cx = $L.LeftW + ($i % $L.PerRow) * ($L.ChipW + 10); $cy = $r.Y + 8 + [math]::Floor($i / $L.PerRow) * ($L.ChipH + 8)
            & $add "<rect x=""$cx"" y=""$cy"" width=""$($L.ChipW)"" height=""$($L.ChipH)"" rx=""7"" class=""topo-chip"" stroke-dasharray=""4 3""/><text x=""$($cx + $L.ChipW / 2)"" y=""$($cy + 26)"" text-anchor=""middle"" class=""topo-sub"">+$($r.More) more (see tables)</text>"
        }
        if (-not $r.Chips.Count) { & $add "<text x=""$($L.LeftW)"" y=""$($r.Y + 36)"" class=""topo-sub"">no attached resources</text>" }
    }

    $sgCnt = if ($Index.SgByVpc.ContainsKey($Vpc.VpcId)) { @($Index.SgByVpc[$Vpc.VpcId]).Count } else { 0 }
    & $add "<text x=""22"" y=""$($L.Height - 16)"" class=""topo-sub"">Security Groups in VPC: $sgCnt   ·   Subnets: $($L.Rows.Count)   ·   Red-bordered chips indicate public exposure, missing WAF, or IMDSv1</text>"
    & $add "</svg>"
    $sb.ToString()
}

function Get-AwhTopologyCss {
@'
.topo-bar-ctrl{display:flex;gap:6px;align-items:center;margin:0 0 8px}
.topo-bar-ctrl .btn{padding:3px 9px;font-size:12px}
.topo-bar-ctrl .hint{font-size:11.5px;color:var(--muted);margin-left:auto}
.topo-wrap{overflow:auto;border:1px solid var(--line);border-radius:10px;background:var(--panel);padding:10px;margin:0 0 14px;max-height:760px}
svg.topo{display:block;max-width:none;font-family:"Segoe UI",-apple-system,Arial,sans-serif;transform-origin:0 0;transition:transform .12s ease}
.topo-box{fill:var(--panel)}.topo-vnet{fill:var(--row);stroke:var(--line);stroke-width:1.5}
.topo-subnet{fill:var(--panel);stroke:var(--line)}.topo-chip{fill:var(--panel);stroke:var(--line)}
.topo-bar{fill:var(--line)}
.topo-col{font-size:11px;letter-spacing:.12em;fill:var(--muted);font-weight:700}
.topo-kind{font-size:9.5px;letter-spacing:.1em;fill:var(--muted);font-weight:700}
.topo-name{font-size:14.5px;font-weight:600;fill:var(--ink)}.topo-sname{font-size:13px;font-weight:600;fill:var(--ink)}
.topo-cname{font-size:11.5px;font-weight:600;fill:var(--ink)}
.topo-sub{font-size:11px;fill:var(--muted)}.topo-tiny{font-size:10px;fill:var(--muted)}
.topo-lbl{font-size:10.5px;font-weight:600;paint-order:stroke;stroke:var(--panel);stroke-width:4px}
.topo-badge{font-size:9.5px;font-weight:700;fill:#fff}
.legend{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:11.5px;color:var(--muted);margin:4px 0 10px}
.legend i{display:inline-block;width:24px;height:0;border-top:3px solid;vertical-align:middle;margin-right:5px}
.legend b{display:inline-block;border-radius:4px;color:#fff;font-size:9.5px;padding:1px 5px;margin-right:4px}
@media print{.topo-bar-ctrl{display:none}.topo-wrap{overflow:visible;max-height:none;border:0;padding:0}svg.topo{max-width:100%;height:auto;transform:none!important}}
'@
}

function Get-AwhTopologyLegend {
    $items = @(
        '<span><i style="border-color:#1f6feb"></i>TGW Attachment</span>'
        '<span><i style="border-color:#3949ab;border-top-width:4px"></i>TGW Inter-Region</span>'
        '<span><i style="border-color:#2e7d32"></i>VPC Peering</span>'
        '<span><i style="border-color:#e65100;border-top-style:dashed"></i>Site-to-Site VPN</span>'
        '<span><i style="border-color:#d97706;border-top-style:dashed"></i>Degraded (1/2 Tunnel)</span>'
        '<span><i style="border-color:#6a1b9a;border-top-width:4px"></i>Direct Connect</span>'
        '<span><i style="border-color:#7b3fe4;border-top-style:dotted"></i>PrivateLink / VPCE</span>'
        '<span><i style="border-color:#c62828;border-top-style:dotted"></i>Down / Failed</span>'
    )
    foreach ($k in 'ec2', 'alb', 'nlb', 'rds', 'eks', 'ecs', 'lambda', 'nat', 'nfw', 'vpce', 'efs', 'cache', 'r53') {
        $d = $script:AwhKinds[$k]; $items += "<span><b style=""background:$($d.Fill)"">$($d.Code)</b>$($d.Label)</span>"
    }
    "<div class=""legend"">$($items -join '')</div>"
}

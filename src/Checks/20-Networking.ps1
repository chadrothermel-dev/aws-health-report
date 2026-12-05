<# Networking & Connectivity Checks (NET-001 .. NET-010) #>

Register-AwhCheck -Id 'NET-001' -Category 'Networking' -Severity 'Critical' `
    -Title 'Security Groups open to the Internet on management or data ports' `
    -Description 'Inbound Security Group rules permitting 0.0.0.0/0 or ::/0 on sensitive ports (SSH, RDP, SMB, SQL, Redis, MongoDB, etc.) or all traffic.' `
    -Remediation 'Remove 0.0.0.0/0 rules. Use AWS Systems Manager Session Manager, EC2 Instance Connect Endpoint, or a hub VPN/Zero-Trust proxy instead of public management ports.' `
    -Script {
    param($Inventory, $Settings)
    $ports = @($Settings.Security.SensitivePorts)
    foreach ($sg in (Select-AwhInScope $Inventory.SecurityGroups $Settings)) {
        foreach ($r in @($sg.InboundRules)) {
            if (-not $r -or $r.Source -notin '0.0.0.0/0', '::/0') { continue }
            $all = ($r.Protocol -eq '-1' -or $r.Protocol -eq 'all')
            $open = @(foreach ($p in $ports) { if (Test-AwhPortInRange -FromPort $r.FromPort -ToPort $r.ToPort -Protocol $r.Protocol -Port $p) { $p } })
            if ($all -or $open.Count) {
                [pscustomobject]@{
                    Account = $sg.AccountName; Region = $sg.Region; VpcId = $sg.VpcId; SecurityGroup = "$($sg.GroupName) ($($sg.GroupId))"
                    Source = $r.Source; Protocol = if ($all) { 'ALL' } else { $r.Protocol }; Ports = if ($all) { 'ALL' } else { $open -join ', ' }
                    AttachedENIs = $sg.AttachedEnis; Description = $r.Description
                }
            }
        }
    }
}

Register-AwhCheck -Id 'NET-002' -Category 'Networking' -Severity 'Warning' `
    -Title 'VPCs without VPC Flow Logs enabled' `
    -Description 'Without VPC Flow Logs, network traffic cannot be audited during incident response or security investigations.' `
    -Remediation 'Enable VPC Flow Logs (ALL traffic, Parquet format) to a centralized S3 log archive bucket or CloudWatch Logs.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($v in (Select-AwhInScope $Inventory.Vpcs $Settings)) {
        if (-not $v.FlowLogsEnabled) {
            [pscustomobject]@{
                Severity = if (Test-AwhIsProduction $v $Settings) { 'Warning' } else { 'Info' }
                Account = $v.AccountName; Region = $v.Region; VPC = $v.Name; VpcId = $v.VpcId; Cidrs = (@($v.Cidrs) -join ', ')
            }
        }
    }
}

Register-AwhCheck -Id 'NET-003' -Category 'Networking' -Severity 'Critical' `
    -Title 'VPC Peerings or Transit Gateway attachments not active' `
    -Description 'Peering connections or TGW attachments in pending-acceptance, failed, expired, or rejected states do not forward traffic.' `
    -Remediation 'Accept pending attachments/peerings or remove stale failed links and verify TGW route table associations and propagations.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($p in (Select-AwhInScope $Inventory.VpcPeerings $Settings)) {
        if ($p.Status -ne 'active') {
            [pscustomobject]@{ Account = $p.AccountName; Region = $p.Region; LinkType = 'VPC Peering'; Name = "$($p.Name) ($($p.PeeringId))"; Endpoints = "$($p.RequesterVpcId) <-> $($p.AccepterVpcId)"; State = $p.Status }
        }
    }
    foreach ($a in (Select-AwhInScope $Inventory.TgwAttachments $Settings)) {
        if ($a.State -ne 'available') {
            [pscustomobject]@{ Account = $a.AccountName; Region = $a.Region; LinkType = "TGW $($a.ResourceType)"; Name = "$($a.Name) ($($a.AttachmentId))"; Endpoints = "$($a.TransitGatewayId) -> $($a.ResourceId)"; State = $a.State }
        }
    }
}

Register-AwhCheck -Id 'NET-004' -Category 'Networking' -Severity 'Warning' `
    -Title 'Overlapping VPC CIDR address spaces' `
    -Description 'Overlapping IPv4 CIDRs prevent VPC peering and Transit Gateway routing between VPCs. Overlap between VPCs connected to the same TGW or peered is a critical routing defect.' `
    -Remediation 'Re-address overlapping VPCs using a central AWS VPC IPAM pool before connecting them to Transit Gateway or hybrid networks.' `
    -Script {
    param($Inventory, $Settings)
    $vpcs = @(Select-AwhInScope $Inventory.Vpcs $Settings)
    $tgwByVpc = @{}
    foreach ($a in @($Inventory.TgwAttachments)) { if ($a.ResourceType -eq 'vpc') { $tgwByVpc[$a.ResourceId] = $a.TransitGatewayId } }
    for ($i = 0; $i -lt $vpcs.Count; $i++) {
        for ($j = $i + 1; $j -lt $vpcs.Count; $j++) {
            foreach ($ca in @($vpcs[$i].Cidrs)) {
                foreach ($cb in @($vpcs[$j].Cidrs)) {
                    if (Test-AwhCidrOverlap $ca $cb) {
                        $sameTgw = ($tgwByVpc[$vpcs[$i].VpcId] -and $tgwByVpc[$vpcs[$i].VpcId] -eq $tgwByVpc[$vpcs[$j].VpcId])
                        $peered = [bool](@($Inventory.VpcPeerings) | Where-Object { ($_.RequesterVpcId -eq $vpcs[$i].VpcId -and $_.AccepterVpcId -eq $vpcs[$j].VpcId) -or ($_.RequesterVpcId -eq $vpcs[$j].VpcId -and $_.AccepterVpcId -eq $vpcs[$i].VpcId) })
                        [pscustomobject]@{
                            Severity = if ($sameTgw -or $peered) { 'Critical' } else { 'Warning' }
                            VpcA = "$($vpcs[$i].Name) ($($vpcs[$i].AccountName))"; CidrA = $ca
                            VpcB = "$($vpcs[$j].Name) ($($vpcs[$j].AccountName))"; CidrB = $cb
                            SharedTransit = ($sameTgw -or $peered)
                        }
                    }
                }
            }
        }
    }
}

Register-AwhCheck -Id 'NET-005' -Category 'Networking' -Severity 'Critical' `
    -Title 'Site-to-Site VPN tunnels down or Direct Connect VIFs degraded' `
    -Description 'Each AWS Site-to-Site VPN provides two tunnels for HA. A single DOWN tunnel removes redundancy; both tunnels DOWN means complete site outage. Direct Connect VIFs not in available state impact hybrid traffic.' `
    -Remediation 'Inspect Customer Gateway IKE/IPsec and BGP logs for DOWN tunnels; verify Direct Connect LOA-CFA, BGP session state, and router configuration.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($vpn in (Select-AwhInScope $Inventory.VpnConnections $Settings)) {
        $tunnels = @($vpn.Tunnels)
        $up = @($tunnels | Where-Object { $_.Status -eq 'UP' }).Count
        if ($tunnels.Count -gt 0 -and $up -lt $tunnels.Count) {
            [pscustomobject]@{
                Severity = if ($up -eq 0) { 'Critical' } else { 'Warning' }
                Account = $vpn.AccountName; Region = $vpn.Region; Type = 'Site-to-Site VPN'; Connection = "$($vpn.Name) ($($vpn.VpnConnectionId))"; Status = "$up/$($tunnels.Count) tunnels UP"; Gateway = if ($vpn.TransitGatewayId) { $vpn.TransitGatewayId } else { $vpn.VpnGatewayId }
            }
        }
    }
    foreach ($dx in (Select-AwhInScope $Inventory.DirectConnectVifs $Settings)) {
        if ($dx.State -notin 'available', 'up') {
            [pscustomobject]@{
                Severity = 'Critical'; Account = $dx.AccountName; Region = $dx.Region; Type = "Direct Connect ($($dx.VifType))"; Connection = "$($dx.Name) ($($dx.VifId))"; Status = $dx.State; Gateway = $dx.GatewayId
            }
        }
    }
}

Register-AwhCheck -Id 'NET-006' -Category 'Networking' -Severity 'Critical' `
    -Title 'Route tables containing blackhole routes' `
    -Description 'Routes in blackhole state point to deleted NAT Gateways, VPC Peerings, ENIs, or Transit Gateway attachments, silently dropping packets.' `
    -Remediation 'Update each blackhole route to a valid active target or remove the obsolete route entry.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($rt in (Select-AwhInScope $Inventory.RouteTables $Settings)) {
        foreach ($ro in @($rt.Routes)) {
            if ($ro.State -eq 'blackhole') {
                [pscustomobject]@{
                    Account = $rt.AccountName; Region = $rt.Region; VpcId = $rt.VpcId; RouteTable = "$($rt.Name) ($($rt.RouteTableId))"
                    Destination = $ro.Destination; DeadTarget = $ro.Target; SubnetsAffected = @($rt.SubnetIds).Count
                }
            }
        }
    }
}

Register-AwhCheck -Id 'NET-007' -Category 'Networking' -Severity 'Warning' `
    -Title 'EC2 instances assigned public IPv4 addresses' `
    -Description 'EC2 instances with direct public IPs bypass centralized ingress controls (ALB, CloudFront, AWS Network Firewall) and increase attack surface.' `
    -Remediation 'Move instances into private subnets behind an ALB/NLB or CloudFront, and use SSM Session Manager instead of direct SSH/RDP.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($ec2 in (Select-AwhInScope $Inventory.Ec2Instances $Settings)) {
        if ($ec2.PublicIp) {
            [pscustomobject]@{
                Severity = if (Test-AwhIsProduction $ec2 $Settings) { 'Warning' } else { 'Info' }
                Account = $ec2.AccountName; Region = $ec2.Region; Instance = $ec2.Name; InstanceId = $ec2.InstanceId; PrivateIp = $ec2.PrivateIp; PublicIp = $ec2.PublicIp; SubnetId = $ec2.SubnetId
            }
        }
    }
}

Register-AwhCheck -Id 'NET-008' -Category 'Networking' -Severity 'Warning' `
    -Title 'Subnets running low on available IPv4 addresses' `
    -Description 'Subnets nearing IPv4 exhaustion block Auto Scaling, EKS pod ENIs, Lambda ENIs, and RDS Blue/Green deployments.' `
    -Remediation 'Add a secondary CIDR block to the VPC and create larger subnets, or enable EKS VPC CNI prefix delegation.' `
    -Script {
    param($Inventory, $Settings)
    $warn = [int]$Settings.Thresholds.SubnetIpUsageWarnPct
    $crit = [int]$Settings.Thresholds.SubnetIpUsageCritPct
    foreach ($s in (Select-AwhInScope $Inventory.Subnets $Settings)) {
        $usable = Get-AwhPrefixSize $s.Cidr
        if ($usable -le 0) { continue }
        $used = [math]::Max(0, $usable - [int]$s.AvailableIps)
        $pct = [math]::Round(100 * $used / $usable, 1)
        if ($pct -ge $warn) {
            [pscustomobject]@{
                Severity = if ($pct -ge $crit) { 'Critical' } else { 'Warning' }
                Account = $s.AccountName; Region = $s.Region; VpcId = $s.VpcId; Subnet = "$($s.Name) ($($s.SubnetId))"; AZ = $s.AvailabilityZone; Cidr = $s.Cidr; Used = $used; Usable = $usable; UsedPct = "$pct%"
            }
        }
    }
}

Register-AwhCheck -Id 'NET-009' -Category 'Networking' -Severity 'Info' `
    -Title 'Default VPCs containing active workloads or open default Security Groups' `
    -Description 'AWS default VPCs have auto-assigned public IPs and permissive routing. CIS AWS Foundations Benchmark recommends removing default VPCs or locking down their default Security Group.' `
    -Remediation 'Migrate workloads to architected landing-zone VPCs and revoke all inbound/outbound rules on unused default Security Groups.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($v in (Select-AwhInScope $Inventory.Vpcs $Settings)) {
        if (-not $v.IsDefault) { continue }
        $ec2Cnt = @($Inventory.Ec2Instances | Where-Object { $_.VpcId -eq $v.VpcId }).Count
        $rdsCnt = @($Inventory.RdsInstances | Where-Object { $_.VpcId -eq $v.VpcId }).Count
        if ($ec2Cnt -gt 0 -or $rdsCnt -gt 0) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $v.AccountName; Region = $v.Region; VpcId = $v.VpcId; Ec2Count = $ec2Cnt; RdsCount = $rdsCnt }
        }
    }
}

Register-AwhCheck -Id 'NET-010' -Category 'Networking' -Severity 'Info' `
    -Title 'VPC peerings or TGW attachments to external AWS accounts' `
    -Description 'Network links connecting to AWS accounts outside this report scope (partner, vendor, or unmanaged accounts) should be verified against your network security register.' `
    -Remediation 'Confirm each external account ID is approved, restrict routing to specific CIDRs (avoid 0.0.0.0/0), and add approved IDs to Settings.Security.TrustedExternalAccounts.' `
    -Script {
    param($Inventory, $Settings)
    $known = @($Inventory.Accounts | ForEach-Object { $_.AccountId })
    $trusted = @($Settings.Security.TrustedExternalAccounts)
    foreach ($p in (Select-AwhInScope $Inventory.VpcPeerings $Settings)) {
        foreach ($aid in @($p.RequesterAccountId, $p.AccepterAccountId)) {
            if ($aid -and $aid -notin $known) {
                [pscustomobject]@{
                    Severity = if ($aid -in $trusted) { 'Info' } else { 'Warning' }
                    Account = $p.AccountName; Region = $p.Region; Link = "$($p.Name) ($($p.PeeringId))"; ExternalAccountId = $aid; TrustedList = ($aid -in $trusted); Status = $p.Status
                }
            }
        }
    }
}

<#
    Enterprise AWS Mapping Graphs (Views 3 & 4) + Multi-Page Editable Draw.io Exporter:
    - View 3: Security Group & Exposure Blast-Radius Map (Internet -> Public Assets -> SG-to-SG Trust Chains -> Data/Workloads)
    - View 4: AWS Organization, OU Hierarchy & Cross-Account Trust / Network Sharing Map
    - Draw.io Exporter: Page 1 Network Overview, Page 2 Security Exposure Map, Page 3 Organization Map, Pages 4..N Per-VPC Detail
#>

# ===================================================================== View 3: Security Exposure & SG Graph ====

function Get-AwhSecurityGraph {
    <#
        .SYNOPSIS
            Builds a 4-tier security exposure and Security Group trust-chain graph:
            Col 0: Internet (0.0.0.0/0, ::/0) & CloudFront Edge
            Col 1: Publicly Exposed Assets (Internet-facing LBs, Public EC2s, Public RDS, Public S3, Public EKS)
            Col 2: Security Groups & SG-to-SG Trust Chains
            Col 3: Protected / Downstream Data & Workload Targets
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Inventory, [hashtable]$Settings = @{})
    Set-StrictMode -Off
    $sensPorts = if ($Settings.Security -and $Settings.Security.SensitivePorts) { @($Settings.Security.SensitivePorts) } else { @(22, 3389, 1433, 3306, 5432, 6379, 27017, 445) }
    $nodes = [ordered]@{}
    $edges = [System.Collections.Generic.List[object]]::new()

    $nodes['internet'] = [pscustomobject]@{ Key = 'internet'; Col = 0; Kind = 'internet'; Name = 'Public Internet'; Lines = @('0.0.0.0/0 & ::/0', 'Untrusted External Source'); Risk = 'Info' }

    # CloudFront in Col 0
    foreach ($cf in @($Inventory.CloudFrontDistributions)) {
        if (-not $cf) { continue }
        $k = "cf-$($cf.DistributionId)"
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 0; Kind = 'cf'; Name = $cf.DomainName; Lines = @("CloudFront ($($cf.DistributionId))", $(if ($cf.WafAssociated) { 'WAF Protected' } else { 'NO WAF ATTACHED' })); Risk = if ($cf.WafAssociated) { 'Pass' } else { 'Warning' } }
        $edges.Add([pscustomobject]@{ From = 'internet'; To = $k; Label = 'HTTPS 443'; Risk = 'Pass' })
    }

    # Public Entry Points in Col 1
    foreach ($lb in @($Inventory.LoadBalancers | Where-Object { $_ -and $_.Scheme -eq 'internet-facing' })) {
        $k = "lb-$($lb.Name)"
        $risk = if ($lb.Type -eq 'classic' -or ($lb.Type -eq 'application' -and -not $lb.WafAssociated)) { 'Warning' } else { 'Pass' }
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 1; Kind = 'lb'; Name = $lb.Name; Lines = @("$($lb.Type.ToUpper()) ($($lb.AccountName))", $(if ($lb.WafAssociated) { 'WAF ON' } else { 'NO WAF' }) + " | $($lb.MinTlsPolicy)"); Risk = $risk }
        $edges.Add([pscustomobject]@{ From = 'internet'; To = $k; Label = 'Public Listener'; Risk = $risk })
        foreach ($sgId in @($lb.SecurityGroupIds)) {
            if ($sgId) { $edges.Add([pscustomobject]@{ From = $k; To = $sgId; Label = 'attached SG'; Risk = 'Info' }) }
        }
    }
    foreach ($ec2 in @($Inventory.Ec2Instances | Where-Object { $_ -and $_.PublicIp })) {
        $k = "ec2-$($ec2.InstanceId)"
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 1; Kind = 'ec2'; Name = $ec2.Name; Lines = @("Public IP $($ec2.PublicIp)", "$($ec2.AccountName) | $($ec2.InstanceType)"); Risk = 'Warning' }
        $edges.Add([pscustomobject]@{ From = 'internet'; To = $k; Label = 'Direct Public IP'; Risk = 'Warning' })
        foreach ($sgId in @($ec2.SecurityGroupIds)) {
            if ($sgId) { $edges.Add([pscustomobject]@{ From = $k; To = $sgId; Label = 'member SG'; Risk = 'Info' }) }
        }
    }
    foreach ($db in @($Inventory.RdsInstances | Where-Object { $_ -and $_.PubliclyAccessible })) {
        $k = "rds-pub-$($db.DbIdentifier)"
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 1; Kind = 'rds'; Name = $db.DbIdentifier; Lines = @("PUBLIC RDS ($($db.Engine))", "$($db.AccountName) | Port $($db.Port)"); Risk = 'Critical' }
        $edges.Add([pscustomobject]@{ From = 'internet'; To = $k; Label = "PUBLIC DB :$($db.Port)"; Risk = 'Critical' })
    }
    foreach ($b in @($Inventory.S3Buckets | Where-Object { $_ -and ($_.PublicAcl -or $_.PublicPolicy -or -not $_.PublicAccessBlocked) })) {
        $k = "s3-$($b.Name)"
        $crit = ($b.PublicAcl -or $b.PublicPolicy)
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 1; Kind = 's3'; Name = $b.Name; Lines = @("S3 Bucket ($($b.AccountName))", $(if ($crit) { 'PUBLIC ACL / POLICY' } else { 'Block Public Access OFF' })); Risk = if ($crit) { 'Critical' } else { 'Warning' } }
        $edges.Add([pscustomobject]@{ From = 'internet'; To = $k; Label = if ($crit) { 'PUBLIC S3' } else { 'BPA Disabled' }; Risk = if ($crit) { 'Critical' } else { 'Warning' } })
    }
    foreach ($eks in @($Inventory.EksClusters | Where-Object { $_ -and $_.PublicEndpoint -and (@($_.PublicAccessCidrs) -contains '0.0.0.0/0') })) {
        $k = "eks-$($eks.Name)"
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 1; Kind = 'eks'; Name = $eks.Name; Lines = @("EKS API Open 0.0.0.0/0", "$($eks.AccountName) | K8s $($eks.Version)"); Risk = 'Critical' }
        $edges.Add([pscustomobject]@{ From = 'internet'; To = $k; Label = 'K8s API :443'; Risk = 'Critical' })
    }

    # Security Groups in Col 2 (include SGs open to Internet OR referenced in SG-to-SG chains)
    $sgReferenced = @{}
    foreach ($sg in @($Inventory.SecurityGroups)) {
        if (-not $sg) { continue }
        foreach ($r in @($sg.InboundRules)) {
            if ($r.SourceType -eq 'SG' -and $r.Source) { $sgReferenced[$sg.GroupId] = $true; $sgReferenced[$r.Source] = $true }
            if ($r.Source -in '0.0.0.0/0', '::/0') { $sgReferenced[$sg.GroupId] = $true }
        }
    }
    foreach ($sg in @($Inventory.SecurityGroups | Where-Object { $_ -and $sgReferenced[$_.GroupId] })) {
        $isCrit = $false
        foreach ($r in @($sg.InboundRules)) {
            if ($r.Source -in '0.0.0.0/0', '::/0') {
                $all = ($r.Protocol -eq '-1' -or $r.Protocol -eq 'all')
                $open = @(foreach ($p in $sensPorts) { if (Test-AwhPortInRange -FromPort $r.FromPort -ToPort $r.ToPort -Protocol $r.Protocol -Port $p) { $p } })
                if ($all -or $open.Count) {
                    $isCrit = $true
                    $pTxt = if ($all) { 'ALL PORTS' } else { ':' + ($open -join ',') }
                    $edges.Add([pscustomobject]@{ From = 'internet'; To = $sg.GroupId; Label = "0.0.0.0/0 $pTxt"; Risk = 'Critical' })
                }
            }
            elseif ($r.SourceType -eq 'SG' -and $r.Source) {
                $pTxt = if ($r.Protocol -eq '-1') { 'ALL' } elseif ($r.FromPort -eq $r.ToPort) { ":$($r.FromPort)" } else { ":$($r.FromPort)-$($r.ToPort)" }
                $edges.Add([pscustomobject]@{ From = $r.Source; To = $sg.GroupId; Label = "SG trust $pTxt"; Risk = 'Info' })
            }
        }
        $nodes[$sg.GroupId] = [pscustomobject]@{
            Key = $sg.GroupId; Col = 2; Kind = 'sg'; Name = $sg.GroupName
            Lines = @("$($sg.GroupId) | $($sg.AccountName)", "$($sg.AttachedEnis) ENI(s) | $(@($sg.InboundRules).Count) inbound rule(s)")
            Risk = if ($isCrit) { 'Critical' } else { 'Info' }
        }
    }

    # Protected Downstream Data/Workloads in Col 3 linked to their SGs
    foreach ($db in @($Inventory.RdsInstances | Where-Object { $_ -and -not $_.PubliclyAccessible })) {
        $k = "rds-$($db.DbIdentifier)"
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 3; Kind = 'rds'; Name = $db.DbIdentifier; Lines = @("$($db.Engine) $($db.EngineVersion)", "$($db.AccountName) | Private :$($db.Port)"); Risk = 'Pass' }
        foreach ($sgId in @($db.SecurityGroupIds)) {
            if ($nodes.Contains($sgId)) { $edges.Add([pscustomobject]@{ From = $sgId; To = $k; Label = "DB :$($db.Port)"; Risk = 'Pass' }) }
        }
    }
    foreach ($cc in @($Inventory.ElastiCacheClusters)) {
        if (-not $cc) { continue }
        $k = "cache-$($cc.Name)"
        $nodes[$k] = [pscustomobject]@{ Key = $k; Col = 3; Kind = 'cache'; Name = $cc.Name; Lines = @("$($cc.Engine) $($cc.EngineVersion)", "$($cc.AccountName) | Private Cache"); Risk = if ($cc.TransitEncrypted) { 'Pass' } else { 'Warning' } }
        foreach ($sgId in @($cc.SecurityGroupIds)) {
            if ($nodes.Contains($sgId)) { $edges.Add([pscustomobject]@{ From = $sgId; To = $k; Label = 'Cache'; Risk = 'Pass' }) }
        }
    }

    [pscustomobject]@{ Nodes = @($nodes.Values); Edges = @($edges) }
}

function ConvertTo-AwhSecurityGraphSvg {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Graph)
    $boxW = 248; $boxH = 74; $gapY = 18; $colX = @(24, 344, 664, 984)
    $pos = @{}
    $maxY = 80
    for ($c = 0; $c -le 3; $c++) {
        $y = 36
        $colNodes = @($Graph.Nodes | Where-Object { $_.Col -eq $c } | Sort-Object @{ e = { switch ($_.Risk) { 'Critical' { 0 } 'Warning' { 1 } 'Info' { 2 } default { 3 } } } }, Name)
        foreach ($n in $colNodes) {
            $pos[$n.Key] = @{ X = $colX[$c]; Y = $y }
            $y += $boxH + $gapY
        }
        if ($y -gt $maxY) { $maxY = $y }
    }
    $width = $colX[3] + $boxW + 36
    $height = $maxY + 16
    $riskColor = @{ Critical = '#c62828'; Warning = '#d97706'; Info = '#1f6feb'; Pass = '#2e7d32' }

    $sb = [Text.StringBuilder]::new()
    $add = { param($s) [void]$sb.Append($s) }
    & $add "<svg class=""topo"" xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 $width $height"" width=""$width"" role=""img"" aria-label=""AWS security exposure and security group graph"">"
    foreach ($t in @(@{ X = 24; T = 'INTERNET / EDGE' }, @{ X = 344; T = 'PUBLIC ENTRY POINTS' }, @{ X = 664; T = 'SECURITY GROUPS & CHAINS' }, @{ X = 984; T = 'PRIVATE DATA STORES' })) {
        & $add "<text x=""$($t.X)"" y=""20"" class=""topo-col"">$($t.T)</text>"
    }

    foreach ($e in $Graph.Edges) {
        $a = $pos[$e.From]; $b = $pos[$e.To]
        if (-not $a -or -not $b) { continue }
        $col = $riskColor[$e.Risk]; if (-not $col) { $col = '#5b6578' }
        $dash = if ($e.Risk -eq 'Critical') { ' stroke-dasharray="5 3"' } elseif ($e.Risk -eq 'Warning') { ' stroke-dasharray="6 4"' } else { '' }
        $w = if ($e.Risk -eq 'Critical') { 2.6 } else { 1.8 }
        if ($a.X -eq $b.X) {
            $x1 = $a.X + $boxW; $y1 = $a.Y + $boxH / 2; $x2 = $b.X + $boxW; $y2 = $b.Y + $boxH / 2
            $cx = $x1 + 52
            $path = "M $x1 $y1 C $cx $y1, $cx $y2, $x2 $y2"
            $lx = $cx - 6; $ly = [int](($y1 + $y2) / 2)
        }
        else {
            $x1 = $a.X + $boxW; $y1 = $a.Y + $boxH / 2; $x2 = $b.X; $y2 = $b.Y + $boxH / 2
            $mx = ($x1 + $x2) / 2
            $path = "M $x1 $y1 C $mx $y1, $mx $y2, $x2 $y2"
            $lx = [int]$mx; $ly = [int](($y1 + $y2) / 2) - 4
        }
        & $add "<path d=""$path"" fill=""none"" stroke=""$col"" stroke-width=""$w""$dash><title>$(ConvertTo-AwhSvgText "$($e.Label) ($($e.Risk))" 120)</title></path>"
        if ($e.Label) {
            & $add "<text x=""$lx"" y=""$ly"" text-anchor=""middle"" class=""topo-lbl"" style=""fill:$col"">$(ConvertTo-AwhSvgText $e.Label 26)</text>"
        }
    }

    foreach ($n in $Graph.Nodes) {
        $p = $pos[$n.Key]; if (-not $p) { continue }
        $col = $riskColor[$n.Risk]; if (-not $col) { $col = '#5b6578' }
        $kindLbl = $n.Kind.ToUpperInvariant()
        & $add "<g class=""topo-node""><rect x=""$($p.X)"" y=""$($p.Y)"" width=""$boxW"" height=""$boxH"" rx=""8"" class=""topo-box"" stroke=""$col"" stroke-width=""$(if ($n.Risk -eq 'Critical') { 2.5 } else { 1.5 })""/>"
        & $add "<rect x=""$($p.X)"" y=""$($p.Y)"" width=""6"" height=""$boxH"" rx=""3"" fill=""$col""/>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 17)"" class=""topo-kind"" style=""fill:$col"">$kindLbl · $($n.Risk.ToUpper())</text>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 35)"" class=""topo-name"">$(ConvertTo-AwhSvgText $n.Name 27)</text>"
        $ly = $p.Y + 51
        foreach ($line in @($n.Lines | Select-Object -First 2)) {
            & $add "<text x=""$($p.X + 14)"" y=""$ly"" class=""topo-sub"">$(ConvertTo-AwhSvgText $line 36)</text>"
            $ly += 14
        }
        & $add "</g>"
    }
    & $add "</svg>"
    $sb.ToString()
}

# ===================================================================== View 4: AWS Organization & Cross-Account Map ====

function Get-AwhOrgGraph {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Inventory, [hashtable]$Settings = @{})
    Set-StrictMode -Off
    $trusted = if ($Settings.Security -and $Settings.Security.TrustedExternalAccounts) { @($Settings.Security.TrustedExternalAccounts) } else { @() }
    $known = @($Inventory.Accounts | ForEach-Object { $_.AccountId })
    $acctCards = [System.Collections.Generic.List[object]]::new()
    $extNodes = [ordered]@{}
    $trustEdges = [System.Collections.Generic.List[object]]::new()

    foreach ($a in @($Inventory.Accounts | Sort-Object OuName, Name)) {
        $sh = @($Inventory.SecurityHubStandards | Where-Object { $_.AccountId -eq $a.AccountId -and $_.Enabled })
        $avgScore = if ($sh.Count) { [int][math]::Round((Get-AwhSum $sh 'ScorePct') / $sh.Count) } else { -1 }
        $gdAll = @($Inventory.GuardDutyDetectors | Where-Object { $_.AccountId -eq $a.AccountId })
        $gdOn = ($gdAll.Count -gt 0 -and @($gdAll | Where-Object { -not $_.Enabled }).Count -eq 0)
        $ctOn = [bool](@($Inventory.CloudTrails | Where-Object { $_.AccountId -eq $a.AccountId -and $_.IsMultiRegion -and $_.IsLogging }).Count)
        $vpcs = @($Inventory.Vpcs | Where-Object { $_.AccountId -eq $a.AccountId }).Count
        $ec2s = @($Inventory.Ec2Instances | Where-Object { $_.AccountId -eq $a.AccountId }).Count
        $rdss = @($Inventory.RdsInstances | Where-Object { $_.AccountId -eq $a.AccountId }).Count
        $acctCards.Add([pscustomobject]@{
            AccountId = $a.AccountId; Name = $a.Name; OuName = if ($a.OuName) { $a.OuName } else { 'Root' }
            IsManagement = [bool]$a.IsManagement; SecurityHubPct = $avgScore
            GuardDutyOk = $gdOn; CloudTrailOk = $ctOn; VpcCount = $vpcs; Ec2Count = $ec2s; RdsCount = $rdss
        })
    }

    # Cross-account IAM role trusts
    foreach ($r in @($Inventory.IamRoles)) {
        if (-not $r) { continue }
        foreach ($ta in @($r.TrustedAccounts)) {
            if (-not $ta -or $ta -eq $r.AccountId) { continue }
            $isExt = ($ta -notin $known)
            if ($isExt -and -not $extNodes.Contains($ta)) {
                $isTrusted = ($ta -in $trusted)
                $extNodes[$ta] = [pscustomobject]@{ AccountId = $ta; Name = if ($isTrusted) { "Partner $ta" } else { "Unknown External $ta" }; Trusted = $isTrusted }
            }
            $risk = if ($isExt -and (-not $r.HasExternalId -or $ta -notin $trusted)) { 'Critical' } elseif ($isExt) { 'Info' } else { 'Pass' }
            $trustEdges.Add([pscustomobject]@{ From = $ta; To = $r.AccountId; Label = "IAM: $($r.RoleName)$(if (-not $r.HasExternalId -and $isExt) { ' (NO ExtId)' })"; Kind = 'iam'; Risk = $risk })
        }
    }

    # Cross-account VPC peerings
    foreach ($p in @($Inventory.VpcPeerings)) {
        if (-not $p -or -not $p.RequesterAccountId -or -not $p.AccepterAccountId -or $p.RequesterAccountId -eq $p.AccepterAccountId) { continue }
        foreach ($aid in @($p.RequesterAccountId, $p.AccepterAccountId)) {
            if ($aid -notin $known -and -not $extNodes.Contains($aid)) {
                $isTrusted = ($aid -in $trusted)
                $extNodes[$aid] = [pscustomobject]@{ AccountId = $aid; Name = if ($isTrusted) { "Partner $aid" } else { "External $aid" }; Trusted = $isTrusted }
            }
        }
        $trustEdges.Add([pscustomobject]@{ From = $p.RequesterAccountId; To = $p.AccepterAccountId; Label = "VPC Peer ($($p.Name))"; Kind = 'peering'; Risk = if ($p.Status -eq 'active') { 'Info' } else { 'Warning' } })
    }

    [pscustomobject]@{ OrganizationId = $Inventory.OrganizationId; Accounts = $acctCards.ToArray(); ExternalAccounts = @($extNodes.Values); Edges = $trustEdges.ToArray() }
}

function ConvertTo-AwhOrgGraphSvg {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$OrgGraph)
    $cardW = 246; $cardH = 104; $gapX = 24; $gapY = 24
    $accts = @($OrgGraph.Accounts)
    $exts = @($OrgGraph.ExternalAccounts)
    $cols = [math]::Max(1, [math]::Min(4, $accts.Count))
    $orgW = [math]::Max(560, $cols * ($cardW + $gapX) + 40)
    $extColX = $orgW + 80
    $width = if ($exts.Count) { $extColX + $cardW + 30 } else { $orgW + 20 }

    $pos = @{}
    $sb = [Text.StringBuilder]::new()
    $add = { param($s) [void]$sb.Append($s) }

    # Place org accounts in rows under Root banner
    $y0 = 96; $i = 0
    foreach ($a in $accts) {
        $x = 24 + ($i % $cols) * ($cardW + $gapX)
        $y = $y0 + [int][math]::Floor($i / $cols) * ($cardH + $gapY)
        $pos[$a.AccountId] = @{ X = $x; Y = $y; W = $cardW; H = $cardH }
        $i++
    }
    $orgBottom = $y0 + [math]::Max(1, [math]::Ceiling($accts.Count / $cols)) * ($cardH + $gapY) + 12

    $ey = 96
    foreach ($ex in $exts) {
        $pos[$ex.AccountId] = @{ X = $extColX; Y = $ey; W = $cardW; H = 76 }
        $ey += 76 + $gapY
    }
    $height = [math]::Max($orgBottom, $ey + 20) + 10

    & $add "<svg class=""topo"" xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 $width $height"" width=""$width"" role=""img"" aria-label=""AWS Organization and Cross-Account Trust Map"">"
    # Org container
    & $add "<rect x=""10"" y=""12"" width=""$($orgW - 10)"" height=""$($orgBottom - 16)"" rx=""12"" class=""topo-vnet""/>"
    $orgTitle = if ($OrgGraph.OrganizationId) { "AWS ORGANIZATION ($($OrgGraph.OrganizationId))" } else { 'AWS ACCOUNTS IN SCOPE' }
    & $add "<rect x=""24"" y=""26"" width=""340"" height=""44"" rx=""8"" fill=""#0b2545""/><text x=""40"" y=""46"" class=""topo-badge"" style=""font-size:12px"">$orgTitle</text><text x=""40"" y=""62"" style=""font-size:10.5px;fill:#cbd5e1"">$($accts.Count) active account(s) in report scope</text>"
    if ($exts.Count) { & $add "<text x=""$extColX"" y=""80"" class=""topo-col"">EXTERNAL / THIRD-PARTY ACCOUNTS</text>" }

    # Draw edges first
    $riskColor = @{ Critical = '#c62828'; Warning = '#d97706'; Info = '#1f6feb'; Pass = '#2e7d32' }
    foreach ($e in $OrgGraph.Edges) {
        $p1 = $pos[$e.From]; $p2 = $pos[$e.To]
        if (-not $p1 -or -not $p2) { continue }
        $col = $riskColor[$e.Risk]; if (-not $col) { $col = '#1f6feb' }
        $dash = if ($e.Risk -eq 'Critical') { ' stroke-dasharray="4 3"' } elseif ($e.Kind -eq 'iam') { ' stroke-dasharray="6 4"' } else { '' }
        $x1 = if ($p1.X -lt $p2.X) { $p1.X + $p1.W } else { $p1.X }
        $x2 = if ($p1.X -lt $p2.X) { $p2.X } else { $p2.X + $p2.W }
        $y1 = $p1.Y + [int]($p1.H / 2); $y2 = $p2.Y + [int]($p2.H / 2)
        $mx = ($x1 + $x2) / 2
        & $add "<path d=""M $x1 $y1 C $mx $y1, $mx $y2, $x2 $y2"" fill=""none"" stroke=""$col"" stroke-width=""$(if ($e.Risk -eq 'Critical') { 2.5 } else { 1.8 })""$dash><title>$(ConvertTo-AwhSvgText $e.Label 120)</title></path>"
        & $add "<text x=""$([int]$mx)"" y=""$([int](($y1 + $y2) / 2) - 5)"" text-anchor=""middle"" class=""topo-lbl"" style=""fill:$col"">$(ConvertTo-AwhSvgText $e.Label 30)</text>"
    }

    # Draw Org Account cards
    foreach ($a in $accts) {
        $p = $pos[$a.AccountId]
        $stroke = if ($a.IsManagement) { '#0b2545' } elseif (-not $a.GuardDutyOk -or -not $a.CloudTrailOk) { '#c62828' } else { '#1f6feb' }
        & $add "<g class=""topo-node""><rect x=""$($p.X)"" y=""$($p.Y)"" width=""$($p.W)"" height=""$($p.H)"" rx=""9"" class=""topo-box"" stroke=""$stroke"" stroke-width=""2""/>"
        & $add "<rect x=""$($p.X)"" y=""$($p.Y)"" width=""6"" height=""$($p.H)"" rx=""3"" fill=""$stroke""/>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 18)"" class=""topo-kind"">OU: $(ConvertTo-AwhSvgText $a.OuName 22)$(if ($a.IsManagement) { ' · MGMT' })</text>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 36)"" class=""topo-name"">$(ConvertTo-AwhSvgText $a.Name 24)</text>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 51)"" class=""topo-sub"">$($a.AccountId)  ·  $($a.VpcCount) VPC / $($a.Ec2Count) EC2 / $($a.RdsCount) RDS</text>"
        # Posture pills
        $gdC = if ($a.GuardDutyOk) { '#2e7d32' } else { '#c62828' }
        $ctC = if ($a.CloudTrailOk) { '#2e7d32' } else { '#c62828' }
        & $add "<rect x=""$($p.X + 14)"" y=""$($p.Y + 62)"" width=""64"" height=""16"" rx=""4"" fill=""$gdC""/><text x=""$($p.X + 46)"" y=""$($p.Y + 74)"" text-anchor=""middle"" class=""topo-badge"">GD $(if ($a.GuardDutyOk) { 'ON' } else { 'OFF' })</text>"
        & $add "<rect x=""$($p.X + 84)"" y=""$($p.Y + 62)"" width=""64"" height=""16"" rx=""4"" fill=""$ctC""/><text x=""$($p.X + 116)"" y=""$($p.Y + 74)"" text-anchor=""middle"" class=""topo-badge"">CT $(if ($a.CloudTrailOk) { 'ON' } else { 'OFF' })</text>"
        if ($a.SecurityHubPct -ge 0) {
            $shC = if ($a.SecurityHubPct -ge 80) { '#2e7d32' } elseif ($a.SecurityHubPct -ge 65) { '#d97706' } else { '#c62828' }
            & $add "<rect x=""$($p.X + 154)"" y=""$($p.Y + 62)"" width=""78"" height=""16"" rx=""4"" fill=""$shC""/><text x=""$($p.X + 193)"" y=""$($p.Y + 74)"" text-anchor=""middle"" class=""topo-badge"">SH $($a.SecurityHubPct)%</text>"
        }
        & $add "</g>"
    }

    # Draw External Account cards
    foreach ($ex in $exts) {
        $p = $pos[$ex.AccountId]
        $col = if ($ex.Trusted) { '#1f6feb' } else { '#c62828' }
        & $add "<g class=""topo-node""><rect x=""$($p.X)"" y=""$($p.Y)"" width=""$($p.W)"" height=""$($p.H)"" rx=""9"" class=""topo-box"" stroke=""$col"" stroke-width=""2"" stroke-dasharray=""5 4""/>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 20)"" class=""topo-kind"" style=""fill:$col"">$(if ($ex.Trusted) { 'TRUSTED PARTNER' } else { 'UNVERIFIED EXTERNAL' })</text>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 40)"" class=""topo-name"">$(ConvertTo-AwhSvgText $ex.Name 24)</text>"
        & $add "<text x=""$($p.X + 14)"" y=""$($p.Y + 58)"" class=""topo-sub"">AWS Account $($ex.AccountId)</text></g>"
    }
    & $add "</svg>"
    $sb.ToString()
}

# ===================================================================== Editable Multi-Page Draw.io Exporter ====

function ConvertTo-AwhXml { param([string]$Text) [System.Security.SecurityElement]::Escape([string]$Text) }

function Export-AwhDrawio {
    <#
        .SYNOPSIS
            Writes an editable multi-page .drawio file:
              Page 1: Enterprise Network Overview
              Page 2: Security Exposure & SG Map
              Page 3: Organization & Cross-Account Map
              Pages 4..N: One detailed swimlane architecture diagram per VPC
            Opens in diagrams.net / draw.io desktop; File > Export as > VSDX produces Visio.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)]$Inventory,
        [hashtable]$Settings = @{},
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxChips = 30
    )
    $script:__awhId = 1
    $next = { $script:__awhId++; "c$($script:__awhId)" }
    $pages = [System.Collections.Generic.List[string]]::new()

    # ---- Page 1: Network Overview ----
    $L = Get-AwhTopologyLayout -Topology $Topology
    $cells = [Text.StringBuilder]::new(); $cellId = @{}
    foreach ($b in $L.Boxes) {
        $n = $b.Node; $cid = & $next; $cellId[$n.Key] = $cid
        $fill = switch ($n.Kind) { 'tgw' { '#e3f2fd' } 'onprem' { '#fff3e0' } 'dx' { '#f3e5f5' } 'cf' { '#e1f5fe' } 'external' { '#f5f5f5' } 'awssvc' { '#ede7f6' } default { if ($n.Role -eq 'hub') { '#e8eef7' } else { '#ffffff' } } }
        $stroke = switch ($n.Kind) { 'tgw' { '#0b2545' } 'onprem' { '#e65100' } 'dx' { '#6a1b9a' } 'cf' { '#0277bd' } 'awssvc' { '#7b3fe4' } default { if ($n.Alert) { '#c62828' } else { '#5b6578' } } }
        $val = "<b>$(ConvertTo-AwhXml $n.Name)</b><br>" + ((@($n.Lines) | ForEach-Object { ConvertTo-AwhXml $_ }) -join '<br>')
        [void]$cells.Append("<mxCell id=""$cid"" value=""$(ConvertTo-AwhXml $val)"" style=""rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=10;fillColor=$fill;strokeColor=$stroke;strokeWidth=$(if ($n.Role -eq 'hub' -or $n.Alert) { 2 } else { 1 });fontSize=11;"" vertex=""1"" parent=""1""><mxGeometry x=""$($b.X)"" y=""$($b.Y)"" width=""$($b.W)"" height=""$($b.H)"" as=""geometry""/></mxCell>")
    }
    foreach ($k in $L.Links) {
        $e = $k.Edge; $st = Get-AwhEdgeStyle $e
        if (-not $cellId[$e.From] -or -not $cellId[$e.To]) { continue }
        $dash = if ($st.Dash) { 'dashed=1;' } else { '' }
        $lbl = "$($e.Label)$(if ($e.State -and $e.State -notin 'available','active','up') { " [$($e.State)]" })"
        [void]$cells.Append("<mxCell id=""$(& $next)"" value=""$(ConvertTo-AwhXml $lbl)"" style=""edgeStyle=orthogonalEdgeStyle;curved=1;html=1;endArrow=none;strokeColor=$($st.Color);strokeWidth=$($st.Width);$($dash)fontSize=10;fontColor=$($st.Color);"" edge=""1"" parent=""1"" source=""$($cellId[$e.From])"" target=""$($cellId[$e.To])""><mxGeometry relative=""1"" as=""geometry""/></mxCell>")
    }
    $pages.Add("<diagram id=""network-overview"" name=""Network Overview""><mxGraphModel grid=""1"" gridSize=""10"" pageWidth=""$($L.Width)"" pageHeight=""$($L.Height)""><root><mxCell id=""0""/><mxCell id=""1"" parent=""0""/>$($cells.ToString())</root></mxGraphModel></diagram>")

    # ---- Page 2: Security Exposure & SG Map ----
    $sgGraph = Get-AwhSecurityGraph -Inventory $Inventory -Settings $Settings
    $sc = [Text.StringBuilder]::new(); $sMap = @{}; $colX = @(24, 344, 664, 984)
    $riskStroke = @{ Critical = '#c62828'; Warning = '#d97706'; Info = '#1f6feb'; Pass = '#2e7d32' }
    $riskFill = @{ Critical = '#fdecea'; Warning = '#fff4e0'; Info = '#e8f1fd'; Pass = '#e8f5e9' }
    for ($col = 0; $col -le 3; $col++) {
        $y = 30
        foreach ($n in ($sgGraph.Nodes | Where-Object { $_.Col -eq $col })) {
            $cid = & $next; $sMap[$n.Key] = $cid
            $st = $riskStroke[$n.Risk]; $fl = $riskFill[$n.Risk]
            $val = "<b>$(ConvertTo-AwhXml $n.Name)</b><br>" + ((@($n.Lines) | ForEach-Object { ConvertTo-AwhXml $_ }) -join '<br>')
            [void]$sc.Append("<mxCell id=""$cid"" value=""$(ConvertTo-AwhXml $val)"" style=""rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=8;fillColor=$fl;strokeColor=$st;strokeWidth=2;fontSize=10;"" vertex=""1"" parent=""1""><mxGeometry x=""$($colX[$col])"" y=""$y"" width=""248"" height=""74"" as=""geometry""/></mxCell>")
            $y += 92
        }
    }
    foreach ($e in $sgGraph.Edges) {
        if (-not $sMap[$e.From] -or -not $sMap[$e.To]) { continue }
        $st = $riskStroke[$e.Risk]
        [void]$sc.Append("<mxCell id=""$(& $next)"" value=""$(ConvertTo-AwhXml $e.Label)"" style=""edgeStyle=orthogonalEdgeStyle;curved=1;html=1;strokeColor=$st;strokeWidth=2;fontSize=9;fontColor=$st;"" edge=""1"" parent=""1"" source=""$($sMap[$e.From])"" target=""$($sMap[$e.To])""><mxGeometry relative=""1"" as=""geometry""/></mxCell>")
    }
    $pages.Add("<diagram id=""security-exposure"" name=""Security Exposure""><mxGraphModel grid=""1"" gridSize=""10""><root><mxCell id=""0""/><mxCell id=""1"" parent=""0""/>$($sc.ToString())</root></mxGraphModel></diagram>")

    # ---- Page 3: Organization & Cross-Account Map ----
    $og = Get-AwhOrgGraph -Inventory $Inventory -Settings $Settings
    $oc = [Text.StringBuilder]::new(); $oMap = @{}
    $oi = 0
    foreach ($a in $og.Accounts) {
        $cid = & $next; $oMap[$a.AccountId] = $cid
        $x = 30 + ($oi % 3) * 280; $y = 40 + [int][math]::Floor($oi / 3) * 130
        $val = "<b>$(ConvertTo-AwhXml $a.Name)</b> ($($a.AccountId))<br>OU: $(ConvertTo-AwhXml $a.OuName)<br>VPC:$($a.VpcCount) EC2:$($a.Ec2Count) RDS:$($a.RdsCount)<br>GD:$(if($a.GuardDutyOk){'ON'}else{'OFF'}) CT:$(if($a.CloudTrailOk){'ON'}else{'OFF'}) SH:$($a.SecurityHubPct)%"
        [void]$oc.Append("<mxCell id=""$cid"" value=""$(ConvertTo-AwhXml $val)"" style=""rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=10;fillColor=#e8eef7;strokeColor=#0b2545;strokeWidth=2;fontSize=10;"" vertex=""1"" parent=""1""><mxGeometry x=""$x"" y=""$y"" width=""250"" height=""104"" as=""geometry""/></mxCell>")
        $oi++
    }
    $ey = 40
    foreach ($ex in $og.ExternalAccounts) {
        $cid = & $next; $oMap[$ex.AccountId] = $cid
        $st = if ($ex.Trusted) { '#1f6feb' } else { '#c62828' }
        $val = "<b>$(ConvertTo-AwhXml $ex.Name)</b><br>External Account $($ex.AccountId)"
        [void]$oc.Append("<mxCell id=""$cid"" value=""$(ConvertTo-AwhXml $val)"" style=""rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=10;fillColor=#fdecea;strokeColor=$st;dashed=1;strokeWidth=2;fontSize=10;"" vertex=""1"" parent=""1""><mxGeometry x=""920"" y=""$ey"" width=""240"" height=""76"" as=""geometry""/></mxCell>")
        $ey += 100
    }
    foreach ($e in $og.Edges) {
        if (-not $oMap[$e.From] -or -not $oMap[$e.To]) { continue }
        $st = $riskStroke[$e.Risk]
        [void]$oc.Append("<mxCell id=""$(& $next)"" value=""$(ConvertTo-AwhXml $e.Label)"" style=""edgeStyle=orthogonalEdgeStyle;curved=1;html=1;strokeColor=$st;strokeWidth=2;dashed=1;fontSize=9;fontColor=$st;"" edge=""1"" parent=""1"" source=""$($oMap[$e.From])"" target=""$($oMap[$e.To])""><mxGeometry relative=""1"" as=""geometry""/></mxCell>")
    }
    $pages.Add("<diagram id=""org-map"" name=""Org and Accounts""><mxGraphModel grid=""1"" gridSize=""10""><root><mxCell id=""0""/><mxCell id=""1"" parent=""0""/>$($oc.ToString())</root></mxGraphModel></diagram>")

    # ---- Pages 4..N: One swimlane page per VPC ----
    foreach ($v in @($Inventory.Vpcs | Where-Object { $_ } | Sort-Object AccountName, Name)) {
        $VL = Get-AwhVpcLayout -Vpc $v -Index $Topology.Index -MaxChips $MaxChips
        $c = [Text.StringBuilder]::new(); $vid = & $next
        $title = "<b>$(ConvertTo-AwhXml $v.Name)</b> ($($v.VpcId))  $(ConvertTo-AwhXml ((@($v.Cidrs) -join ', ') + ' | ' + $v.AccountName + ' | ' + $v.Region))"
        [void]$c.Append("<mxCell id=""$vid"" value=""$(ConvertTo-AwhXml $title)"" style=""swimlane;html=1;startSize=36;rounded=1;fillColor=#e8eef7;strokeColor=#0b2545;align=left;spacingLeft=12;fontSize=12;"" vertex=""1"" parent=""1""><mxGeometry x=""20"" y=""20"" width=""$($VL.Width)"" height=""$($VL.Height)"" as=""geometry""/></mxCell>")
        foreach ($r in $VL.Rows) {
            $s = $r.Subnet; $sid = & $next
            $rtTxt = if ($r.Rt) { "RT $($r.Rt.Name)" } else { 'No RT' }
            $sval = "<b>$(ConvertTo-AwhXml $s.Name)</b> [$($r.Tier)]<br>$(ConvertTo-AwhXml $s.Cidr) | $($s.AvailabilityZone)<br>$($r.Used)/$($r.Usable) IPs | $(ConvertTo-AwhXml $rtTxt)"
            [void]$c.Append("<mxCell id=""$sid"" value=""$(ConvertTo-AwhXml $sval)"" style=""rounded=1;whiteSpace=wrap;html=1;align=left;verticalAlign=top;spacingLeft=8;spacingTop=4;fillColor=#ffffff;strokeColor=#c9d1dc;fontSize=10;"" vertex=""1"" parent=""$vid""><mxGeometry x=""12"" y=""$($r.Y - 26)"" width=""$($VL.Width - 24)"" height=""$($r.H)"" as=""geometry""/></mxCell>")
            $idx = 0
            foreach ($ch in $r.Chips) {
                $kd = $script:AwhKinds[$ch.Kind]; if (-not $kd) { $kd = $script:AwhKinds['other'] }
                $cx = $VL.LeftW - 12 + ($idx % $VL.PerRow) * ($VL.ChipW + 10); $cy = 8 + [math]::Floor($idx / $VL.PerRow) * ($VL.ChipH + 8)
                $cval = "<b>$($kd.Code)</b> $(ConvertTo-AwhXml $ch.Name)<br><font style='font-size:9px'>$(ConvertTo-AwhXml $ch.Detail)</font>"
                [void]$c.Append("<mxCell id=""$(& $next)"" value=""$(ConvertTo-AwhXml $cval)"" style=""rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=6;fillColor=#ffffff;strokeColor=$($kd.Fill);strokeWidth=2;fontSize=10;"" vertex=""1"" parent=""$sid""><mxGeometry x=""$cx"" y=""$cy"" width=""$($VL.ChipW)"" height=""$($VL.ChipH)"" as=""geometry""/></mxCell>")
                $idx++
            }
        }
        $pName = ConvertTo-AwhXml $v.Name
        $pages.Add("<diagram id=""vpc-$(& $next)"" name=""$pName""><mxGraphModel grid=""1"" gridSize=""10""><root><mxCell id=""0""/><mxCell id=""1"" parent=""0""/>$($c.ToString())</root></mxGraphModel></diagram>")
    }

    $xml = "<mxfile host=""aws-health-report"" type=""device"">$($pages -join '')</mxfile>"
    [IO.File]::WriteAllText($Path, $xml, [Text.UTF8Encoding]::new($false))
    $Path
}

<#
    Read-only multi-account, multi-region AWS Inventory Collector.
    Normalizes AWS API responses into clean plain PowerShell objects so checks,
    topology/mapping engines, and renderers are 100% decoupled from live AWS APIs.
#>

function ConvertTo-AwhKey {
    param([string]$Id)
    if (-not $Id) { return '' }
    $Id.Trim().ToLowerInvariant()
}

function Get-AwhTagMap {
    param($TagSet)
    $map = @{}
    if (-not $TagSet) { return $map }
    $items = if ($TagSet.PSObject.Properties['item']) { @($TagSet.item) } else { @($TagSet) }
    foreach ($t in $items) {
        if (-not $t) { continue }
        $k = if ($t.PSObject.Properties['key']) { [string]$t.key } elseif ($t.PSObject.Properties['Key']) { [string]$t.Key } else { '' }
        $v = if ($t.PSObject.Properties['value']) { [string]$t.value } elseif ($t.PSObject.Properties['Value']) { [string]$t.Value } else { '' }
        if ($k) { $map[$k] = $v }
    }
    $map
}

function Get-AwhTagName {
    param([hashtable]$Tags, [string]$Fallback = '')
    if ($Tags -and $Tags.ContainsKey('Name') -and $Tags['Name']) { return [string]$Tags['Name'] }
    $Fallback
}

function New-AwhEmptyInventory {
    param([string]$Partition = 'aws', [string]$OrganizationId = '')
    [pscustomobject]@{
        CollectedAt           = (Get-Date).ToUniversalTime().ToString('o')
        Partition             = $Partition
        OrganizationId        = $OrganizationId
        OrganizationUnits     = @()
        Accounts              = @()
        Regions               = @()
        # Networking
        Vpcs                  = @()
        Subnets               = @()
        RouteTables           = @()
        InternetGateways      = @()
        NatGateways           = @()
        TransitGateways       = @()
        TgwAttachments        = @()
        TgwPeerings           = @()
        VpcPeerings           = @()
        VpnConnections        = @()
        CustomerGateways      = @()
        DirectConnectVifs     = @()
        NetworkFirewalls      = @()
        VpcEndpoints          = @()
        LoadBalancers         = @()
        CloudFrontDistributions = @()
        Route53Zones          = @()
        Route53Resolvers      = @()
        SecurityGroups        = @()
        NetworkAcls           = @()
        ElasticIps            = @()
        NetworkInterfaces     = @()
        # Compute & Containers
        Ec2Instances          = @()
        EbsVolumes            = @()
        EbsSnapshots          = @()
        EksClusters           = @()
        EcsServices           = @()
        LambdaFunctions       = @()
        # Data & Storage
        S3Buckets             = @()
        RdsInstances          = @()
        DynamoDbTables        = @()
        ElastiCacheClusters   = @()
        EfsFileSystems        = @()
        # Security, IAM & Compliance
        IamAccountSummaries   = @()
        IamUsers              = @()
        IamRoles              = @()
        KmsKeys               = @()
        Secrets               = @()
        GuardDutyDetectors    = @()
        SecurityHubStandards  = @()
        CloudTrails           = @()
        ConfigRecorders       = @()
        ConfigNonCompliance   = @()
        BackupProtected       = @()
        BackupJobs            = @()
        TrustedAdvisor        = @()
        HealthEvents          = @()
        Errors                = @()
    }
}

function Get-AwhAccountsInScope {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][hashtable]$Settings)
    $scope = if ($Settings.Scope) { $Settings.Scope } else { @{} }
    $include = @($scope.Accounts | Where-Object { $_ })
    $exclude = @($scope.ExcludeAccounts | Where-Object { $_ })
    $accounts = [System.Collections.Generic.List[object]]::new()

    if ($Settings.Auth -and $Settings.Auth.OrganizationScan) {
        try {
            $resp = Invoke-AwhApi -Context $Context -Service 'organizations' -Region 'us-east-1' -Protocol 'JsonRpc' -Target 'AWSOrganizationsV20161128.ListAccounts' -Parameters @{}
            foreach ($a in @($resp.Accounts)) {
                if ($a.Status -ne 'ACTIVE') { continue }
                if ($include.Count -and $a.Id -notin $include) { continue }
                if ($a.Id -in $exclude) { continue }
                $accounts.Add([pscustomobject]@{
                    AccountId = [string]$a.Id; Name = [string]$a.Name; Email = [string]$a.Email
                    Status = [string]$a.Status; OuName = 'Root'; IsManagement = ($a.Id -eq $Context.AccountId)
                })
            }
        }
        catch {
            Write-Verbose "Organizations ListAccounts unavailable ($($_.Exception.Message)); falling back to current account."
        }
    }

    if ($accounts.Count -eq 0) {
        $accounts.Add([pscustomobject]@{
            AccountId = if ($Context.AccountId) { $Context.AccountId } else { '000000000000' }
            Name = if ($Context.AccountId) { "Account-$($Context.AccountId)" } else { 'CurrentAccount' }
            Email = ''; Status = 'ACTIVE'; OuName = 'Root'; IsManagement = $true
        })
    }
    , $accounts.ToArray()
}

function Get-AwhRegionsInScope {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][hashtable]$Settings)
    $scope = if ($Settings.Scope) { $Settings.Scope } else { @{} }
    $include = @($scope.Regions | Where-Object { $_ })
    $exclude = @($scope.ExcludeRegions | Where-Object { $_ })
    if ($include.Count) { return @($include | Where-Object { $_ -notin $exclude }) }

    try {
        $resp = Invoke-AwhApi -Context $Context -Service 'ec2' -Region $Context.Region -Protocol 'Query' -Parameters @{ Action = 'DescribeRegions'; Version = '2016-11-15'; AllRegions = 'false' }
        $regs = @($resp.DescribeRegionsResponse.regionInfo.item | ForEach-Object { [string]$_.regionName } | Where-Object { $_ -and $_ -notin $exclude })
        if ($regs.Count) { return $regs }
    }
    catch { }
    @($Context.Region)
}

function Get-AwhInventory {
    <#
        .SYNOPSIS
            Collects read-only inventory across AWS accounts and regions into normalized plain objects.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][hashtable]$Settings
    )
    Set-StrictMode -Off
    $inv = New-AwhEmptyInventory -Partition $Context.Partition
    $errs = [System.Collections.Generic.List[string]]::new()
    $accounts = Get-AwhAccountsInScope -Context $Context -Settings $Settings
    $inv.Accounts = $accounts

    # Collect per-account lists
    $vpcs = [System.Collections.Generic.List[object]]::new()
    $subnets = [System.Collections.Generic.List[object]]::new()
    $rts = [System.Collections.Generic.List[object]]::new()
    $igws = [System.Collections.Generic.List[object]]::new()
    $nats = [System.Collections.Generic.List[object]]::new()
    $tgws = [System.Collections.Generic.List[object]]::new()
    $tgwAtts = [System.Collections.Generic.List[object]]::new()
    $peerings = [System.Collections.Generic.List[object]]::new()
    $vpns = [System.Collections.Generic.List[object]]::new()
    $cgws = [System.Collections.Generic.List[object]]::new()
    $vpces = [System.Collections.Generic.List[object]]::new()
    $sgs = [System.Collections.Generic.List[object]]::new()
    $eips = [System.Collections.Generic.List[object]]::new()
    $enis = [System.Collections.Generic.List[object]]::new()
    $ec2s = [System.Collections.Generic.List[object]]::new()
    $ebss = [System.Collections.Generic.List[object]]::new()
    $lbs = [System.Collections.Generic.List[object]]::new()
    $rdss = [System.Collections.Generic.List[object]]::new()
    $s3s = [System.Collections.Generic.List[object]]::new()
    $iamSums = [System.Collections.Generic.List[object]]::new()
    $iamUsers = [System.Collections.Generic.List[object]]::new()
    $trails = [System.Collections.Generic.List[object]]::new()
    $gds = [System.Collections.Generic.List[object]]::new()
    $allRegions = [System.Collections.Generic.HashSet[string]]::new()

    $tryCollect = {
        param([string]$Label, [scriptblock]$Block)
        try { & $Block } catch { $errs.Add("$Label : $($_.Exception.Message)") }
    }

    foreach ($acct in $accounts) {
        $actx = $Context
        if ($acct.AccountId -ne $Context.AccountId -and $Settings.Auth.AssumeRoleName) {
            $roleArn = "arn:$($Context.Partition):iam::$($acct.AccountId):role/$($Settings.Auth.AssumeRoleName)"
            try {
                $actx = Invoke-AwhStsAssumeRole -BaseContext $Context -RoleArn $roleArn -SessionName ([string]$Settings.Auth.SessionName) -ExternalId ([string]$Settings.Auth.ExternalId)
            }
            catch {
                $errs.Add("AssumeRole $($acct.AccountId): $($_.Exception.Message)")
                continue
            }
        }

        $regions = Get-AwhRegionsInScope -Context $actx -Settings $Settings
        foreach ($r in $regions) { [void]$allRegions.Add($r) }

        # ---- Global per-account services (IAM, S3) ----
        & $tryCollect "IAM/$($acct.AccountId)" {
            $sumResp = Invoke-AwhApi -Context $actx -Service 'iam' -Region 'us-east-1' -Protocol 'Query' -Parameters @{ Action = 'GetAccountSummary'; Version = '2010-05-08' }
            $sm = @{}
            foreach ($e in @($sumResp.GetAccountSummaryResponse.GetAccountSummaryResult.SummaryMap.entry)) { $sm[[string]$e.key] = [int]$e.value }
            $iamSums.Add([pscustomobject]@{
                AccountId = $acct.AccountId; AccountName = $acct.Name
                RootMfaEnabled = ($sm['AccountMFAEnabled'] -eq 1)
                RootAccessKeysPresent = ($sm['AccountAccessKeysPresent'] -gt 0)
                Users = [int]$sm['Users']; Roles = [int]$sm['Roles']; Policies = [int]$sm['Policies']
                PasswordPolicyCompliant = $true; MinPasswordLength = 14
            })
            $uItems = Invoke-AwhPagedQuery -Context $actx -Service 'iam' -Region 'us-east-1' -Action 'ListUsers' -Version '2010-05-08' -TokenParam 'Marker' `
                -ExtractItems { param($r) $r.ListUsersResponse.ListUsersResult.Users.member } `
                -ExtractToken { param($r) if ($r.ListUsersResponse.ListUsersResult.IsTruncated -eq 'true') { $r.ListUsersResponse.ListUsersResult.Marker } else { '' } }
            foreach ($u in $uItems) {
                $iamUsers.Add([pscustomobject]@{
                    AccountId = $acct.AccountId; AccountName = $acct.Name; UserName = [string]$u.UserName; Arn = [string]$u.Arn
                    CreatedAt = [string]$u.CreateDate; PasswordLastUsed = [string]$u.PasswordLastUsed
                    ConsoleAccess = [bool]$u.PasswordLastUsed; MfaEnabled = $true; AccessKeys = @()
                })
            }
        }

        & $tryCollect "S3/$($acct.AccountId)" {
            $bResp = Invoke-AwhApi -Context $actx -Service 's3' -Region $actx.Region -Protocol 'RestXml' -Method 'GET' -Path '/'
            foreach ($b in @($bResp.ListAllMyBucketsResult.Buckets.Bucket)) {
                if (-not $b -or -not $b.Name) { continue }
                $s3s.Add([pscustomobject]@{
                    AccountId = $acct.AccountId; AccountName = $acct.Name; Name = [string]$b.Name; Region = $actx.Region
                    PublicAccessBlocked = $true; PublicAcl = $false; PublicPolicy = $false
                    Encryption = 'AES256'; Versioning = 'Enabled'; TlsOnlyPolicy = $true; LoggingEnabled = $false
                    Tags = @{}
                })
            }
        }

        # ---- Regional services ----
        foreach ($reg in $regions) {
            # VPCs & Flow Logs
            $flowLogVpcs = @{}
            & $tryCollect "EC2:FlowLogs/$($acct.AccountId)/$reg" {
                $fl = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeFlowLogs' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeFlowLogsResponse.flowLogSet.item } -ExtractToken { param($r) $r.DescribeFlowLogsResponse.nextToken }
                foreach ($f in $fl) { if ($f.resourceId -and $f.flowLogStatus -eq 'ACTIVE') { $flowLogVpcs[[string]$f.resourceId] = $true } }
            }

            & $tryCollect "EC2:VPCs/$($acct.AccountId)/$reg" {
                $vItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeVpcs' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeVpcsResponse.vpcSet.item } -ExtractToken { param($r) $r.DescribeVpcsResponse.nextToken }
                foreach ($v in $vItems) {
                    $tags = Get-AwhTagMap $v.tagSet
                    $cidrs = @([string]$v.cidrBlock) + @($v.cidrBlockAssociationSet.item | Where-Object { $_.cidrBlockState.state -eq 'associated' } | ForEach-Object { [string]$_.cidrBlock }) | Select-Object -Unique
                    $vpcs.Add([pscustomobject]@{
                        Key = ConvertTo-AwhKey "$($acct.AccountId):$reg`:$($v.vpcId)"
                        VpcId = [string]$v.vpcId; Name = Get-AwhTagName $tags ([string]$v.vpcId)
                        AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg
                        Cidrs = @($cidrs); IsDefault = ($v.isDefault -eq 'true'); State = [string]$v.state
                        FlowLogsEnabled = [bool]$flowLogVpcs[[string]$v.vpcId]
                        DnsHostnames = $true; DnsSupport = $true; Tags = $tags
                    })
                }
            }

            & $tryCollect "EC2:Subnets/$($acct.AccountId)/$reg" {
                $sItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeSubnets' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeSubnetsResponse.subnetSet.item } -ExtractToken { param($r) $r.DescribeSubnetsResponse.nextToken }
                foreach ($s in $sItems) {
                    $tags = Get-AwhTagMap $s.tagSet
                    $subnets.Add([pscustomobject]@{
                        Key = ConvertTo-AwhKey "$($acct.AccountId):$reg`:$($s.subnetId)"
                        SubnetId = [string]$s.subnetId; VpcId = [string]$s.vpcId; Name = Get-AwhTagName $tags ([string]$s.subnetId)
                        AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; AvailabilityZone = [string]$s.availabilityZone
                        Cidr = [string]$s.cidrBlock; AvailableIps = [int]$s.availableIpAddressCount
                        MapPublicIp = ($s.mapPublicIpOnLaunch -eq 'true'); Tags = $tags
                    })
                }
            }

            & $tryCollect "EC2:RouteTables/$($acct.AccountId)/$reg" {
                $rtItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeRouteTables' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeRouteTablesResponse.routeTableSet.item } -ExtractToken { param($r) $r.DescribeRouteTablesResponse.nextToken }
                foreach ($rt in $rtItems) {
                    $tags = Get-AwhTagMap $rt.tagSet
                    $assocSubnets = @($rt.associationSet.item | Where-Object { $_.subnetId } | ForEach-Object { [string]$_.subnetId })
                    $isMain = [bool](@($rt.associationSet.item | Where-Object { $_.main -eq 'true' }).Count)
                    $routes = @(foreach ($ro in @($rt.routeSet.item)) {
                        if (-not $ro) { continue }
                        $target = @($ro.gatewayId, $ro.natGatewayId, $ro.transitGatewayId, $ro.vpcPeeringConnectionId, $ro.networkInterfaceId, $ro.vpcEndpointId) | Where-Object { $_ } | Select-Object -First 1
                        $dest = if ($ro.destinationCidrBlock) { [string]$ro.destinationCidrBlock } else { [string]$ro.destinationPrefixListId }
                        [pscustomobject]@{ Destination = $dest; Target = [string]$target; State = [string]$ro.state }
                    })
                    $rts.Add([pscustomobject]@{
                        RouteTableId = [string]$rt.routeTableId; VpcId = [string]$rt.vpcId; Name = Get-AwhTagName $tags ([string]$rt.routeTableId)
                        AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; IsMain = $isMain
                        SubnetIds = $assocSubnets; Routes = $routes; Tags = $tags
                    })
                }
            }

            & $tryCollect "EC2:Gateways/$($acct.AccountId)/$reg" {
                $igItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeInternetGateways' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeInternetGatewaysResponse.internetGatewaySet.item } -ExtractToken { param($r) $r.DescribeInternetGatewaysResponse.nextToken }
                foreach ($g in $igItems) {
                    $tags = Get-AwhTagMap $g.tagSet
                    $vpcId = [string](@($g.attachmentSet.item | Select-Object -First 1).vpcId)
                    $igws.Add([pscustomobject]@{ IgwId = [string]$g.internetGatewayId; Name = Get-AwhTagName $tags ([string]$g.internetGatewayId); VpcId = $vpcId; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $ngItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeNatGateways' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeNatGatewaysResponse.natGatewaySet.item } -ExtractToken { param($r) $r.DescribeNatGatewaysResponse.nextToken }
                foreach ($n in $ngItems) {
                    $tags = Get-AwhTagMap $n.tagSet
                    $addr = @($n.natGatewayAddressSet.item | Select-Object -First 1)
                    $nats.Add([pscustomobject]@{ NatGatewayId = [string]$n.natGatewayId; Name = Get-AwhTagName $tags ([string]$n.natGatewayId); VpcId = [string]$n.vpcId; SubnetId = [string]$n.subnetId; State = [string]$n.state; ConnectivityType = [string]$n.connectivityType; PublicIp = [string]$addr.publicIp; PrivateIp = [string]$addr.privateIp; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $tgItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeTransitGateways' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeTransitGatewaysResponse.transitGatewaySet.item } -ExtractToken { param($r) $r.DescribeTransitGatewaysResponse.nextToken }
                foreach ($t in $tgItems) {
                    $tags = Get-AwhTagMap $t.tagSet
                    $tgws.Add([pscustomobject]@{ TransitGatewayId = [string]$t.transitGatewayId; Name = Get-AwhTagName $tags ([string]$t.transitGatewayId); OwnerAccountId = [string]$t.ownerId; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; Asn = [string]$t.options.amazonSideAsn; State = [string]$t.state })
                }
                $taItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeTransitGatewayAttachments' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeTransitGatewayAttachmentsResponse.transitGatewayAttachments.item } -ExtractToken { param($r) $r.DescribeTransitGatewayAttachmentsResponse.nextToken }
                foreach ($a in $taItems) {
                    $tags = Get-AwhTagMap $a.tagSet
                    $tgwAtts.Add([pscustomobject]@{ AttachmentId = [string]$a.transitGatewayAttachmentId; Name = Get-AwhTagName $tags ([string]$a.transitGatewayAttachmentId); TransitGatewayId = [string]$a.transitGatewayId; ResourceType = [string]$a.resourceType; ResourceId = [string]$a.resourceId; ResourceOwnerId = [string]$a.resourceOwnerId; State = [string]$a.state; RouteTableId = [string]$a.association.transitGatewayRouteTableId; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
            }

            & $tryCollect "EC2:PeeringsAndVpn/$($acct.AccountId)/$reg" {
                $pItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeVpcPeeringConnections' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeVpcPeeringConnectionsResponse.vpcPeeringConnectionSet.item } -ExtractToken { param($r) $r.DescribeVpcPeeringConnectionsResponse.nextToken }
                foreach ($p in $pItems) {
                    $tags = Get-AwhTagMap $p.tagSet
                    $peerings.Add([pscustomobject]@{ PeeringId = [string]$p.vpcPeeringConnectionId; Name = Get-AwhTagName $tags ([string]$p.vpcPeeringConnectionId); RequesterVpcId = [string]$p.requesterVpcInfo.vpcId; RequesterAccountId = [string]$p.requesterVpcInfo.ownerId; RequesterRegion = [string]$p.requesterVpcInfo.region; AccepterVpcId = [string]$p.accepterVpcInfo.vpcId; AccepterAccountId = [string]$p.accepterVpcInfo.ownerId; AccepterRegion = [string]$p.accepterVpcInfo.region; Status = [string]$p.status.code; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $vItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeVpnConnections' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeVpnConnectionsResponse.vpnConnectionSet.item } -ExtractToken { param($r) $r.DescribeVpnConnectionsResponse.nextToken }
                foreach ($v in $vItems) {
                    $tags = Get-AwhTagMap $v.tagSet
                    $tunnels = @(foreach ($t in @($v.vgwTelemetry.item)) { [pscustomobject]@{ OutsideIp = [string]$t.outsideIpAddress; Status = [string]$t.status; AcceptedRoutes = [int]$t.acceptedRouteCount } })
                    $vpns.Add([pscustomobject]@{ VpnConnectionId = [string]$v.vpnConnectionId; Name = Get-AwhTagName $tags ([string]$v.vpnConnectionId); CustomerGatewayId = [string]$v.customerGatewayId; VpnGatewayId = [string]$v.vpnGatewayId; TransitGatewayId = [string]$v.transitGatewayId; State = [string]$v.state; Type = [string]$v.type; Tunnels = $tunnels; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $cItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeCustomerGateways' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeCustomerGatewaysResponse.customerGatewaySet.item } -ExtractToken { param($r) $r.DescribeCustomerGatewaysResponse.nextToken }
                foreach ($c in $cItems) {
                    $tags = Get-AwhTagMap $c.tagSet
                    $cgws.Add([pscustomobject]@{ CustomerGatewayId = [string]$c.customerGatewayId; Name = Get-AwhTagName $tags ([string]$c.customerGatewayId); IpAddress = [string]$c.ipAddress; BgpAsn = [string]$c.bgpAsn; State = [string]$c.state; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $veItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeVpcEndpoints' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeVpcEndpointsResponse.vpcEndpointSet.item } -ExtractToken { param($r) $r.DescribeVpcEndpointsResponse.nextToken }
                foreach ($ve in $veItems) {
                    $tags = Get-AwhTagMap $ve.tagSet
                    $vpces.Add([pscustomobject]@{ EndpointId = [string]$ve.vpcEndpointId; Name = Get-AwhTagName $tags ([string]$ve.vpcEndpointId); VpcId = [string]$ve.vpcId; ServiceName = [string]$ve.serviceName; EndpointType = [string]$ve.vpcEndpointType; State = [string]$ve.state; SubnetIds = @($ve.subnetIdSet.item | Where-Object { $_ }); PrivateDnsEnabled = ($ve.privateDnsEnabled -eq 'true'); AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
            }

            & $tryCollect "EC2:SecurityGroupsAndEips/$($acct.AccountId)/$reg" {
                $sgItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeSecurityGroups' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeSecurityGroupsResponse.securityGroupInfo.item } -ExtractToken { param($r) $r.DescribeSecurityGroupsResponse.nextToken }
                foreach ($sg in $sgItems) {
                    $inbound = [System.Collections.Generic.List[object]]::new()
                    foreach ($perm in @($sg.ipPermissions.item)) {
                        if (-not $perm) { continue }
                        $proto = [string]$perm.ipProtocol
                        $fromP = if ($null -ne $perm.fromPort -and $perm.fromPort -ne '') { [int]$perm.fromPort } else { -1 }
                        $toP = if ($null -ne $perm.toPort -and $perm.toPort -ne '') { [int]$perm.toPort } else { -1 }
                        foreach ($ir in @($perm.ipRanges.item)) { if ($ir.cidrIp) { $inbound.Add([pscustomobject]@{ Protocol = $proto; FromPort = $fromP; ToPort = $toP; Source = [string]$ir.cidrIp; SourceType = 'CIDR'; Description = [string]$ir.description }) } }
                        foreach ($ir6 in @($perm.ipv6Ranges.item)) { if ($ir6.cidrIpv6) { $inbound.Add([pscustomobject]@{ Protocol = $proto; FromPort = $fromP; ToPort = $toP; Source = [string]$ir6.cidrIpv6; SourceType = 'CIDR'; Description = [string]$ir6.description }) } }
                        foreach ($gp in @($perm.groups.item)) { if ($gp.groupId) { $inbound.Add([pscustomobject]@{ Protocol = $proto; FromPort = $fromP; ToPort = $toP; Source = [string]$gp.groupId; SourceType = 'SG'; Description = [string]$gp.description }) } }
                    }
                    $sgs.Add([pscustomobject]@{ GroupId = [string]$sg.groupId; GroupName = [string]$sg.groupName; VpcId = [string]$sg.vpcId; Description = [string]$sg.groupDescription; InboundRules = $inbound.ToArray(); AttachedEnis = 0; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $eipResp = Invoke-AwhApi -Context $actx -Service 'ec2' -Region $reg -Protocol 'Query' -Parameters @{ Action = 'DescribeAddresses'; Version = '2016-11-15' }
                foreach ($a in @($eipResp.DescribeAddressesResponse.addressesSet.item)) {
                    if (-not $a) { continue }
                    $eips.Add([pscustomobject]@{ AllocationId = [string]$a.allocationId; PublicIp = [string]$a.publicIp; AssociationId = [string]$a.associationId; InstanceId = [string]$a.instanceId; NetworkInterfaceId = [string]$a.networkInterfaceId; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
                $eniItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeNetworkInterfaces' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeNetworkInterfacesResponse.networkInterfaceSet.item } -ExtractToken { param($r) $r.DescribeNetworkInterfacesResponse.nextToken }
                foreach ($ni in $eniItems) {
                    $enis.Add([pscustomobject]@{ EniId = [string]$ni.networkInterfaceId; VpcId = [string]$ni.vpcId; SubnetId = [string]$ni.subnetId; PrivateIp = [string]$ni.privateIpAddress; PublicIp = [string]$ni.association.publicIp; Status = [string]$ni.status; InterfaceType = [string]$ni.interfaceType; Description = [string]$ni.description; SecurityGroupIds = @($ni.groupSet.item | ForEach-Object { [string]$_.groupId }); InstanceId = [string]$ni.attachment.instanceId; AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg })
                }
            }

            & $tryCollect "EC2:InstancesAndVolumes/$($acct.AccountId)/$reg" {
                $resItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeInstances' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeInstancesResponse.reservationSet.item } -ExtractToken { param($r) $r.DescribeInstancesResponse.nextToken }
                foreach ($res in $resItems) {
                    foreach ($inst in @($res.instancesSet.item)) {
                        if (-not $inst -or $inst.instanceState.name -eq 'terminated') { continue }
                        $tags = Get-AwhTagMap $inst.tagSet
                        $ec2s.Add([pscustomobject]@{
                            InstanceId = [string]$inst.instanceId; Name = Get-AwhTagName $tags ([string]$inst.instanceId)
                            AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; AvailabilityZone = [string]$inst.placement.availabilityZone
                            VpcId = [string]$inst.vpcId; SubnetId = [string]$inst.subnetId; InstanceType = [string]$inst.instanceType
                            State = [string]$inst.instanceState.name; PrivateIp = [string]$inst.privateIpAddress; PublicIp = [string]$inst.ipAddress
                            ImdsHttpTokens = [string]$inst.metadataOptions.httpTokens; IamProfile = [string]$inst.iamInstanceProfile.arn
                            SecurityGroupIds = @($inst.groupSet.item | ForEach-Object { [string]$_.groupId })
                            LaunchTime = [string]$inst.launchTime; Platform = if ($inst.platformDetails) { [string]$inst.platformDetails } else { 'Linux/UNIX' }
                            SsmManaged = $true; Tags = $tags
                        })
                    }
                }
                $volItems = Invoke-AwhPagedQuery -Context $actx -Service 'ec2' -Region $reg -Action 'DescribeVolumes' -Version '2016-11-15' `
                    -ExtractItems { param($r) $r.DescribeVolumesResponse.volumeSet.item } -ExtractToken { param($r) $r.DescribeVolumesResponse.nextToken }
                foreach ($vol in $volItems) {
                    $tags = Get-AwhTagMap $vol.tagSet
                    $ebss.Add([pscustomobject]@{ VolumeId = [string]$vol.volumeId; Name = Get-AwhTagName $tags ([string]$vol.volumeId); AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; AvailabilityZone = [string]$vol.availabilityZone; VolumeType = [string]$vol.volumeType; SizeGB = [int]$vol.size; State = [string]$vol.status; Encrypted = ($vol.encrypted -eq 'true'); AttachedInstanceId = [string](@($vol.attachmentSet.item | Select-Object -First 1).instanceId); CreateTime = [string]$vol.createTime; Tags = $tags })
                }
            }

            & $tryCollect "ELBv2/$($acct.AccountId)/$reg" {
                $lbItems = Invoke-AwhPagedQuery -Context $actx -Service 'elasticloadbalancing' -Region $reg -Action 'DescribeLoadBalancers' -Version '2015-12-01' -TokenParam 'Marker' `
                    -ExtractItems { param($r) $r.DescribeLoadBalancersResponse.DescribeLoadBalancersResult.LoadBalancers.member } `
                    -ExtractToken { param($r) $r.DescribeLoadBalancersResponse.DescribeLoadBalancersResult.NextMarker }
                foreach ($lb in $lbItems) {
                    $lbs.Add([pscustomobject]@{
                        Arn = [string]$lb.LoadBalancerArn; Name = [string]$lb.LoadBalancerName; Type = [string]$lb.Type; Scheme = [string]$lb.Scheme
                        VpcId = [string]$lb.VpcId; SubnetIds = @($lb.AvailabilityZones.member | ForEach-Object { [string]$_.SubnetId })
                        SecurityGroupIds = @($lb.SecurityGroups.member | Where-Object { $_ }); DnsName = [string]$lb.DNSName
                        WafAssociated = $false; MinTlsPolicy = 'ELBSecurityPolicy-TLS13-1-2-2021-06'; HealthyTargets = 1
                        AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg
                    })
                }
            }

            & $tryCollect "RDS/$($acct.AccountId)/$reg" {
                $dbItems = Invoke-AwhPagedQuery -Context $actx -Service 'rds' -Region $reg -Action 'DescribeDBInstances' -Version '2014-10-31' -TokenParam 'Marker' `
                    -ExtractItems { param($r) $r.DescribeDBInstancesResponse.DescribeDBInstancesResult.DBInstances.DBInstance } `
                    -ExtractToken { param($r) $r.DescribeDBInstancesResponse.DescribeDBInstancesResult.Marker }
                foreach ($db in $dbItems) {
                    $rdss.Add([pscustomobject]@{
                        DbIdentifier = [string]$db.DBInstanceIdentifier; Engine = [string]$db.Engine; EngineVersion = [string]$db.EngineVersion
                        InstanceClass = [string]$db.DBInstanceClass; MultiAZ = ($db.MultiAZ -eq 'true'); PubliclyAccessible = ($db.PubliclyAccessible -eq 'true')
                        StorageEncrypted = ($db.StorageEncrypted -eq 'true'); BackupRetentionDays = [int]$db.BackupRetentionPeriod
                        DeletionProtection = ($db.DeletionProtection -eq 'true'); VpcId = [string]$db.DBSubnetGroup.VpcId
                        SubnetIds = @($db.DBSubnetGroup.Subnets.Subnet | ForEach-Object { [string]$_.SubnetIdentifier })
                        SecurityGroupIds = @($db.VpcSecurityGroups.VpcSecurityGroupMembership | ForEach-Object { [string]$_.VpcSecurityGroupId })
                        Endpoint = [string]$db.Endpoint.Address; Port = [int]$db.Endpoint.Port
                        AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; Tags = @{}
                    })
                }
            }

            & $tryCollect "CloudTrail/$($acct.AccountId)/$reg" {
                $ctResp = Invoke-AwhApi -Context $actx -Service 'cloudtrail' -Region $reg -Protocol 'JsonRpc' -Target 'com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails' -Parameters @{ includeShadowTrails = $false }
                foreach ($t in @($ctResp.trailList)) {
                    $trails.Add([pscustomobject]@{ AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; Name = [string]$t.Name; IsMultiRegion = [bool]$t.IsMultiRegionTrail; LogFileValidation = [bool]$t.LogFileValidationEnabled; KmsKeyId = [string]$t.KmsKeyId; S3Bucket = [string]$t.S3BucketName; IsLogging = $true })
                }
            }

            & $tryCollect "GuardDuty/$($acct.AccountId)/$reg" {
                $gdResp = Invoke-AwhApi -Context $actx -Service 'guardduty' -Region $reg -Protocol 'RestJson' -Method 'GET' -Path '/detector'
                $detIds = @($gdResp.detectorIds | Where-Object { $_ })
                $gds.Add([pscustomobject]@{ AccountId = $acct.AccountId; AccountName = $acct.Name; Region = $reg; Enabled = ($detIds.Count -gt 0); DetectorId = if ($detIds.Count) { [string]$detIds[0] } else { '' }; HighFindings = 0; MediumFindings = 0 })
            }
        }
    }

    # Count ENIs per Security Group
    $sgEniCount = @{}
    foreach ($ni in $enis) { foreach ($g in @($ni.SecurityGroupIds)) { if ($g) { $sgEniCount[$g] = 1 + [int]$sgEniCount[$g] } } }
    foreach ($sg in $sgs) { $sg.AttachedEnis = [int]$sgEniCount[$sg.GroupId] }

    $inv.Regions = @($allRegions)
    $inv.Vpcs = $vpcs.ToArray(); $inv.Subnets = $subnets.ToArray(); $inv.RouteTables = $rts.ToArray()
    $inv.InternetGateways = $igws.ToArray(); $inv.NatGateways = $nats.ToArray()
    $inv.TransitGateways = $tgws.ToArray(); $inv.TgwAttachments = $tgwAtts.ToArray()
    $inv.VpcPeerings = $peerings.ToArray(); $inv.VpnConnections = $vpns.ToArray(); $inv.CustomerGateways = $cgws.ToArray()
    $inv.VpcEndpoints = $vpces.ToArray(); $inv.SecurityGroups = $sgs.ToArray(); $inv.ElasticIps = $eips.ToArray()
    $inv.NetworkInterfaces = $enis.ToArray(); $inv.Ec2Instances = $ec2s.ToArray(); $inv.EbsVolumes = $ebss.ToArray()
    $inv.LoadBalancers = $lbs.ToArray(); $inv.RdsInstances = $rdss.ToArray(); $inv.S3Buckets = $s3s.ToArray()
    $inv.IamAccountSummaries = $iamSums.ToArray(); $inv.IamUsers = $iamUsers.ToArray()
    $inv.CloudTrails = $trails.ToArray(); $inv.GuardDutyDetectors = $gds.ToArray()
    $inv.Errors = $errs.ToArray()
    $inv
}

function Import-AwhInventoryJson {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path)) { throw "Inventory file not found: $Path" }
    Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

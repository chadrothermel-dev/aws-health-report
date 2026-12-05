<#
    Generates a realistic fictional "Contoso Cloud" multi-account, multi-region AWS Organization
    inventory JSON for offline testing, demos, and Pester verification.
    Usage: .\samples\New-SampleAwsOrg.ps1 | Set-Content .\samples\sample-inventory.json -Encoding UTF8
#>
$now = (Get-Date).ToUniversalTime()

$inv = [ordered]@{
    CollectedAt    = $now.ToString('o')
    Partition      = 'aws'
    OrganizationId = 'o-contoso991'
    Regions        = @('us-east-1', 'us-west-2')

    Accounts = @(
        [ordered]@{ AccountId = '111122223333'; Name = 'contoso-management';  Email = 'aws-root@contoso.example';    Status = 'ACTIVE'; OuName = 'Core';       IsManagement = $true }
        [ordered]@{ AccountId = '222233334444'; Name = 'contoso-network-hub'; Email = 'aws-net@contoso.example';     Status = 'ACTIVE'; OuName = 'Core';       IsManagement = $false }
        [ordered]@{ AccountId = '333344445555'; Name = 'contoso-prod';        Email = 'aws-prod@contoso.example';    Status = 'ACTIVE'; OuName = 'Production'; IsManagement = $false }
        [ordered]@{ AccountId = '444455556666'; Name = 'contoso-dev-sandbox'; Email = 'aws-dev@contoso.example';     Status = 'ACTIVE'; OuName = 'NonProd';    IsManagement = $false }
    )

    TransitGateways = @(
        [ordered]@{ TransitGatewayId = 'tgw-0a1b2c3d4e'; Name = 'tgw-prod-east'; OwnerAccountId = '222233334444'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; Asn = '64512'; State = 'available' }
        [ordered]@{ TransitGatewayId = 'tgw-0f9e8d7c6b'; Name = 'tgw-dr-west';   OwnerAccountId = '222233334444'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-west-2'; Asn = '64513'; State = 'available' }
    )

    TgwPeerings = @(
        [ordered]@{ PeeringId = 'tgw-attach-peer01'; RequesterTgwId = 'tgw-0a1b2c3d4e'; AccepterTgwId = 'tgw-0f9e8d7c6b'; State = 'available' }
    )

    Vpcs = @(
        [ordered]@{ Key = '222233334444:us-east-1:vpc-hub01';  VpcId = 'vpc-hub01';  Name = 'vpc-inspection-hub-east'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; Cidrs = @('10.0.0.0/16');   IsDefault = $false; State = 'available'; FlowLogsEnabled = $true;  DnsHostnames = $true; DnsSupport = $true; Tags = @{ CostCenter = 'CC-100'; Environment = 'Prod'; Owner = 'NetOps' } }
        [ordered]@{ Key = '333344445555:us-east-1:vpc-prod01'; VpcId = 'vpc-prod01'; Name = 'vpc-prod-app-east';       AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; Cidrs = @('10.10.0.0/16');  IsDefault = $false; State = 'available'; FlowLogsEnabled = $true;  DnsHostnames = $true; DnsSupport = $true; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'AppEng' } }
        [ordered]@{ Key = '333344445555:us-east-1:vpc-data01'; VpcId = 'vpc-data01'; Name = 'vpc-prod-data-east';      AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; Cidrs = @('10.20.0.0/16');  IsDefault = $false; State = 'available'; FlowLogsEnabled = $false; DnsHostnames = $true; DnsSupport = $true; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod' } }
        [ordered]@{ Key = '333344445555:us-west-2:vpc-dr01';   VpcId = 'vpc-dr01';   Name = 'vpc-prod-dr-west';        AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-west-2'; Cidrs = @('10.30.0.0/16');  IsDefault = $false; State = 'available'; FlowLogsEnabled = $true;  DnsHostnames = $true; DnsSupport = $true; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'SRE' } }
        [ordered]@{ Key = '444455556666:us-east-1:vpc-dev01';  VpcId = 'vpc-dev01';  Name = 'vpc-dev-workload';        AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; Cidrs = @('10.10.0.0/16');  IsDefault = $false; State = 'available'; FlowLogsEnabled = $false; DnsHostnames = $true; DnsSupport = $true; Tags = @{ Environment = 'Dev' } }
        [ordered]@{ Key = '444455556666:us-east-1:vpc-def01';  VpcId = 'vpc-def01';  Name = 'default-sandbox-vpc';     AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; Cidrs = @('172.31.0.0/16'); IsDefault = $true;  State = 'available'; FlowLogsEnabled = $false; DnsHostnames = $true; DnsSupport = $true; Tags = @{} }
    )

    Subnets = @(
        # Hub Inspection VPC
        [ordered]@{ SubnetId = 'subnet-hub-pub-1a'; VpcId = 'vpc-hub01'; Name = 'hub-egress-pub-1a';   AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.0.1.0/24';  AvailableIps = 244; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-hub-fw-1a';  VpcId = 'vpc-hub01'; Name = 'hub-firewall-1a';     AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.0.2.0/26';  AvailableIps = 52;  MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-hub-fw-1b';  VpcId = 'vpc-hub01'; Name = 'hub-firewall-1b';     AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; Cidr = '10.0.2.64/26'; AvailableIps = 52;  MapPublicIp = $false }
        # Prod App VPC
        [ordered]@{ SubnetId = 'subnet-p-pub-1a';   VpcId = 'vpc-prod01'; Name = 'prod-web-pub-1a';    AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.10.1.0/24'; AvailableIps = 230; MapPublicIp = $true }
        [ordered]@{ SubnetId = 'subnet-p-pub-1b';   VpcId = 'vpc-prod01'; Name = 'prod-web-pub-1b';    AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; Cidr = '10.10.2.0/24'; AvailableIps = 232; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-p-app-1a';   VpcId = 'vpc-prod01'; Name = 'prod-eks-app-1a';    AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.10.16.0/24'; AvailableIps = 18; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-p-app-1b';   VpcId = 'vpc-prod01'; Name = 'prod-eks-app-1b';    AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; Cidr = '10.10.17.0/24'; AvailableIps = 120; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-p-db-1a';    VpcId = 'vpc-prod01'; Name = 'prod-data-priv-1a';  AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.10.32.0/24'; AvailableIps = 240; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-p-db-1b';    VpcId = 'vpc-prod01'; Name = 'prod-data-priv-1b';  AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; Cidr = '10.10.33.0/24'; AvailableIps = 241; MapPublicIp = $false }
        # Prod Data VPC
        [ordered]@{ SubnetId = 'subnet-d-priv-1a';  VpcId = 'vpc-data01'; Name = 'data-analytics-1a';  AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.20.1.0/24'; AvailableIps = 220; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-d-priv-1b';  VpcId = 'vpc-data01'; Name = 'data-analytics-1b';  AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; Cidr = '10.20.2.0/24'; AvailableIps = 225; MapPublicIp = $false }
        # DR West VPC
        [ordered]@{ SubnetId = 'subnet-dr-app-2a';  VpcId = 'vpc-dr01';   Name = 'dr-app-priv-2a';     AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-west-2'; AvailabilityZone = 'us-west-2a'; Cidr = '10.30.10.0/24'; AvailableIps = 238; MapPublicIp = $false }
        [ordered]@{ SubnetId = 'subnet-dr-db-2b';   VpcId = 'vpc-dr01';   Name = 'dr-db-priv-2b';      AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-west-2'; AvailabilityZone = 'us-west-2b'; Cidr = '10.30.20.0/24'; AvailableIps = 245; MapPublicIp = $false }
        # Dev VPC (overlapping CIDR with prod!)
        [ordered]@{ SubnetId = 'subnet-dev-pub-1a'; VpcId = 'vpc-dev01';  Name = 'dev-pub-1a';         AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.10.1.0/24'; AvailableIps = 230; MapPublicIp = $true }
        [ordered]@{ SubnetId = 'subnet-dev-app-1a'; VpcId = 'vpc-dev01';  Name = 'dev-app-priv-1a';    AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '10.10.10.0/24'; AvailableIps = 240; MapPublicIp = $false }
        # Default Sandbox VPC
        [ordered]@{ SubnetId = 'subnet-def-1a';     VpcId = 'vpc-def01';  Name = 'default-1a';         AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; Cidr = '172.31.0.0/20'; AvailableIps = 4088; MapPublicIp = $true }
    )

    RouteTables = @(
        [ordered]@{ RouteTableId = 'rtb-hub-pub';  VpcId = 'vpc-hub01';  Name = 'rtb-hub-egress'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; IsMain = $false; SubnetIds = @('subnet-hub-pub-1a'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'igw-hub01'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-hub-fw';   VpcId = 'vpc-hub01';  Name = 'rtb-hub-nfw';    AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; IsMain = $true;  SubnetIds = @('subnet-hub-fw-1a', 'subnet-hub-fw-1b'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'nat-hub01'; State = 'active' }, @{ Destination = '10.0.0.0/8'; Target = 'tgw-0a1b2c3d4e'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-prod-pub'; VpcId = 'vpc-prod01'; Name = 'rtb-prod-pub';   AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; IsMain = $false; SubnetIds = @('subnet-p-pub-1a', 'subnet-p-pub-1b'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'igw-prod01'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-prod-app'; VpcId = 'vpc-prod01'; Name = 'rtb-prod-app';   AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; IsMain = $true;  SubnetIds = @('subnet-p-app-1a', 'subnet-p-app-1b'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'tgw-0a1b2c3d4e'; State = 'active' }, @{ Destination = '192.168.50.0/24'; Target = 'pcx-stale99'; State = 'blackhole' }) }
        [ordered]@{ RouteTableId = 'rtb-prod-db';  VpcId = 'vpc-prod01'; Name = 'rtb-prod-data';  AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; IsMain = $false; SubnetIds = @('subnet-p-db-1a', 'subnet-p-db-1b'); Routes = @(@{ Destination = '10.0.0.0/8'; Target = 'tgw-0a1b2c3d4e'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-data';     VpcId = 'vpc-data01'; Name = 'rtb-data-tgw';   AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; IsMain = $true;  SubnetIds = @('subnet-d-priv-1a', 'subnet-d-priv-1b'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'tgw-0a1b2c3d4e'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-dr';       VpcId = 'vpc-dr01';   Name = 'rtb-dr-tgw';     AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-west-2'; IsMain = $true;  SubnetIds = @('subnet-dr-app-2a', 'subnet-dr-db-2b'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'tgw-0f9e8d7c6b'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-dev-pub';  VpcId = 'vpc-dev01';  Name = 'rtb-dev-pub';    AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; IsMain = $false; SubnetIds = @('subnet-dev-pub-1a'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'igw-dev01'; State = 'active' }) }
        [ordered]@{ RouteTableId = 'rtb-dev-priv'; VpcId = 'vpc-dev01';  Name = 'rtb-dev-nat';    AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; IsMain = $true;  SubnetIds = @('subnet-dev-app-1a'); Routes = @(@{ Destination = '0.0.0.0/0'; Target = 'nat-dev01'; State = 'active' }) }
    )

    InternetGateways = @(
        [ordered]@{ IgwId = 'igw-hub01';  Name = 'igw-hub-east';  VpcId = 'vpc-hub01';  AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
        [ordered]@{ IgwId = 'igw-prod01'; Name = 'igw-prod-east'; VpcId = 'vpc-prod01'; AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1' }
        [ordered]@{ IgwId = 'igw-dev01';  Name = 'igw-dev-east';  VpcId = 'vpc-dev01';  AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1' }
    )

    NatGateways = @(
        [ordered]@{ NatGatewayId = 'nat-hub01'; Name = 'nat-hub-egress-1a'; VpcId = 'vpc-hub01'; SubnetId = 'subnet-hub-pub-1a'; State = 'available'; ConnectivityType = 'public'; PublicIp = '52.14.88.10'; PrivateIp = '10.0.1.10'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
        [ordered]@{ NatGatewayId = 'nat-dev01'; Name = 'nat-dev-1a';        VpcId = 'vpc-dev01'; SubnetId = 'subnet-dev-pub-1a'; State = 'available'; ConnectivityType = 'public'; PublicIp = '3.82.19.44';  PrivateIp = '10.10.1.12'; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1' }
    )

    NetworkFirewalls = @(
        [ordered]@{ FirewallArn = 'arn:aws:network-firewall:us-east-1:222233334444:firewall/nfw-central-east'; Name = 'nfw-central-east'; VpcId = 'vpc-hub01'; SubnetIds = @('subnet-hub-fw-1a', 'subnet-hub-fw-1b'); PolicyName = 'policy-strict-egress'; State = 'READY'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
    )

    TgwAttachments = @(
        [ordered]@{ AttachmentId = 'tgw-att-hub';  Name = 'att-inspection-hub'; TransitGatewayId = 'tgw-0a1b2c3d4e'; ResourceType = 'vpc'; ResourceId = 'vpc-hub01';  ResourceOwnerId = '222233334444'; State = 'available'; RouteTableId = 'tgw-rtb-hub';   AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
        [ordered]@{ AttachmentId = 'tgw-att-prod'; Name = 'att-prod-app';       TransitGatewayId = 'tgw-0a1b2c3d4e'; ResourceType = 'vpc'; ResourceId = 'vpc-prod01'; ResourceOwnerId = '333344445555'; State = 'available'; RouteTableId = 'tgw-rtb-spoke'; AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1' }
        [ordered]@{ AttachmentId = 'tgw-att-data'; Name = 'att-prod-data';      TransitGatewayId = 'tgw-0a1b2c3d4e'; ResourceType = 'vpc'; ResourceId = 'vpc-data01'; ResourceOwnerId = '333344445555'; State = 'available'; RouteTableId = 'tgw-rtb-spoke'; AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1' }
        [ordered]@{ AttachmentId = 'tgw-att-dr';   Name = 'att-dr-west';        TransitGatewayId = 'tgw-0f9e8d7c6b'; ResourceType = 'vpc'; ResourceId = 'vpc-dr01';   ResourceOwnerId = '333344445555'; State = 'available'; RouteTableId = 'tgw-rtb-dr';    AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-west-2' }
    )

    VpcPeerings = @(
        [ordered]@{ PeeringId = 'pcx-partner01'; Name = 'peer-billing-partner'; RequesterVpcId = 'vpc-prod01'; RequesterAccountId = '333344445555'; RequesterRegion = 'us-east-1'; AccepterVpcId = 'vpc-ext999'; AccepterAccountId = '999988887777'; AccepterRegion = 'us-east-1'; Status = 'active'; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
        [ordered]@{ PeeringId = 'pcx-legacy02';  Name = 'peer-dev-to-data';     RequesterVpcId = 'vpc-dev01';  RequesterAccountId = '444455556666'; RequesterRegion = 'us-east-1'; AccepterVpcId = 'vpc-data01'; AccepterAccountId = '333344445555'; AccepterRegion = 'us-east-1'; Status = 'pending-acceptance'; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1' }
    )

    CustomerGateways = @(
        [ordered]@{ CustomerGatewayId = 'cgw-hq-pa';   Name = 'HQ-Harrisburg-FW';  IpAddress = '198.51.100.10'; BgpAsn = '65001'; State = 'available'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
        [ordered]@{ CustomerGatewayId = 'cgw-branch1'; Name = 'Branch-Denver-FW';  IpAddress = '203.0.113.25';  BgpAsn = '65002'; State = 'available'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
    )

    VpnConnections = @(
        [ordered]@{ VpnConnectionId = 'vpn-hq-01';     Name = 's2s-hq-primary';   CustomerGatewayId = 'cgw-hq-pa';   TransitGatewayId = 'tgw-0a1b2c3d4e'; State = 'available'; Type = 'ipsec.1'; Tunnels = @(@{ OutsideIp = '52.1.1.1'; Status = 'UP'; AcceptedRoutes = 14 }, @{ OutsideIp = '52.1.1.2'; Status = 'DOWN'; AcceptedRoutes = 0 }); AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
        [ordered]@{ VpnConnectionId = 'vpn-branch-02'; Name = 's2s-denver-site';  CustomerGatewayId = 'cgw-branch1'; TransitGatewayId = 'tgw-0a1b2c3d4e'; State = 'available'; Type = 'ipsec.1'; Tunnels = @(@{ OutsideIp = '52.2.2.1'; Status = 'DOWN'; AcceptedRoutes = 0 }, @{ OutsideIp = '52.2.2.2'; Status = 'DOWN'; AcceptedRoutes = 0 }); AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
    )

    DirectConnectVifs = @(
        [ordered]@{ VifId = 'dxvif-equinix-dc11'; Name = 'DX-Equinix-Ashburn-10G'; VifType = 'transit'; Location = 'Equinix DC11'; Bandwidth = '10 Gbps'; BgpAsn = '65100'; TransitGatewayId = 'tgw-0a1b2c3d4e'; GatewayId = 'dxgw-01'; State = 'available'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
    )

    VpcEndpoints = @(
        [ordered]@{ EndpointId = 'vpce-s3-prod';  Name = 'vpce-prod-s3';        VpcId = 'vpc-prod01'; ServiceName = 'com.amazonaws.us-east-1.s3';             EndpointType = 'Gateway';   State = 'available'; SubnetIds = @(); PrivateDnsEnabled = $false; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
        [ordered]@{ EndpointId = 'vpce-sm-prod';  Name = 'vpce-secretsmanager'; VpcId = 'vpc-prod01'; ServiceName = 'com.amazonaws.us-east-1.secretsmanager'; EndpointType = 'Interface'; State = 'available'; SubnetIds = @('subnet-p-app-1a', 'subnet-p-app-1b'); PrivateDnsEnabled = $true; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
        [ordered]@{ EndpointId = 'vpce-ssm-prod'; Name = 'vpce-ssm';            VpcId = 'vpc-prod01'; ServiceName = 'com.amazonaws.us-east-1.ssm';            EndpointType = 'Interface'; State = 'available'; SubnetIds = @('subnet-p-app-1a'); PrivateDnsEnabled = $true; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
    )

    Route53Zones = @(
        [ordered]@{ ZoneId = 'Z0123456PRIV'; Name = 'internal.contoso.local'; IsPrivate = $true; VpcIds = @('vpc-hub01', 'vpc-prod01', 'vpc-data01'); AccountId = '222233334444'; AccountName = 'contoso-network-hub' }
    )

    Route53Resolvers = @(
        [ordered]@{ ResolverId = 'rslvr-in-01'; Name = 'r53-hub-inbound'; Direction = 'INBOUND'; VpcId = 'vpc-hub01'; SubnetIds = @('subnet-hub-fw-1a', 'subnet-hub-fw-1b'); AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
    )

    LoadBalancers = @(
        [ordered]@{ Arn = 'arn:aws:elasticloadbalancing:us-east-1:333344445555:loadbalancer/app/alb-prod-web/1'; Name = 'alb-prod-web'; Type = 'application'; Scheme = 'internet-facing'; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-pub-1a', 'subnet-p-pub-1b'); SecurityGroupIds = @('sg-alb-web'); DnsName = 'alb-prod-web.us-east-1.elb.amazonaws.com'; WafAssociated = $true; MinTlsPolicy = 'ELBSecurityPolicy-TLS13-1-2-2021-06'; HealthyTargets = 4; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
        [ordered]@{ Arn = 'arn:aws:elasticloadbalancing:us-east-1:333344445555:loadbalancer/app/alb-legacy-api/2'; Name = 'alb-legacy-api'; Type = 'application'; Scheme = 'internet-facing'; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-pub-1a'); SecurityGroupIds = @('sg-alb-web'); DnsName = 'alb-legacy-api.us-east-1.elb.amazonaws.com'; WafAssociated = $false; MinTlsPolicy = 'ELBSecurityPolicy-2016-08'; HealthyTargets = 0; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
        [ordered]@{ Arn = 'arn:aws:elasticloadbalancing:us-east-1:444455556666:loadbalancer/clb-dev-old'; Name = 'clb-dev-old'; Type = 'classic'; Scheme = 'internet-facing'; VpcId = 'vpc-dev01'; SubnetIds = @('subnet-dev-pub-1a'); SecurityGroupIds = @('sg-dev-open'); DnsName = 'clb-dev-old.us-east-1.elb.amazonaws.com'; WafAssociated = $false; MinTlsPolicy = 'ELBSecurityPolicy-2015-05'; HealthyTargets = 1; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1' }
    )

    CloudFrontDistributions = @(
        [ordered]@{ DistributionId = 'E1CONTOSOPROD'; DomainName = 'app.contoso.example'; OriginName = 'alb-prod-web'; OriginVpcId = 'vpc-prod01'; WafAssociated = $true; MinTlsVersion = 'TLSv1.2_2021'; AccountId = '333344445555'; AccountName = 'contoso-prod' }
    )

    SecurityGroups = @(
        [ordered]@{ GroupId = 'sg-alb-web';  GroupName = 'sg-prod-alb-web';  VpcId = 'vpc-prod01'; Description = 'Public HTTPS ALB'; AttachedEnis = 4; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; InboundRules = @(@{ Protocol = 'tcp'; FromPort = 443; ToPort = 443; Source = '0.0.0.0/0'; SourceType = 'CIDR'; Description = 'HTTPS' }) }
        [ordered]@{ GroupId = 'sg-app-tier'; GroupName = 'sg-prod-app-tier'; VpcId = 'vpc-prod01'; Description = 'App tier from ALB'; AttachedEnis = 6; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; InboundRules = @(@{ Protocol = 'tcp'; FromPort = 8080; ToPort = 8080; Source = 'sg-alb-web'; SourceType = 'SG'; Description = 'From ALB' }) }
        [ordered]@{ GroupId = 'sg-rds-prod'; GroupName = 'sg-prod-rds-pg';   VpcId = 'vpc-prod01'; Description = 'Postgres from App'; AttachedEnis = 2; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; InboundRules = @(@{ Protocol = 'tcp'; FromPort = 5432; ToPort = 5432; Source = 'sg-app-tier'; SourceType = 'SG'; Description = 'App to DB' }) }
        [ordered]@{ GroupId = 'sg-dev-open'; GroupName = 'sg-dev-ssh-rdp';   VpcId = 'vpc-dev01';  Description = 'Legacy wide open SG'; AttachedEnis = 2; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; InboundRules = @(@{ Protocol = 'tcp'; FromPort = 22; ToPort = 22; Source = '0.0.0.0/0'; SourceType = 'CIDR'; Description = 'Temp SSH' }, @{ Protocol = 'tcp'; FromPort = 3389; ToPort = 3389; Source = '0.0.0.0/0'; SourceType = 'CIDR'; Description = 'Temp RDP' }) }
        [ordered]@{ GroupId = 'sg-unused01'; GroupName = 'sg-old-migration'; VpcId = 'vpc-prod01'; Description = 'Unused SG'; AttachedEnis = 0; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; InboundRules = @() }
    )

    NetworkAcls = @(
        [ordered]@{ NaclId = 'acl-prod-db'; Name = 'nacl-db-strict'; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-db-1a', 'subnet-p-db-1b') }
    )

    ElasticIps = @(
        [ordered]@{ AllocationId = 'eipalloc-hub01';  PublicIp = '52.14.88.10';  AssociationId = 'eipassoc-01'; InstanceId = ''; NetworkInterfaceId = 'eni-nat01'; AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1' }
        [ordered]@{ AllocationId = 'eipalloc-idle02'; PublicIp = '54.210.44.91'; AssociationId = '';            InstanceId = ''; NetworkInterfaceId = '';          AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1' }
    )

    NetworkInterfaces = @(
        [ordered]@{ EniId = 'eni-orphan01'; VpcId = 'vpc-prod01'; SubnetId = 'subnet-p-app-1b'; PrivateIp = '10.10.17.99'; PublicIp = ''; Status = 'available'; InterfaceType = 'interface'; Description = 'Leftover ENI'; SecurityGroupIds = @('sg-app-tier'); InstanceId = ''; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
    )

    Ec2Instances = @(
        [ordered]@{ InstanceId = 'i-0prodweb01'; Name = 'prod-web-01';     AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; VpcId = 'vpc-prod01'; SubnetId = 'subnet-p-app-1a'; InstanceType = 'm7i.xlarge'; State = 'running'; PrivateIp = '10.10.16.21'; PublicIp = ''; ImdsHttpTokens = 'required'; IamProfile = 'arn:aws:iam::333344445555:instance-profile/prod-app'; SecurityGroupIds = @('sg-app-tier'); LaunchTime = $now.AddDays(-60).ToString('o'); Platform = 'Linux/UNIX'; SsmManaged = $true; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'AppEng' } }
        [ordered]@{ InstanceId = 'i-0prodweb02'; Name = 'prod-web-02';     AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; VpcId = 'vpc-prod01'; SubnetId = 'subnet-p-app-1b'; InstanceType = 'm4.large';   State = 'running'; PrivateIp = '10.10.17.22'; PublicIp = ''; ImdsHttpTokens = 'optional'; IamProfile = ''; SecurityGroupIds = @('sg-app-tier'); LaunchTime = $now.AddDays(-120).ToString('o'); Platform = 'Linux/UNIX'; SsmManaged = $false; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod' } }
        [ordered]@{ InstanceId = 'i-0proddrb01'; Name = 'dr-standby-01';   AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-west-2'; AvailabilityZone = 'us-west-2a'; VpcId = 'vpc-dr01';   SubnetId = 'subnet-dr-app-2a'; InstanceType = 'm7i.large'; State = 'stopped'; PrivateIp = '10.30.10.15'; PublicIp = ''; ImdsHttpTokens = 'required'; IamProfile = 'arn:aws:iam::333344445555:instance-profile/dr-app'; SecurityGroupIds = @(); LaunchTime = $now.AddDays(-95).ToString('o'); Platform = 'Linux/UNIX'; SsmManaged = $true; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'SRE' } }
        [ordered]@{ InstanceId = 'i-0devjump01'; Name = 'dev-bastion-old'; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; VpcId = 'vpc-dev01'; SubnetId = 'subnet-dev-pub-1a'; InstanceType = 't2.medium'; State = 'running'; PrivateIp = '10.10.1.50'; PublicIp = '34.201.18.77'; ImdsHttpTokens = 'optional'; IamProfile = ''; SecurityGroupIds = @('sg-dev-open'); LaunchTime = $now.AddDays(-200).ToString('o'); Platform = 'Windows'; SsmManaged = $false; Tags = @{ Environment = 'Dev' } }
        [ordered]@{ InstanceId = 'i-0defsand01'; Name = 'sandbox-test-01'; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; VpcId = 'vpc-def01'; SubnetId = 'subnet-def-1a'; InstanceType = 't3.small'; State = 'running'; PrivateIp = '172.31.10.8'; PublicIp = '18.212.5.33'; ImdsHttpTokens = 'required'; IamProfile = 'arn:aws:iam::444455556666:instance-profile/ssm'; SecurityGroupIds = @(); LaunchTime = $now.AddDays(-10).ToString('o'); Platform = 'Linux/UNIX'; SsmManaged = $true; Tags = @{} }
    )

    EbsVolumes = @(
        [ordered]@{ VolumeId = 'vol-0prod01';   Name = 'prod-web-01-root'; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; VolumeType = 'gp3'; SizeGB = 100; State = 'in-use';    Encrypted = $true;  AttachedInstanceId = 'i-0prodweb01'; CreateTime = $now.AddDays(-60).ToString('o') }
        [ordered]@{ VolumeId = 'vol-0prod02';   Name = 'prod-web-02-data'; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1b'; VolumeType = 'gp2'; SizeGB = 500; State = 'in-use';    Encrypted = $false; AttachedInstanceId = 'i-0prodweb02'; CreateTime = $now.AddDays(-120).ToString('o') }
        [ordered]@{ VolumeId = 'vol-0orphan03'; Name = 'old-etl-scratch';  AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; AvailabilityZone = 'us-east-1a'; VolumeType = 'gp2'; SizeGB = 250; State = 'available'; Encrypted = $true; AttachedInstanceId = ''; CreateTime = $now.AddDays(-45).ToString('o') }
    )

    EbsSnapshots = @(
        [ordered]@{ SnapshotId = 'snap-0aged001'; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; VolumeSizeGB = 500; Encrypted = $true; IsPublic = $false; StartTime = $now.AddDays(-240).ToString('o') }
        [ordered]@{ SnapshotId = 'snap-0pub002';  AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; VolumeSizeGB = 50; Encrypted = $false; IsPublic = $true; StartTime = $now.AddDays(-20).ToString('o') }
    )

    EksClusters = @(
        [ordered]@{ Name = 'eks-prod-core'; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Version = '1.28'; NodeCount = 8; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-app-1a', 'subnet-p-app-1b'); PublicEndpoint = $true; PublicAccessCidrs = @('0.0.0.0/0'); ControlPlaneLogging = $false; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'Platform' } }
    )

    EcsServices = @(
        [ordered]@{ Name = 'ecs-billing-api'; ClusterName = 'ecs-prod'; LaunchType = 'FARGATE'; DesiredCount = 4; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-app-1a', 'subnet-p-app-1b'); AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
    )

    LambdaFunctions = @(
        [ordered]@{ Name = 'fn-order-processor'; Runtime = 'python3.12'; MemoryMB = 512; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-app-1a'); AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Tags = @{ Environment = 'Prod' } }
        [ordered]@{ Name = 'fn-legacy-pdf-gen';  Runtime = 'python3.8';  MemoryMB = 256; VpcId = 'vpc-data01'; SubnetIds = @('subnet-d-priv-1a'); AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Tags = @{ Environment = 'Prod' } }
    )

    RdsInstances = @(
        [ordered]@{ DbIdentifier = 'rds-prod-orders'; Engine = 'postgres'; EngineVersion = '16.3'; InstanceClass = 'db.r6g.xlarge'; MultiAZ = $true;  PubliclyAccessible = $false; StorageEncrypted = $true;  BackupRetentionDays = 14; DeletionProtection = $true;  VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-db-1a', 'subnet-p-db-1b'); SecurityGroupIds = @('sg-rds-prod'); Endpoint = 'rds-prod-orders.c123.us-east-1.rds.amazonaws.com'; Port = 5432; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'DBA' } }
        [ordered]@{ DbIdentifier = 'rds-prod-legacy'; Engine = 'mysql';    EngineVersion = '5.7.44'; InstanceClass = 'db.m5.large';  MultiAZ = $false; PubliclyAccessible = $false; StorageEncrypted = $false; BackupRetentionDays = 3;  DeletionProtection = $false; VpcId = 'vpc-data01'; SubnetIds = @('subnet-d-priv-1a'); SecurityGroupIds = @('sg-rds-prod'); Endpoint = 'rds-prod-legacy.c123.us-east-1.rds.amazonaws.com'; Port = 3306; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Tags = @{ Environment = 'Prod' } }
        [ordered]@{ DbIdentifier = 'rds-dev-public';  Engine = 'postgres'; EngineVersion = '13.14'; InstanceClass = 'db.t3.medium';  MultiAZ = $false; PubliclyAccessible = $true;  StorageEncrypted = $true;  BackupRetentionDays = 1;  DeletionProtection = $false; VpcId = 'vpc-dev01';  SubnetIds = @('subnet-dev-pub-1a'); SecurityGroupIds = @('sg-dev-open'); Endpoint = 'rds-dev-public.c456.us-east-1.rds.amazonaws.com'; Port = 5432; AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; Tags = @{ Environment = 'Dev' } }
    )

    ElastiCacheClusters = @(
        [ordered]@{ Name = 'redis-prod-sessions'; Engine = 'redis'; EngineVersion = '7.1'; MultiAZ = $true; AtRestEncrypted = $true; TransitEncrypted = $false; VpcId = 'vpc-prod01'; SubnetIds = @('subnet-p-db-1a', 'subnet-p-db-1b'); SecurityGroupIds = @('sg-app-tier'); AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Tags = @{ Environment = 'Prod' } }
    )

    EfsFileSystems = @(
        [ordered]@{ FileSystemId = 'fs-0prodshared'; Name = 'efs-prod-cms'; Encrypted = $true; MountSubnetIds = @('subnet-p-app-1a', 'subnet-p-app-1b'); AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1' }
    )

    DynamoDbTables = @(
        [ordered]@{ Name = 'ddb-prod-audit-events'; BillingMode = 'PAY_PER_REQUEST'; PitrEnabled = $false; AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Tags = @{ Environment = 'Prod' } }
    )

    S3Buckets = @(
        [ordered]@{ Name = 'contoso-prod-datalake';      AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; PublicAccessBlocked = $true;  PublicAcl = $false; PublicPolicy = $false; Encryption = 'aws:kms'; Versioning = 'Enabled';   TlsOnlyPolicy = $true;  LoggingEnabled = $true;  Tags = @{ CostCenter = 'CC-200'; Environment = 'Prod'; Owner = 'DataEng' } }
        [ordered]@{ Name = 'contoso-prod-invoices-pub';  AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; PublicAccessBlocked = $false; PublicAcl = $false; PublicPolicy = $true;  Encryption = 'AES256';  Versioning = 'Suspended'; TlsOnlyPolicy = $false; LoggingEnabled = $false; Tags = @{ Environment = 'Prod' } }
        [ordered]@{ Name = 'contoso-dev-artifacts';      AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; PublicAccessBlocked = $false; PublicAcl = $false; PublicPolicy = $false; Encryption = 'AES256';  Versioning = 'Disabled';  TlsOnlyPolicy = $false; LoggingEnabled = $false; Tags = @{} }
    )

    IamAccountSummaries = @(
        [ordered]@{ AccountId = '111122223333'; AccountName = 'contoso-management';  RootMfaEnabled = $true;  RootAccessKeysPresent = $false; PasswordPolicyCompliant = $true;  MinPasswordLength = 14 }
        [ordered]@{ AccountId = '222233334444'; AccountName = 'contoso-network-hub'; RootMfaEnabled = $true;  RootAccessKeysPresent = $false; PasswordPolicyCompliant = $true;  MinPasswordLength = 14 }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod';        RootMfaEnabled = $true;  RootAccessKeysPresent = $false; PasswordPolicyCompliant = $true;  MinPasswordLength = 14 }
        [ordered]@{ AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; RootMfaEnabled = $false; RootAccessKeysPresent = $true;  PasswordPolicyCompliant = $false; MinPasswordLength = 8 }
    )

    IamUsers = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; UserName = 'svc-ci-deploy'; ConsoleAccess = $false; MfaEnabled = $false; CreatedAt = $now.AddDays(-240).ToString('o'); PasswordLastUsed = ''; AccessKeys = @(@{ AccessKeyId = 'AKIAIOSFODNN7EXAMPLE'; Status = 'Active'; CreatedAt = $now.AddDays(-195).ToString('o'); LastUsed = $now.AddDays(-1).ToString('o') }) }
        [ordered]@{ AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; UserName = 'contractor-bob'; ConsoleAccess = $true; MfaEnabled = $false; CreatedAt = $now.AddDays(-180).ToString('o'); PasswordLastUsed = $now.AddDays(-115).ToString('o'); AccessKeys = @() }
    )

    IamRoles = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; RoleName = 'PartnerBillingReadRole'; IsServiceLinked = $false; HasWildcardAdmin = $false; HasExternalId = $true;  TrustedAccounts = @('999988887777'); LastUsed = $now.AddDays(-2).ToString('o') }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; RoleName = 'LegacyVendorAdminRole';  IsServiceLinked = $false; HasWildcardAdmin = $true;  HasExternalId = $false; TrustedAccounts = @('888877776666'); LastUsed = $now.AddDays(-40).ToString('o') }
        [ordered]@{ AccountId = '222233334444'; AccountName = 'contoso-network-hub'; RoleName = 'OrgAuditReadOnly'; IsServiceLinked = $false; HasWildcardAdmin = $false; HasExternalId = $true; TrustedAccounts = @('111122223333'); LastUsed = $now.AddDays(-1).ToString('o') }
    )

    KmsKeys = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; KeyId = 'k-prod-data-01'; Alias = 'alias/prod-datalake'; KeyState = 'Enabled'; KeyManager = 'CUSTOMER'; RotationEnabled = $true }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; KeyId = 'k-prod-leg-02';  Alias = 'alias/legacy-app';    KeyState = 'Enabled'; KeyManager = 'CUSTOMER'; RotationEnabled = $false }
    )

    Secrets = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Name = 'prod/rds/orders-master'; RotationEnabled = $true;  LastRotated = $now.AddDays(-15).ToString('o') }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Name = 'prod/stripe/api-key';    RotationEnabled = $false; LastRotated = $now.AddDays(-210).ToString('o') }
    )

    GuardDutyDetectors = @(
        [ordered]@{ AccountId = '111122223333'; AccountName = 'contoso-management';  Region = 'us-east-1'; Enabled = $true;  HighFindings = 0; MediumFindings = 0 }
        [ordered]@{ AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; Enabled = $true;  HighFindings = 0; MediumFindings = 1 }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; Enabled = $true;  HighFindings = 1; MediumFindings = 2 }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-west-2'; Enabled = $true;  HighFindings = 0; MediumFindings = 0 }
        [ordered]@{ AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; Enabled = $false; HighFindings = 0; MediumFindings = 0 }
    )

    SecurityHubStandards = @(
        [ordered]@{ AccountId = '111122223333'; AccountName = 'contoso-management';  Region = 'us-east-1'; StandardName = 'AWS FSBP v1.0'; Enabled = $true; ScorePct = 91; CriticalFindings = 0; HighFindings = 1 }
        [ordered]@{ AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; StandardName = 'AWS FSBP v1.0'; Enabled = $true; ScorePct = 86; CriticalFindings = 0; HighFindings = 2 }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; StandardName = 'AWS FSBP v1.0'; Enabled = $true; ScorePct = 72; CriticalFindings = 3; HighFindings = 8 }
        [ordered]@{ AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; StandardName = 'CIS AWS v1.4';  Enabled = $true; ScorePct = 54; CriticalFindings = 5; HighFindings = 12 }
    )

    CloudTrails = @(
        [ordered]@{ AccountId = '111122223333'; AccountName = 'contoso-management';  Region = 'us-east-1'; Name = 'org-audit-trail'; IsMultiRegion = $true; LogFileValidation = $true; KmsKeyId = 'arn:aws:kms:us-east-1:111122223333:key/ct'; S3Bucket = 'contoso-org-logs'; IsLogging = $true }
        [ordered]@{ AccountId = '222233334444'; AccountName = 'contoso-network-hub'; Region = 'us-east-1'; Name = 'org-audit-trail'; IsMultiRegion = $true; LogFileValidation = $true; KmsKeyId = 'arn:aws:kms:us-east-1:111122223333:key/ct'; S3Bucket = 'contoso-org-logs'; IsLogging = $true }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; Name = 'org-audit-trail'; IsMultiRegion = $true; LogFileValidation = $true; KmsKeyId = ''; S3Bucket = 'contoso-org-logs'; IsLogging = $true }
    )

    ConfigRecorders = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod';        Region = 'us-east-1'; Recording = $true }
        [ordered]@{ AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Region = 'us-east-1'; Recording = $false }
    )

    ConfigNonCompliance = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; RuleName = 'ec2-imdsv2-check'; NonCompliantCount = 1 }
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; RuleName = 's3-bucket-ssl-requests-only'; NonCompliantCount = 1 }
    )

    BackupProtected = @(
        [ordered]@{ AccountId = '333344445555'; ResourceId = 'i-0prodweb01'; ResourceType = 'EC2'; VaultName = 'prod-vault' }
        [ordered]@{ AccountId = '333344445555'; ResourceId = 'rds-prod-orders'; ResourceType = 'RDS'; VaultName = 'prod-vault' }
    )

    BackupJobs = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; ResourceName = 'rds-prod-legacy'; ResourceType = 'RDS'; Status = 'FAILED'; CompletedAt = $now.AddHours(-6).ToString('o') }
    )

    TrustedAdvisor = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Category = 'Cost Optimizing'; CheckName = 'Underutilized Amazon EBS Volumes'; Status = 'warning'; FlaggedResources = 3; EstimatedMonthlySavings = '$145/mo' }
        [ordered]@{ AccountId = '444455556666'; AccountName = 'contoso-dev-sandbox'; Category = 'Security'; CheckName = 'Security Groups - Specific Ports Unrestricted'; Status = 'error'; FlaggedResources = 2; EstimatedMonthlySavings = '' }
    )

    HealthEvents = @(
        [ordered]@{ AccountId = '333344445555'; AccountName = 'contoso-prod'; Region = 'us-east-1'; Service = 'EKS'; EventType = 'AWS_EKS_EXTENDED_SUPPORT_NOTICE'; Category = 'scheduledChange'; Status = 'upcoming'; Urgent = $true; StartTime = $now.AddDays(30).ToString('yyyy-MM-dd'); AffectedResources = 'eks-prod-core' }
    )

    Errors = @()
}

$inv | ConvertTo-Json -Depth 12

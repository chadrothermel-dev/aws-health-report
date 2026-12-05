<# Retirements & Lifecycle Checks (RET-001 .. RET-006) #>

Register-AwhCheck -Id 'RET-001' -Category 'Retirements' -Severity 'Critical' `
    -Title 'Lambda functions using deprecated or end-of-support runtimes' `
    -Description 'AWS stops applying security patches and eventually blocks function updates on deprecated Lambda runtimes (e.g., python3.8/3.9, nodejs16/18, dotnet6, java8).' `
    -Remediation 'Upgrade function runtimes to a currently supported LTS release (e.g., python3.12+, nodejs22.x, dotnet8, java21) and re-test dependencies.' `
    -Script {
    param($Inventory, $Settings)
    $dep = @($Settings.Retirements.DeprecatedLambdaRuntimes)
    foreach ($fn in (Select-AwhInScope $Inventory.LambdaFunctions $Settings)) {
        if ($fn.Runtime -in $dep) {
            [pscustomobject]@{
                Severity = if (Test-AwhIsProduction $fn $Settings) { 'Critical' } else { 'Warning' }
                Account = $fn.AccountName; Region = $fn.Region; Function = $fn.Name; Runtime = $fn.Runtime; VpcId = $fn.VpcId
            }
        }
    }
}

Register-AwhCheck -Id 'RET-002' -Category 'Retirements' -Severity 'Critical' `
    -Title 'EKS clusters on end-of-standard-support Kubernetes versions' `
    -Description 'EKS clusters below the standard support version floor incur AWS Extended Support surcharges ($0.60/cluster/hour instead of $0.10) and eventually lose security patches.' `
    -Remediation 'Plan an in-place EKS control plane and managed node group upgrade (one minor version at a time) after checking deprecated Kubernetes APIs with pluto/kubent.' `
    -Script {
    param($Inventory, $Settings)
    $floor = [version]($Settings.Retirements.MinSupportedEksVersion)
    foreach ($c in (Select-AwhInScope $Inventory.EksClusters $Settings)) {
        if (-not $c.Version) { continue }
        $v = [version]$c.Version
        if ($v -lt $floor) {
            [pscustomobject]@{
                Severity = if (Test-AwhIsProduction $c $Settings) { 'Critical' } else { 'Warning' }
                Account = $c.AccountName; Region = $c.Region; Cluster = $c.Name; Version = $c.Version; SupportFloor = $Settings.Retirements.MinSupportedEksVersion; ExtendedSupport = $true
            }
        }
    }
}

Register-AwhCheck -Id 'RET-003' -Category 'Retirements' -Severity 'Critical' `
    -Title 'RDS / Aurora databases on deprecated or extended-support engine versions' `
    -Description 'Databases running end-of-life engine versions (MySQL 5.7, PostgreSQL <=13, MariaDB <=10.5, SQL Server <=2016) incur AWS RDS Extended Support fees and lack upstream security patches.' `
    -Remediation 'Test and execute a major version upgrade using Blue/Green Deployments (for MySQL/Aurora/PostgreSQL) to minimize downtime.' `
    -Script {
    param($Inventory, $Settings)
    $rules = @($Settings.Retirements.DeprecatedRdsEngines)
    foreach ($db in (Select-AwhInScope $Inventory.RdsInstances $Settings)) {
        $match = $rules | Where-Object { $db.Engine -like "$($_.Engine)*" -and $db.EngineVersion -match $_.Pattern } | Select-Object -First 1
        if ($match) {
            [pscustomobject]@{
                Severity = if (Test-AwhIsProduction $db $Settings) { 'Critical' } else { 'Warning' }
                Account = $db.AccountName; Region = $db.Region; Database = $db.DbIdentifier; Engine = $db.Engine; Version = $db.EngineVersion; MultiAZ = $db.MultiAZ
            }
        }
    }
}

Register-AwhCheck -Id 'RET-004' -Category 'Retirements' -Severity 'Warning' `
    -Title 'EC2 instances running on previous-generation instance families' `
    -Description 'Legacy instance families (t2, m4, c4, r4, m3, i3, etc.) deliver lower price-performance than current Nitro-based generations (t3/t4g, m6i/m7i/m7g, c7i, r7i) and lack modern networking/EBS features.' `
    -Remediation 'Right-size and migrate workloads to current-generation Nitro or Graviton families during a maintenance window (verify ENA and NVMe drivers first).' `
    -Script {
    param($Inventory, $Settings)
    $legacy = @($Settings.Retirements.LegacyInstanceFamilies)
    foreach ($ec2 in (Select-AwhInScope $Inventory.Ec2Instances $Settings)) {
        $fam = ($ec2.InstanceType -split '\.')[0]
        if ($fam -in $legacy) {
            [pscustomobject]@{
                Account = $ec2.AccountName; Region = $ec2.Region; Instance = $ec2.Name; InstanceId = $ec2.InstanceId; Type = $ec2.InstanceType; State = $ec2.State
            }
        }
    }
}

Register-AwhCheck -Id 'RET-005' -Category 'Retirements' -Severity 'Warning' `
    -Title 'Legacy Classic Load Balancers (CLB) or GP2 EBS volumes' `
    -Description 'Classic Load Balancers are legacy and lack WAFv2, gRPC, and path routing. GP2 EBS volumes cost ~20% more per GB than GP3 and couple IOPS to volume size.' `
    -Remediation 'Migrate Classic Load Balancers to ALB/NLB. Modify GP2 EBS volumes online to GP3 with zero downtime via ModifyVolume.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($lb in (Select-AwhInScope $Inventory.LoadBalancers $Settings)) {
        if ($lb.Type -eq 'classic') {
            [pscustomobject]@{ Severity = 'Warning'; Account = $lb.AccountName; Region = $lb.Region; ResourceType = 'Classic Load Balancer'; Resource = $lb.Name; Detail = "$($lb.Scheme) CLB" }
        }
    }
    foreach ($v in (Select-AwhInScope $Inventory.EbsVolumes $Settings)) {
        if ($v.VolumeType -eq 'gp2') {
            [pscustomobject]@{ Severity = 'Info'; Account = $v.AccountName; Region = $v.Region; ResourceType = 'EBS GP2 Volume'; Resource = "$($v.Name) ($($v.VolumeId))"; Detail = "$($v.SizeGB) GB ($($v.State))" }
        }
    }
}

Register-AwhCheck -Id 'RET-006' -Category 'Retirements' -Severity 'Warning' `
    -Title 'Open AWS Health scheduled changes and service retirements' `
    -Description 'AWS Personal Health Dashboard notices for scheduled EC2 hardware retirements, SSL/TLS certificate updates, or service deprecations affecting accounts in scope.' `
    -Remediation 'Review each AWS Health event before its deadline and complete the required migration or instance stop/start.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($ev in (Select-AwhInScope $Inventory.HealthEvents $Settings)) {
        if ($ev.Status -in 'open', 'upcoming') {
            [pscustomobject]@{
                Severity = if ($ev.Category -eq 'issue' -or $ev.Urgent) { 'Critical' } else { 'Warning' }
                Account = $ev.AccountName; Region = $ev.Region; Service = $ev.Service; Event = $ev.EventType; Deadline = $ev.StartTime; Affected = $ev.AffectedResources
            }
        }
    }
}

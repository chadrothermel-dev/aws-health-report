<# Compute, Cost/Orphans & Governance Checks (CMP-001..005, ORP-001..004, GOV-001..002, ADV-001) #>

Register-AwhCheck -Id 'CMP-001' -Category 'Compute' -Severity 'Critical' `
    -Title 'EC2 instances not enforcing IMDSv2' `
    -Description 'Instances with HttpTokens=optional allow IMDSv1, which is vulnerable to SSRF credential theft of the attached IAM instance role.' `
    -Remediation 'Set MetadataOptions HttpTokens=required on all EC2 instances and launch templates, and enforce IMDSv2 account-wide via ModifyInstanceMetadataDefaults.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($ec2 in (Select-AwhInScope $Inventory.Ec2Instances $Settings)) {
        if ($ec2.ImdsHttpTokens -ne 'required') {
            [pscustomobject]@{
                Severity = if (Test-AwhIsProduction $ec2 $Settings) { 'Critical' } else { 'Warning' }
                Account = $ec2.AccountName; Region = $ec2.Region; Instance = $ec2.Name; InstanceId = $ec2.InstanceId; HttpTokens = if ($ec2.ImdsHttpTokens) { $ec2.ImdsHttpTokens } else { 'optional' }
            }
        }
    }
}

Register-AwhCheck -Id 'CMP-002' -Category 'Compute' -Severity 'Warning' `
    -Title 'Running EC2 instances not managed by SSM or missing IAM profile' `
    -Description 'Instances unmanaged by AWS Systems Manager lack automated patching, inventory, and keyless Session Manager access.' `
    -Remediation 'Attach an IAM instance profile with AmazonSSMManagedInstanceCore and verify the SSM Agent can reach SSM VPC endpoints or NAT.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($ec2 in (Select-AwhInScope $Inventory.Ec2Instances $Settings)) {
        if ($ec2.State -ne 'running') { continue }
        $issues = @()
        if (-not $ec2.SsmManaged) { $issues += 'Not SSM managed' }
        if (-not $ec2.IamProfile) { $issues += 'No IAM instance profile' }
        if ($issues.Count) {
            [pscustomobject]@{ Account = $ec2.AccountName; Region = $ec2.Region; Instance = $ec2.Name; InstanceId = $ec2.InstanceId; Issues = ($issues -join '; ') }
        }
    }
}

Register-AwhCheck -Id 'CMP-003' -Category 'Compute' -Severity 'Critical' `
    -Title 'EKS clusters with unrestricted public API endpoint or missing control plane logging' `
    -Description 'EKS API servers open to 0.0.0.0/0 expose Kubernetes control plane authentication to the Internet; missing audit/authenticator logs impair incident investigation.' `
    -Remediation 'Restrict EKS publicAccessCidrs to corporate egress IPs or switch to private endpoint access, and enable all 5 control plane log types.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($c in (Select-AwhInScope $Inventory.EksClusters $Settings)) {
        $issues = @()
        if ($c.PublicEndpoint -and (@($c.PublicAccessCidrs) -contains '0.0.0.0/0')) { $issues += 'Public API open to 0.0.0.0/0' }
        if (-not $c.ControlPlaneLogging) { $issues += 'Control plane logging incomplete' }
        if ($issues.Count) {
            [pscustomobject]@{
                Severity = if ($issues -match '0\.0\.0\.0/0') { 'Critical' } else { 'Warning' }
                Account = $c.AccountName; Region = $c.Region; Cluster = $c.Name; Version = $c.Version; Issues = ($issues -join '; ')
            }
        }
    }
}

Register-AwhCheck -Id 'CMP-004' -Category 'Compute' -Severity 'Warning' `
    -Title 'Internet-facing Load Balancers or CloudFront without AWS WAF or strong TLS' `
    -Description 'Public-facing ALBs and CloudFront distributions should attach an AWS WAFv2 WebACL and enforce TLS 1.2+ security policies.' `
    -Remediation 'Associate a managed AWS WAFv2 WebACL (Core Rule Set + IP Reputation) and upgrade listener policies to TLS 1.2/1.3.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($lb in (Select-AwhInScope $Inventory.LoadBalancers $Settings)) {
        if ($lb.Scheme -ne 'internet-facing') { continue }
        $issues = @()
        if ($lb.Type -eq 'application' -and -not $lb.WafAssociated) { $issues += 'No AWS WAF attached' }
        if ($lb.MinTlsPolicy -and $lb.MinTlsPolicy -match '2015|2016|TLS-1-0|TLS-1-1') { $issues += "Weak TLS ($($lb.MinTlsPolicy))" }
        if ($issues.Count) {
            [pscustomobject]@{ Account = $lb.AccountName; Region = $lb.Region; Resource = $lb.Name; Type = $lb.Type.ToUpper(); Issues = ($issues -join '; ') }
        }
    }
    foreach ($cf in (Select-AwhInScope $Inventory.CloudFrontDistributions $Settings)) {
        $issues = @()
        if (-not $cf.WafAssociated) { $issues += 'No AWS WAF attached' }
        if ($cf.MinTlsVersion -and $cf.MinTlsVersion -match 'TLSv1$|TLSv1\.1|SSLv3') { $issues += "Weak TLS ($($cf.MinTlsVersion))" }
        if ($issues.Count) {
            [pscustomobject]@{ Account = $cf.AccountName; Region = 'global'; Resource = "$($cf.DomainName) ($($cf.DistributionId))"; Type = 'CloudFront'; Issues = ($issues -join '; ') }
        }
    }
}

Register-AwhCheck -Id 'CMP-005' -Category 'Governance & Resilience' -Severity 'Critical' `
    -Title 'Production workloads without AWS Backup coverage or failed backup jobs' `
    -Description 'Production EC2, RDS, and EFS workloads not covered by an AWS Backup plan or with failed/stale backup jobs put RPO/RTO objectives at risk.' `
    -Remediation 'Assign resources via Backup tag selection to a centralized AWS Backup plan with cross-region copy and Vault Lock.' `
    -Script {
    param($Inventory, $Settings)
    $prot = @{}; foreach ($p in @($Inventory.BackupProtected)) { if ($p.ResourceId) { $prot[$p.ResourceId] = $true } }
    foreach ($ec2 in (Select-AwhInScope $Inventory.Ec2Instances $Settings)) {
        if ($ec2.State -eq 'running' -and (Test-AwhIsProduction $ec2 $Settings) -and -not $prot[$ec2.InstanceId]) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $ec2.AccountName; Region = $ec2.Region; Resource = "$($ec2.Name) ($($ec2.InstanceId))"; Type = 'EC2'; Issue = 'No AWS Backup protection' }
        }
    }
    foreach ($j in (Select-AwhInScope $Inventory.BackupJobs $Settings)) {
        if ($j.Status -in 'FAILED', 'ABORTED', 'EXPIRED') {
            [pscustomobject]@{ Severity = 'Critical'; Account = $j.AccountName; Region = $j.Region; Resource = $j.ResourceName; Type = $j.ResourceType; Issue = "Backup job $($j.Status) ($($j.CompletedAt))" }
        }
    }
}

Register-AwhCheck -Id 'ORP-001' -Category 'Cost & Orphans' -Severity 'Warning' `
    -Title 'Unattached (available) EBS volumes' `
    -Description 'Unattached EBS volumes continue incurring full monthly storage charges even though no EC2 instance uses them.' `
    -Remediation 'Take a final snapshot if needed for retention, then delete unattached volumes.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($v in (Select-AwhInScope $Inventory.EbsVolumes $Settings)) {
        if ($v.State -eq 'available') {
            $age = Get-AwhDaysAgo $v.CreateTime
            [pscustomobject]@{
                Account = $v.AccountName; Region = $v.Region; Volume = "$($v.Name) ($($v.VolumeId))"; Type = $v.VolumeType; SizeGB = $v.SizeGB; AgeDays = if ($age -ge 0) { $age } else { '' }
            }
        }
    }
}

Register-AwhCheck -Id 'ORP-002' -Category 'Cost & Orphans' -Severity 'Warning' `
    -Title 'Unassociated Elastic IP addresses' `
    -Description 'AWS charges hourly for all public IPv4 addresses and unassociated Elastic IPs.' `
    -Remediation 'Release unassociated Elastic IPs (ec2:ReleaseAddress) that are no longer reserved for a planned workload.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($e in (Select-AwhInScope $Inventory.ElasticIps $Settings)) {
        if (-not $e.AssociationId) {
            [pscustomobject]@{ Account = $e.AccountName; Region = $e.Region; PublicIp = $e.PublicIp; AllocationId = $e.AllocationId }
        }
    }
}

Register-AwhCheck -Id 'ORP-003' -Category 'Cost & Orphans' -Severity 'Info' `
    -Title 'Empty Load Balancers, unused Security Groups, or unattached ENIs' `
    -Description 'Load Balancers with zero healthy targets still bill hourly (~$18+/mo each). Unused Security Groups and detached ENIs clutter network audits.' `
    -Remediation 'Decommission empty Load Balancers and remove orphaned ENIs and unused Security Groups.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($lb in (Select-AwhInScope $Inventory.LoadBalancers $Settings)) {
        if ($lb.HealthyTargets -eq 0) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $lb.AccountName; Region = $lb.Region; ResourceType = 'Load Balancer'; Resource = $lb.Name; Detail = '0 healthy targets' }
        }
    }
    foreach ($ni in (Select-AwhInScope $Inventory.NetworkInterfaces $Settings)) {
        if ($ni.Status -eq 'available') {
            [pscustomobject]@{ Severity = 'Info'; Account = $ni.AccountName; Region = $ni.Region; ResourceType = 'ENI'; Resource = $ni.EniId; Detail = "Detached ($($ni.PrivateIp))" }
        }
    }
    foreach ($sg in (Select-AwhInScope $Inventory.SecurityGroups $Settings)) {
        if ($sg.GroupName -ne 'default' -and $sg.AttachedEnis -eq 0) {
            [pscustomobject]@{ Severity = 'Info'; Account = $sg.AccountName; Region = $sg.Region; ResourceType = 'Security Group'; Resource = "$($sg.GroupName) ($($sg.GroupId))"; Detail = '0 attached ENIs' }
        }
    }
}

Register-AwhCheck -Id 'ORP-004' -Category 'Cost & Orphans' -Severity 'Info' `
    -Title 'Long-stopped EC2 instances and aged EBS snapshots' `
    -Description 'Stopped EC2 instances still pay for attached EBS volumes and Elastic IPs; aged snapshots accumulate incremental storage cost over time.' `
    -Remediation 'Terminate unneeded stopped instances after archiving AMIs, and manage snapshot retention with AWS Backup or Data Lifecycle Manager.' `
    -Script {
    param($Inventory, $Settings)
    $snapDays = [int]$Settings.Thresholds.OldSnapshotWarnDays
    foreach ($ec2 in (Select-AwhInScope $Inventory.Ec2Instances $Settings)) {
        if ($ec2.State -eq 'stopped') {
            [pscustomobject]@{ Account = $ec2.AccountName; Region = $ec2.Region; Type = 'Stopped EC2'; Resource = "$($ec2.Name) ($($ec2.InstanceId))"; Detail = "$($ec2.InstanceType) stopped" }
        }
    }
    foreach ($sn in (Select-AwhInScope $Inventory.EbsSnapshots $Settings)) {
        $age = Get-AwhDaysAgo $sn.StartTime
        if ($age -gt $snapDays) {
            [pscustomobject]@{ Account = $sn.AccountName; Region = $sn.Region; Type = 'Aged Snapshot'; Resource = $sn.SnapshotId; Detail = "$age days old ($($sn.VolumeSizeGB) GB)" }
        }
    }
}

Register-AwhCheck -Id 'GOV-001' -Category 'Governance & Resilience' -Severity 'Warning' `
    -Title 'AWS Config recorder disabled or non-compliant Config rules' `
    -Description 'AWS Config tracks resource configuration history and powers Security Hub controls. Disabled recorders leave compliance blind spots.' `
    -Remediation 'Enable AWS Config recording across all active regions and remediate non-compliant Config rules.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($cfg in (Select-AwhInScope $Inventory.ConfigRecorders $Settings)) {
        if (-not $cfg.Recording) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $cfg.AccountName; Region = $cfg.Region; Item = 'AWS Config Recorder'; Detail = 'Not recording' }
        }
    }
    foreach ($nc in (Select-AwhInScope $Inventory.ConfigNonCompliance $Settings)) {
        if ($nc.NonCompliantCount -gt 0) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $nc.AccountName; Region = $nc.Region; Item = $nc.RuleName; Detail = "$($nc.NonCompliantCount) non-compliant resource(s)" }
        }
    }
}

Register-AwhCheck -Id 'GOV-002' -Category 'Governance & Resilience' -Severity 'Info' `
    -Title 'Resources missing required governance tags' `
    -Description 'Missing CostCenter, Environment, or Owner tags prevents accurate FinOps chargeback, ownership routing, and automated backup policies.' `
    -Remediation 'Enforce tagging via AWS Organizations Tag Policies and IaC (Terraform/CloudFormation) default_tags.' `
    -Script {
    param($Inventory, $Settings)
    $req = @($Settings.Governance.RequiredTags | Where-Object { $_ })
    if (-not $req.Count) { return }
    $checkList = @(
        @{ Type = 'VPC'; Items = $Inventory.Vpcs; NameProp = 'Name' }
        @{ Type = 'EC2'; Items = $Inventory.Ec2Instances; NameProp = 'Name' }
        @{ Type = 'RDS'; Items = $Inventory.RdsInstances; NameProp = 'DbIdentifier' }
        @{ Type = 'S3';  Items = $Inventory.S3Buckets; NameProp = 'Name' }
    )
    foreach ($grp in $checkList) {
        foreach ($it in (Select-AwhInScope $grp.Items $Settings)) {
            $missing = @(foreach ($k in $req) { if (-not (Get-AwhTagValue $it.Tags $k)) { $k } })
            if ($missing.Count) {
                [pscustomobject]@{ Account = $it.AccountName; Region = $it.Region; Type = $grp.Type; Resource = $it.($grp.NameProp); MissingTags = ($missing -join ', ') }
            }
        }
    }
}

Register-AwhCheck -Id 'ADV-001' -Category 'Governance & Resilience' -Severity 'Warning' `
    -Title 'AWS Trusted Advisor high-impact recommendations' `
    -Description 'Red (Action Recommended) and Yellow (Investigation Recommended) checks from AWS Trusted Advisor across Cost, Security, Fault Tolerance, and Service Limits.' `
    -Remediation 'Review and remediate each Trusted Advisor finding or suppress intentional exceptions.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($ta in (Select-AwhInScope $Inventory.TrustedAdvisor $Settings)) {
        if ($ta.Status -in 'error', 'warning') {
            [pscustomobject]@{
                Severity = if ($ta.Status -eq 'error') { 'Warning' } else { 'Info' }
                Account = $ta.AccountName; Category = $ta.Category; Check = $ta.CheckName; Flagged = $ta.FlaggedResources; EstimatedMonthlySavings = $ta.EstimatedMonthlySavings
            }
        }
    }
}

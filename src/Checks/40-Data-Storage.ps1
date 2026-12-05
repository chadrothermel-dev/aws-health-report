<# Data & Storage Security Checks (DAT-001 .. DAT-007) #>

Register-AwhCheck -Id 'DAT-001' -Category 'Data & Storage' -Severity 'Critical' `
    -Title 'S3 buckets with Public Access Block disabled or public ACL/policy' `
    -Description 'S3 buckets without Block Public Access or with public ACLs/bucket policies risk unauthorized data exposure.' `
    -Remediation 'Enable all four S3 Block Public Access settings at both account and bucket levels; serve public web assets through CloudFront with Origin Access Control (OAC).' `
    -Script {
    param($Inventory, $Settings)
    foreach ($b in (Select-AwhInScope $Inventory.S3Buckets $Settings)) {
        $issues = @()
        if (-not $b.PublicAccessBlocked) { $issues += 'Block Public Access off' }
        if ($b.PublicAcl) { $issues += 'Public ACL' }
        if ($b.PublicPolicy) { $issues += 'Public Bucket Policy' }
        if ($issues.Count) {
            [pscustomobject]@{
                Severity = if ($b.PublicAcl -or $b.PublicPolicy) { 'Critical' } else { 'Warning' }
                Account = $b.AccountName; Region = $b.Region; Bucket = $b.Name; Issues = ($issues -join '; ')
            }
        }
    }
}

Register-AwhCheck -Id 'DAT-002' -Category 'Data & Storage' -Severity 'Warning' `
    -Title 'S3 buckets missing encryption, TLS-only policy, versioning, or logging' `
    -Description 'Production S3 buckets should enforce TLS (aws:SecureTransport), default encryption, versioning (for ransomware/accidental-delete recovery), and server access logging.' `
    -Remediation 'Add a Deny policy for aws:SecureTransport=false, enable SSE-KMS or SSE-S3, enable versioning, and configure access logging.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($b in (Select-AwhInScope $Inventory.S3Buckets $Settings)) {
        $issues = @()
        if (-not $b.Encryption -or $b.Encryption -eq 'None') { $issues += 'No encryption' }
        if (-not $b.TlsOnlyPolicy) { $issues += 'No TLS-only policy' }
        if ($b.Versioning -ne 'Enabled' -and (Test-AwhIsProduction $b $Settings)) { $issues += 'Versioning off' }
        if (-not $b.LoggingEnabled -and (Test-AwhIsProduction $b $Settings)) { $issues += 'Access logging off' }
        if ($issues.Count) {
            [pscustomobject]@{ Account = $b.AccountName; Region = $b.Region; Bucket = $b.Name; Encryption = $b.Encryption; Versioning = $b.Versioning; Issues = ($issues -join '; ') }
        }
    }
}

Register-AwhCheck -Id 'DAT-003' -Category 'Data & Storage' -Severity 'Critical' `
    -Title 'RDS / Aurora databases publicly accessible' `
    -Description 'Databases with PubliclyAccessible=true receive a public DNS endpoint reachable from the Internet whenever Security Groups allow it.' `
    -Remediation 'Set PubliclyAccessible to false, place DB subnet groups in private subnets only, and connect via private VPC routing or SSM port forwarding.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($db in (Select-AwhInScope $Inventory.RdsInstances $Settings)) {
        if ($db.PubliclyAccessible) {
            [pscustomobject]@{ Account = $db.AccountName; Region = $db.Region; Database = $db.DbIdentifier; Engine = "$($db.Engine) $($db.EngineVersion)"; VpcId = $db.VpcId; Endpoint = $db.Endpoint }
        }
    }
}

Register-AwhCheck -Id 'DAT-004' -Category 'Data & Storage' -Severity 'Warning' `
    -Title 'RDS / Aurora databases unencrypted, Single-AZ in prod, or weak backup/deletion protection' `
    -Description 'Production databases should be encrypted at rest, Multi-AZ for high availability, have deletion protection enabled, and retain automated backups >= 7 days.' `
    -Remediation 'Enable Multi-AZ, deletion protection, and backup retention >= 7 days. For unencrypted databases, snapshot, copy with KMS encryption, and restore.' `
    -Script {
    param($Inventory, $Settings)
    $minRet = [int]$Settings.Thresholds.RdsMinBackupRetention
    foreach ($db in (Select-AwhInScope $Inventory.RdsInstances $Settings)) {
        $prod = Test-AwhIsProduction $db $Settings
        $issues = @()
        if (-not $db.StorageEncrypted) { $issues += 'Unencrypted storage' }
        if ($prod -and -not $db.MultiAZ) { $issues += 'Single-AZ in prod' }
        if ($prod -and -not $db.DeletionProtection) { $issues += 'Deletion protection off' }
        if ($prod -and $db.BackupRetentionDays -lt $minRet) { $issues += "Backup retention $($db.BackupRetentionDays)d (<$minRet)" }
        if ($issues.Count) {
            [pscustomobject]@{
                Severity = if (-not $db.StorageEncrypted -or ($prod -and -not $db.MultiAZ)) { 'Critical' } else { 'Warning' }
                Account = $db.AccountName; Region = $db.Region; Database = $db.DbIdentifier; Engine = $db.Engine; Issues = ($issues -join '; ')
            }
        }
    }
}

Register-AwhCheck -Id 'DAT-005' -Category 'Data & Storage' -Severity 'Critical' `
    -Title 'Unencrypted EBS volumes, EFS file systems, or public snapshots' `
    -Description 'Data at rest on EBS volumes, EFS file systems, and snapshots must be encrypted with KMS, and snapshots must never be shared publicly.' `
    -Remediation 'Enable EBS encryption by default in every region, encrypt EFS at creation, and revoke public sharing on any public snapshots immediately.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($v in (Select-AwhInScope $Inventory.EbsVolumes $Settings)) {
        if (-not $v.Encrypted) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $v.AccountName; Region = $v.Region; Type = 'EBS Volume'; Resource = "$($v.Name) ($($v.VolumeId))"; Issue = "Unencrypted ($($v.SizeGB) GB)" }
        }
    }
    foreach ($e in (Select-AwhInScope $Inventory.EfsFileSystems $Settings)) {
        if (-not $e.Encrypted) {
            [pscustomobject]@{ Severity = 'Warning'; Account = $e.AccountName; Region = $e.Region; Type = 'EFS'; Resource = "$($e.Name) ($($e.FileSystemId))"; Issue = 'Unencrypted EFS file system' }
        }
    }
    foreach ($sn in (Select-AwhInScope $Inventory.EbsSnapshots $Settings)) {
        if ($sn.IsPublic -or -not $sn.Encrypted) {
            [pscustomobject]@{
                Severity = if ($sn.IsPublic) { 'Critical' } else { 'Warning' }
                Account = $sn.AccountName; Region = $sn.Region; Type = 'EBS Snapshot'; Resource = $sn.SnapshotId
                Issue = (@($(if ($sn.IsPublic) { 'PUBLICLY SHARED' }), $(if (-not $sn.Encrypted) { 'Unencrypted' })) | Where-Object { $_ }) -join '; '
            }
        }
    }
}

Register-AwhCheck -Id 'DAT-006' -Category 'Data & Storage' -Severity 'Warning' `
    -Title 'ElastiCache clusters without encryption or Multi-AZ' `
    -Description 'In-memory caches holding session tokens or application data should use TLS in-transit encryption, at-rest encryption, and Multi-AZ failover in production.' `
    -Remediation 'Migrate ElastiCache replication groups to enable TransitEncryptionEnabled, AtRestEncryptionEnabled, and MultiAZEnabled.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($c in (Select-AwhInScope $Inventory.ElastiCacheClusters $Settings)) {
        $issues = @()
        if (-not $c.AtRestEncrypted) { $issues += 'At-rest encryption off' }
        if (-not $c.TransitEncrypted) { $issues += 'In-transit TLS off' }
        if ((Test-AwhIsProduction $c $Settings) -and -not $c.MultiAZ) { $issues += 'Single-AZ in prod' }
        if ($issues.Count) {
            [pscustomobject]@{ Account = $c.AccountName; Region = $c.Region; Cluster = $c.Name; Engine = "$($c.Engine) $($c.EngineVersion)"; Issues = ($issues -join '; ') }
        }
    }
}

Register-AwhCheck -Id 'DAT-007' -Category 'Data & Storage' -Severity 'Warning' `
    -Title 'Production DynamoDB tables without Point-in-Time Recovery (PITR)' `
    -Description 'Without PITR, accidental table writes or deletes cannot be restored to per-second granularity over the last 35 days.' `
    -Remediation 'Enable Point-in-Time Recovery (PITR) on all production DynamoDB tables.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($t in (Select-AwhInScope $Inventory.DynamoDbTables $Settings)) {
        if ((Test-AwhIsProduction $t $Settings) -and -not $t.PitrEnabled) {
            [pscustomobject]@{ Account = $t.AccountName; Region = $t.Region; Table = $t.Name; BillingMode = $t.BillingMode; PitrEnabled = $false }
        }
    }
}

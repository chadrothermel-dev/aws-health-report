<# IAM & Security Posture Checks (IAM-001 .. IAM-005, SEC-001 .. SEC-005) #>

Register-AwhCheck -Id 'IAM-001' -Category 'IAM & Identity' -Severity 'Critical' `
    -Title 'AWS root account missing MFA or has active root access keys' `
    -Description 'The AWS root user has unrestricted permissions across the entire account. Hardware MFA must be enabled and root access keys must never exist.' `
    -Remediation 'Delete any root access keys immediately and enroll a hardware security key (FIDO2/YubiKey) or TOTP MFA on the root user.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($s in (Select-AwhInScope $Inventory.IamAccountSummaries $Settings)) {
        $issues = @()
        if (-not $s.RootMfaEnabled) { $issues += 'Root MFA disabled' }
        if ($s.RootAccessKeysPresent) { $issues += 'Root access keys present' }
        if ($issues.Count) {
            [pscustomobject]@{ Account = $s.AccountName; AccountId = $s.AccountId; Issues = ($issues -join '; ') }
        }
    }
}

Register-AwhCheck -Id 'IAM-002' -Category 'IAM & Identity' -Severity 'Critical' `
    -Title 'IAM users with console access missing MFA' `
    -Description 'Human IAM users with AWS Management Console passwords and no MFA device are a leading cause of account compromise.' `
    -Remediation 'Enforce MFA via IAM policy or migrate human identities to AWS IAM Identity Center (SSO) with IdP MFA.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($u in (Select-AwhInScope $Inventory.IamUsers $Settings)) {
        if ($u.ConsoleAccess -and -not $u.MfaEnabled) {
            [pscustomobject]@{ Account = $u.AccountName; UserName = $u.UserName; PasswordLastUsed = $u.PasswordLastUsed; CreatedAt = $u.CreatedAt }
        }
    }
}

Register-AwhCheck -Id 'IAM-003' -Category 'IAM & Identity' -Severity 'Warning' `
    -Title 'Stale IAM access keys or inactive IAM users' `
    -Description 'Long-lived IAM access keys older than the threshold (default 90 days) or unused IAM users increase credential-leak blast radius.' `
    -Remediation 'Rotate or delete aged access keys, disable unused IAM users, and prefer short-lived STS role credentials (OIDC / IAM Identity Center).' `
    -Script {
    param($Inventory, $Settings)
    $maxKey = [int]$Settings.Thresholds.AccessKeyMaxAgeDays
    $maxUser = [int]$Settings.Thresholds.InactiveUserMaxDays
    foreach ($u in (Select-AwhInScope $Inventory.IamUsers $Settings)) {
        foreach ($k in @($u.AccessKeys)) {
            if ($k.Status -eq 'Active') {
                $age = Get-AwhDaysAgo $k.CreatedAt
                if ($age -gt $maxKey) {
                    [pscustomobject]@{ Severity = if ($age -gt ($maxKey * 2)) { 'Critical' } else { 'Warning' }; Account = $u.AccountName; UserName = $u.UserName; Finding = "Active key $($k.AccessKeyId) aged $age days"; LastUsed = $k.LastUsed }
                }
            }
        }
        if ($u.ConsoleAccess -and $u.PasswordLastUsed) {
            $idle = Get-AwhDaysAgo $u.PasswordLastUsed
            if ($idle -gt $maxUser) {
                [pscustomobject]@{ Severity = 'Warning'; Account = $u.AccountName; UserName = $u.UserName; Finding = "Console inactive for $idle days"; LastUsed = $u.PasswordLastUsed }
            }
        }
    }
}

Register-AwhCheck -Id 'IAM-004' -Category 'IAM & Identity' -Severity 'Critical' `
    -Title 'Overly permissive IAM roles or unguarded external cross-account trusts' `
    -Description 'IAM roles granting wildcard AdministratorAccess (*:*) or trusting external AWS accounts without ExternalId/MFA conditions create confused-deputy and privilege-escalation risks.' `
    -Remediation 'Scope permissions down to least privilege using IAM Access Analyzer, and require sts:ExternalId or MFA on all third-party cross-account trust policies.' `
    -Script {
    param($Inventory, $Settings)
    $known = @($Inventory.Accounts | ForEach-Object { $_.AccountId })
    $trusted = @($Settings.Security.TrustedExternalAccounts)
    foreach ($r in (Select-AwhInScope $Inventory.IamRoles $Settings)) {
        $issues = @()
        if ($r.HasWildcardAdmin -and -not $r.IsServiceLinked) { $issues += 'Wildcard *:* admin policy' }
        foreach ($ext in @($r.TrustedAccounts)) {
            if ($ext -and $ext -notin $known -and (-not $r.HasExternalId -or $ext -notin $trusted)) {
                $issues += "External trust $ext$(if (-not $r.HasExternalId) { ' (no ExternalId)' })"
            }
        }
        if ($issues.Count) {
            [pscustomobject]@{
                Severity = if ($issues -match 'no ExternalId') { 'Critical' } else { 'Warning' }
                Account = $r.AccountName; RoleName = $r.RoleName; Issues = ($issues -join '; '); LastUsed = $r.LastUsed
            }
        }
    }
}

Register-AwhCheck -Id 'IAM-005' -Category 'IAM & Identity' -Severity 'Warning' `
    -Title 'Weak IAM account password policy' `
    -Description 'Account password policies shorter than 14 characters or missing complexity/reuse controls fail CIS AWS Foundations Benchmark.' `
    -Remediation 'Set minimum password length >= 14, require uppercase/lowercase/number/symbol, and prevent password reuse (last 24 passwords).' `
    -Script {
    param($Inventory, $Settings)
    $minLen = [int]$Settings.Security.MinPasswordLength
    foreach ($s in (Select-AwhInScope $Inventory.IamAccountSummaries $Settings)) {
        if (-not $s.PasswordPolicyCompliant -or $s.MinPasswordLength -lt $minLen) {
            [pscustomobject]@{ Account = $s.AccountName; AccountId = $s.AccountId; MinLength = $s.MinPasswordLength; RequiredMin = $minLen; Compliant = $s.PasswordPolicyCompliant }
        }
    }
}

Register-AwhCheck -Id 'SEC-001' -Category 'Security' -Severity 'Critical' `
    -Title 'Amazon GuardDuty disabled in active regions' `
    -Description 'GuardDuty provides continuous threat detection across CloudTrail, VPC Flow Logs, DNS, EKS, S3, and malware. Leaving it off in any active region creates a blind spot.' `
    -Remediation 'Enable GuardDuty organization-wide via delegated administrator across all opted-in regions.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($g in (Select-AwhInScope $Inventory.GuardDutyDetectors $Settings)) {
        if (-not $g.Enabled) {
            [pscustomobject]@{ Account = $g.AccountName; Region = $g.Region; Status = 'Disabled' }
        }
    }
}

Register-AwhCheck -Id 'SEC-002' -Category 'Security' -Severity 'Warning' `
    -Title 'AWS Security Hub disabled or compliance score below target' `
    -Description 'Security Hub aggregates CIS, AWS Foundational Security Best Practices (FSBP), and PCI-DSS posture scores across accounts.' `
    -Remediation 'Enable Security Hub centrally and remediate Critical/High failed controls to raise each standard above the target threshold.' `
    -Script {
    param($Inventory, $Settings)
    $target = [int]$Settings.Thresholds.SecurityHubScoreWarnPct
    foreach ($sh in (Select-AwhInScope $Inventory.SecurityHubStandards $Settings)) {
        if (-not $sh.Enabled -or $sh.ScorePct -lt $target) {
            [pscustomobject]@{
                Severity = if (-not $sh.Enabled -or $sh.ScorePct -lt ($target - 15)) { 'Critical' } else { 'Warning' }
                Account = $sh.AccountName; Region = $sh.Region; Standard = $sh.StandardName; Enabled = $sh.Enabled; ScorePct = "$($sh.ScorePct)%"; CriticalFindings = $sh.CriticalFindings; HighFindings = $sh.HighFindings
            }
        }
    }
}

Register-AwhCheck -Id 'SEC-003' -Category 'Security' -Severity 'Critical' `
    -Title 'CloudTrail missing multi-region trail, log validation, or KMS encryption' `
    -Description 'CloudTrail is the authoritative API audit log for AWS. Every account needs an active multi-region trail with log file validation and KMS encryption.' `
    -Remediation 'Deploy an AWS Organizations multi-region trail with log file integrity validation and KMS CMK encryption to a centralized, immutable S3 archive bucket.' `
    -Script {
    param($Inventory, $Settings)
    foreach ($acct in (Select-AwhInScope $Inventory.Accounts $Settings)) {
        $trails = @($Inventory.CloudTrails | Where-Object { $_.AccountId -eq $acct.AccountId })
        $goodMulti = @($trails | Where-Object { $_.IsMultiRegion -and $_.IsLogging })
        if (-not $goodMulti.Count) {
            [pscustomobject]@{ Severity = 'Critical'; Account = $acct.Name; Trail = '(none)'; Issue = 'No active multi-region CloudTrail found' }
            continue
        }
        foreach ($t in $goodMulti) {
            $issues = @()
            if (-not $t.LogFileValidation) { $issues += 'Log file validation off' }
            if (-not $t.KmsKeyId) { $issues += 'Not KMS encrypted' }
            if ($issues.Count) {
                [pscustomobject]@{ Severity = 'Warning'; Account = $acct.Name; Trail = $t.Name; Issue = ($issues -join '; ') }
            }
        }
    }
}

Register-AwhCheck -Id 'SEC-004' -Category 'Security' -Severity 'Warning' `
    -Title 'KMS customer-managed keys without automatic rotation' `
    -Description 'Customer-managed symmetric KMS keys should enable automatic annual key material rotation to reduce cryptographic exposure.' `
    -Remediation 'Enable automatic key rotation on each active symmetric CMK (kms:EnableKeyRotation).' `
    -Script {
    param($Inventory, $Settings)
    foreach ($k in (Select-AwhInScope $Inventory.KmsKeys $Settings)) {
        if ($k.KeyState -eq 'Enabled' -and $k.KeyManager -eq 'CUSTOMER' -and -not $k.RotationEnabled) {
            [pscustomobject]@{ Account = $k.AccountName; Region = $k.Region; KeyAlias = $k.Alias; KeyId = $k.KeyId; RotationEnabled = $false }
        }
    }
}

Register-AwhCheck -Id 'SEC-005' -Category 'Security' -Severity 'Warning' `
    -Title 'Secrets Manager secrets without automatic rotation' `
    -Description 'Database passwords and API keys stored in AWS Secrets Manager should rotate automatically to limit the impact of credential disclosure.' `
    -Remediation 'Enable automatic rotation with a managed Lambda rotation function (30-90 day schedule).' `
    -Script {
    param($Inventory, $Settings)
    $maxDays = [int]$Settings.Thresholds.SecretRotationMaxDays
    foreach ($s in (Select-AwhInScope $Inventory.Secrets $Settings)) {
        $age = Get-AwhDaysAgo $s.LastRotated
        if (-not $s.RotationEnabled -or ($age -ge 0 -and $age -gt $maxDays)) {
            [pscustomobject]@{
                Account = $s.AccountName; Region = $s.Region; Secret = $s.Name; RotationEnabled = $s.RotationEnabled; LastRotated = $s.LastRotated
            }
        }
    }
}

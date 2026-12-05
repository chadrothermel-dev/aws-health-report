@{
    # Settings used with samples\sample-inventory.json (fictional Contoso Cloud AWS Organization)
    Report = @{
        Title        = 'AWS Health Report'
        Organization = 'Contoso Ltd - Cloud Engineering'
        OutputPath   = '.\reports'
        Formats      = @('Html', 'Csv', 'Json')
        Type         = 'Both'
        OpenWhenDone = $false
        KeepReports  = 0
        ShowPassed   = $true
        Drawio       = $true
    }
    Partition = 'aws'
    Auth = @{
        Method             = 'Auto'
        Profile            = 'default'
        CredentialsFile    = ''
        ConfigFile         = ''
        CredentialXmlFile  = ''
        DefaultRegion      = 'us-east-1'
        OrganizationScan   = $true
        AssumeRoleName     = 'AwsHealthReportReadOnlyRole'
        ExternalId         = ''
        SessionName        = 'AwsHealthReport'
        SessionDurationSec = 3600
    }
    Scope = @{ Accounts = @(); ExcludeAccounts = @(); Regions = @('us-east-1', 'us-west-2'); ExcludeRegions = @() }
    AsBuilt = @{ Title = 'AWS As-Built & Architecture Report'; PreparedBy = 'Cloud Engineering'; DocumentVersion = '1.0'; Excel = $true; MaxChipsPerSubnet = 16; IncludeSecurityGroups = $true; IncludeRouteTables = $true }
    Thresholds = @{ SubnetIpUsageWarnPct = 80; SubnetIpUsageCritPct = 90; SecurityHubScoreWarnPct = 75; AccessKeyMaxAgeDays = 90; InactiveUserMaxDays = 90; UnattachedEbsWarnDays = 14; StoppedInstanceWarnDays = 30; OldSnapshotWarnDays = 180; BackupMaxAgeHours = 36; RdsMinBackupRetention = 7; SecretRotationMaxDays = 90 }
    Security = @{ SensitivePorts = @(22, 3389, 445, 1433, 3306, 5432, 5985, 5986, 6379, 9200, 27017, 23, 135, 139, 2049); MinTlsVersion = '1.2'; MinPasswordLength = 14; TrustedExternalAccounts = @('999988887777') }
    Governance = @{ RequiredTags = @('CostCenter', 'Environment', 'Owner'); NonProductionPattern = '(?i)non-?prod|dev|test|sandbox|lab|staging|qa' }
    Retirements = @{
        DeprecatedLambdaRuntimes = @('python3.7', 'python3.8', 'python3.9', 'nodejs14.x', 'nodejs16.x', 'nodejs18.x', 'dotnetcore3.1', 'dotnet6', 'java8', 'ruby2.7', 'ruby3.2', 'provided')
        MinSupportedEksVersion   = '1.30'
        DeprecatedRdsEngines     = @(
            @{ Engine = 'mysql';       Pattern = '^5\.|^8\.0\.([0-2]\d|3[0-4])' }
            @{ Engine = 'postgres';    Pattern = '^(9|10|11|12|13)\.' }
            @{ Engine = 'mariadb';     Pattern = '^10\.[0-5]\.' }
            @{ Engine = 'sqlserver';   Pattern = '^1[1-3]\.' }
            @{ Engine = 'aurora-mysql'; Pattern = '^5\.7' }
        )
        LegacyInstanceFamilies   = @('t1', 't2', 'm1', 'm2', 'm3', 'm4', 'c1', 'c3', 'c4', 'r3', 'r4', 'i2', 'i3', 'd2', 'hs1')
        WarnDaysBefore           = 180
    }
    Exclusions = @{ AccountPattern = ''; RegionPattern = ''; ResourcePattern = '' }
    Email = @{ Enabled = $false; SmtpServer = ''; Port = 587; UseSsl = $true; From = ''; To = @(); CredentialFile = ''; AttachFullReport = $true; OnlyWhenFindings = $false }
    DisabledChecks = @()
}

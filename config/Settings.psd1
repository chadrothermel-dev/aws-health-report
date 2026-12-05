@{
    # Copy to Settings.prod.psd1 (git-ignored) and edit for your AWS environment.
    # Any key omitted from your copy falls back to the defaults in this file.

    Report = @{
        Title        = 'AWS Health Report'
        Organization = 'Your Organization - Cloud Engineering'
        OutputPath   = '.\reports'
        Formats      = @('Html', 'Csv', 'Json')   # Html, Csv, Json
        Type         = 'Health'                    # Health, AsBuilt, Both
        OpenWhenDone = $false
        KeepReports  = 30                          # days to retain timestamped report folders (0 = keep all)
        ShowPassed   = $true
        Drawio       = $true                       # write network-topology.drawio (exports to Visio VSDX)
    }

    # AWS partition: 'aws' (commercial), 'aws-us-gov' (GovCloud), 'aws-cn' (China)
    Partition = 'aws'

    Auth = @{
        # Method: 'Auto' (Env -> Profile -> IMDSv2), 'Profile', 'Env', 'CredentialFile', 'InstanceRole'
        Method             = 'Auto'
        Profile            = 'default'
        CredentialsFile    = ''                    # default: ~/.aws/credentials
        ConfigFile         = ''                    # default: ~/.aws/config
        CredentialXmlFile  = ''                    # DPAPI-encrypted Export-Clixml (UserName = AccessKeyId, Password = SecretAccessKey)
        DefaultRegion      = 'us-east-1'
        # Optional cross-account / Organizations auditing via STS AssumeRole
        OrganizationScan   = $false                # discover accounts via organizations:ListAccounts
        AssumeRoleName     = 'AwsHealthReportReadOnlyRole'
        ExternalId         = ''
        SessionName        = 'AwsHealthReport'
        SessionDurationSec = 3600
    }

    Scope = @{
        # Empty = all accounts discovered (or current account when OrganizationScan = $false)
        Accounts           = @()                   # list of 12-digit AWS account IDs to include
        ExcludeAccounts    = @()                   # list of 12-digit AWS account IDs to skip
        Regions            = @()                   # empty = all enabled regions returned by ec2:DescribeRegions
        ExcludeRegions     = @()                   # e.g. @('ap-southeast-3')
    }

    AsBuilt = @{
        Title                 = 'AWS As-Built & Architecture Report'
        PreparedBy            = 'Cloud Engineering'
        DocumentVersion       = '1.0'
        Excel                 = $true              # requires ImportExcel; falls back to CSV
        MaxChipsPerSubnet     = 16                 # resource chips drawn per subnet; tables always keep full list
        IncludeSecurityGroups = $true              # include full SG rules table
        IncludeRouteTables    = $true              # include full Route Tables table
    }

    Thresholds = @{
        SubnetIpUsageWarnPct    = 80
        SubnetIpUsageCritPct    = 90
        SecurityHubScoreWarnPct = 75
        AccessKeyMaxAgeDays     = 90
        InactiveUserMaxDays     = 90
        UnattachedEbsWarnDays   = 14
        StoppedInstanceWarnDays = 30
        OldSnapshotWarnDays     = 180
        BackupMaxAgeHours       = 36
        RdsMinBackupRetention   = 7
        SecretRotationMaxDays   = 90
    }

    Security = @{
        SensitivePorts = @(22, 3389, 445, 1433, 3306, 5432, 5985, 5986, 6379, 9200, 27017, 23, 135, 139, 2049)
        MinTlsVersion  = '1.2'
        MinPasswordLength = 14
        TrustedExternalAccounts = @()              # 12-digit partner/vendor AWS account IDs explicitly approved
    }

    Governance = @{
        RequiredTags         = @('CostCenter', 'Environment', 'Owner')
        NonProductionPattern = '(?i)non-?prod|dev|test|sandbox|lab|staging|qa'
    }

    Retirements = @{
        DeprecatedLambdaRuntimes = @('python3.7', 'python3.8', 'python3.9', 'nodejs14.x', 'nodejs16.x', 'nodejs18.x', 'dotnetcore3.1', 'dotnet6', 'java8', 'ruby2.7', 'ruby3.2', 'provided')
        MinSupportedEksVersion   = '1.30'          # [verify] EKS standard support floor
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

    Exclusions = @{
        AccountPattern  = ''                       # regex on account name or ID
        RegionPattern   = ''                       # regex on region name
        ResourcePattern = ''                       # regex on resource name or ID
    }

    Email = @{
        Enabled          = $false
        SmtpServer       = ''
        Port             = 587
        UseSsl           = $true
        From             = ''
        To               = @()
        CredentialFile   = ''
        AttachFullReport = $true
        OnlyWhenFindings = $false
    }

    DisabledChecks = @()
}

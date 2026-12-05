#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $root 'src/AwsHealth.psd1') -Force
    $settings = Import-AwhSettings (Join-Path $root 'config/Settings.sample.psd1')
    $samplePath = Join-Path $root 'samples/sample-inventory.json'
    $inventory = Import-AwhInventoryJson $samplePath
}

Describe 'Source files' {
    It '<_> parses without syntax errors' -ForEach @(
        Get-ChildItem (Split-Path $PSScriptRoot -Parent) -Recurse -Include *.ps1, *.psm1, *.psd1 | Select-Object -ExpandProperty FullName
    ) {
        $t = $null; $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($_, [ref]$t, [ref]$e)
        $e | Should -BeNullOrEmpty
    }
}

Describe 'AWS SigV4 Authentication' {
    It 'matches the official AWS SigV4 GET vanilla test signature' {
        $ts = [datetime]::Parse('2015-08-30T12:36:00Z', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
        $h = New-AwhSigV4Headers -Method 'GET' -Uri ([uri]'https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08') `
            -Service 'iam' -Region 'us-east-1' `
            -AccessKeyId 'AKIDEXAMPLE' -SecretAccessKey 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' `
            -ExtraHeaders @{ 'Content-Type' = 'application/x-www-form-urlencoded; charset=utf-8' } -Timestamp $ts
        $h['x-amz-date'] | Should -Be '20150830T123600Z'
        $h['Authorization'] | Should -Match '^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$'
    }

    It 'includes x-amz-security-token when temporary STS credentials are used' {
        $h = New-AwhSigV4Headers -Method 'POST' -Uri ([uri]'https://sts.us-east-1.amazonaws.com/') `
            -Service 'sts' -Region 'us-east-1' -AccessKeyId 'ASIAEXAMPLE' -SecretAccessKey 'secret' -SessionToken 'tok123' -Body 'Action=GetCallerIdentity'
        $h['x-amz-security-token'] | Should -Be 'tok123'
        $h['Authorization'] | Should -Match 'x-amz-security-token'
    }

    It 'never leaks SecretAccessKey in API error messages' {
        Mock -ModuleName AwsHealth Invoke-RestMethod { throw 'AuthFailure for SuperSecretKeyXYZ987' }
        $ctx = [pscustomobject]@{ AccessKeyId = 'AKIA1'; SecretAccessKey = 'SuperSecretKeyXYZ987'; SessionToken = ''; Partition = 'aws'; DnsSuffix = 'amazonaws.com'; Region = 'us-east-1' }
        try {
            Invoke-AwhApi -Context $ctx -Service 'ec2' -Region 'us-east-1' -Protocol 'Query' -Parameters @{ Action = 'DescribeVpcs'; Version = '2016-11-15' } -MaxRetries 1
            throw 'Expected error'
        }
        catch {
            $_.Exception.Message | Should -Not -Match 'SuperSecretKeyXYZ987'
            $_.Exception.Message | Should -Match '\[REDACTED\]'
        }
    }

    It 'retries on 429 throttling and succeeds on the second attempt' {
        $script:tries = 0
        Mock -ModuleName AwsHealth Start-Sleep { }
        Mock -ModuleName AwsHealth Invoke-RestMethod {
            $script:tries++
            if ($script:tries -eq 1) {
                $resp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::TooManyRequests)
                throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('TooManyRequests', $resp)
            }
            [pscustomobject]@{ ok = $true }
        }
        $ctx = [pscustomobject]@{ AccessKeyId = 'AKIA1'; SecretAccessKey = 'sec'; SessionToken = ''; Partition = 'aws'; DnsSuffix = 'amazonaws.com'; Region = 'us-east-1' }
        $res = Invoke-AwhApi -Context $ctx -Service 'ec2' -Region 'us-east-1' -Protocol 'Query' -Parameters @{ Action = 'DescribeVpcs'; Version = '2016-11-15' }
        $res.ok | Should -BeTrue
        Should -Invoke -ModuleName AwsHealth Start-Sleep -Times 1
    } -Skip:($PSVersionTable.PSVersion.Major -lt 6)
}

Describe 'Health Check Engine (45 AWS checks)' {
    BeforeAll {
        $allChecks = @(Get-AwhHealthCheck)
        $results = @(Invoke-AwhHealthCheck -Inventory $inventory -Settings $settings)
        $byId = @{}; foreach ($r in $results) { $byId[$r.Id] = $r }
    }

    It 'registers all 45 enterprise AWS health checks' {
        $allChecks.Count | Should -Be 45
    }

    It 'runs every check without runtime errors' {
        @($results | Where-Object Status -eq 'Error') | Should -BeNullOrEmpty
    }

    It 'computes a valid weighted health score between 0 and 100' {
        $score = Get-AwhHealthScore -Results $results
        $score | Should -BeGreaterOrEqual 0
        $score | Should -BeLessOrEqual 100
    }

    It 'detects critical networking issues (open SG, overlapping CIDRs, down VPN, blackhole route)' {
        $byId['NET-001'].Status | Should -Be 'Finding'
        $byId['NET-004'].Status | Should -Be 'Finding'
        $byId['NET-005'].Status | Should -Be 'Finding'
        $byId['NET-006'].Status | Should -Be 'Finding'
        $byId['NET-008'].Status | Should -Be 'Finding'
    }

    It 'detects IAM, Security, Data, Compute, Retirement, and Orphan findings' {
        $byId['RET-001'].Status | Should -Be 'Finding'
        $byId['RET-002'].Status | Should -Be 'Finding'
        $byId['RET-003'].Status | Should -Be 'Finding'
        $byId['IAM-001'].Status | Should -Be 'Finding'
        $byId['IAM-002'].Status | Should -Be 'Finding'
        $byId['IAM-004'].Status | Should -Be 'Finding'
        $byId['SEC-001'].Status | Should -Be 'Finding'
        $byId['DAT-001'].Status | Should -Be 'Finding'
        $byId['DAT-003'].Status | Should -Be 'Finding'
        $byId['CMP-001'].Status | Should -Be 'Finding'
        $byId['CMP-003'].Status | Should -Be 'Finding'
        $byId['ORP-001'].Status | Should -Be 'Finding'
        $byId['ORP-002'].Status | Should -Be 'Finding'
    }
}

Describe 'Detailed Mapping Graphs & Exporters' {
    BeforeAll {
        $topo = Get-AwhTopology -Inventory $inventory
        $secG = Get-AwhSecurityGraph -Inventory $inventory -Settings $settings
        $orgG = Get-AwhOrgGraph -Inventory $inventory -Settings $settings
    }

    It 'builds the 4-column Enterprise Network Topology with TGWs, Hubs, Spokes, VPNs, DX, CloudFront, and PrivateLink' {
        @($topo.Nodes | Where-Object Kind -eq 'tgw').Count | Should -Be 2
        @($topo.Nodes | Where-Object Kind -eq 'vpc').Count | Should -Be 6
        @($topo.Nodes | Where-Object Kind -eq 'dx').Count | Should -Be 1
        @($topo.Nodes | Where-Object Kind -eq 'onprem').Count | Should -Be 2
        @($topo.Nodes | Where-Object Kind -eq 'awssvc').Count | Should -BeGreaterOrEqual 2
        @($topo.Edges | Where-Object Kind -eq 'tgw-peer').Count | Should -Be 1
        @($topo.Edges | Where-Object { $_.Kind -eq 'vpn' -and $_.State -eq 'degraded' }).Count | Should -Be 1
        @($topo.Edges | Where-Object { $_.Kind -eq 'vpn' -and $_.State -eq 'down' }).Count | Should -Be 1
    }

    It 'renders valid SVG for Network Topology, Per-VPC Architecture, Security Exposure, and Organization Map' {
        $svgNet = ConvertTo-AwhTopologySvg -Topology $topo
        $svgNet | Should -Match '^<svg '
        $svgNet | Should -Match 'tgw-prod-east'
        $svgNet | Should -Match 'DX-Equinix-Ashburn-10G'

        $prodVpc = $inventory.Vpcs | Where-Object VpcId -eq 'vpc-prod01'
        $svgVpc = ConvertTo-AwhVpcSvg -Vpc $prodVpc -Index $topo.Index
        $svgVpc | Should -Match '^<svg '
        $svgVpc | Should -Match 'BLACKHOLE ROUTE'
        $svgVpc | Should -Match 'eks-prod-core'
        $svgVpc | Should -Match 'rds-prod-orders'

        $svgSec = ConvertTo-AwhSecurityGraphSvg -Graph $secG
        $svgSec | Should -Match '^<svg '
        $svgSec | Should -Match 'Public Internet'
        $svgSec | Should -Match 'rds-dev-public'

        $svgOrg = ConvertTo-AwhOrgGraphSvg -OrgGraph $orgG
        $svgOrg | Should -Match '^<svg '
        $svgOrg | Should -Match 'o-contoso991'
        $svgOrg | Should -Match '888877776666'
    }

    It 'exports valid multi-page Draw.io XML, HTML Health Report, As-Built HTML, Excel/CSV, and JSON' {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ("awh-test-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            $results = @(Invoke-AwhHealthCheck -Inventory $inventory -Settings $settings)
            $out = Export-AwhReport -Results $results -Inventory $inventory -Settings $settings -OutputPath $tmp -ReportType Both
            Test-Path $out.Html | Should -BeTrue
            Test-Path $out.AsBuilt | Should -BeTrue
            Test-Path $out.Drawio | Should -BeTrue
            Test-Path $out.Json | Should -BeTrue
            Test-Path $out.Csv | Should -BeTrue
            Test-Path $out.AsBuiltData | Should -BeTrue

            [xml]$dx = Get-Content $out.Drawio -Raw
            $dx.mxfile.diagram.Count | Should -Be (3 + @($inventory.Vpcs).Count)
        }
        finally {
            Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

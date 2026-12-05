# AWS Health Report

**Enterprise-grade health, security, as-built documentation, and multi-view architecture mapping diagrams for Amazon Web Services — with zero AWS SDK dependencies and zero licensing cost.**

Companion to [azure-health-report](https://github.com/chadrothermel-dev/azure-health-report) and [vsphere-health-report](https://github.com/chadrothermel-dev/vsphere-health-report): same offline-testable PowerShell engine, built natively for **multi-account, multi-region AWS Organizations** using pure-PowerShell **AWS Signature Version 4 (SigV4)** REST calls.

| Output | Use it for |
|---|---|
| **Health Report** (`AwsHealthReport.html`) | Daily/weekly executive & engineering review: **45 checks** across Retirements, Networking, IAM, Security, Data & Storage, Compute, Cost & Orphans, and Governance — plus **3 interactive mapping diagrams** (Network Topology, Security Exposure & SG Trust Map, Organization & Cross-Account Map) |
| **As-Built Document** (`AwsAsBuilt.html`) | Audit, handover & DR architecture doc: cover page, TOC, all 3 overview maps, **a deep AZ/Subnet/Resource diagram for every VPC**, and 20+ configuration tables. Prints cleanly to PDF |
| **Excel Workbook** (`AwsAsBuilt.xlsx`) | One auto-filtered, styled sheet per inventory table (uses `ImportExcel`, CSV fallback) |
| **Editable Diagram** (`network-topology.drawio`) | Opens in [diagrams.net](https://app.diagrams.net) / draw.io desktop: Page 1 Network Overview, Page 2 Security Exposure, Page 3 Organization & Cross-Account Map, Pages 4..N one swimlane per VPC. **File > Export as > VSDX** gives a Visio file |

[![AWS Health Report Preview](docs/health-report.png)](https://chadrothermel-dev.github.io/aws-health-report/sample-health-report.html)

> **Open the live interactive HTML reports in your browser (GitHub Pages):**
> - **Interactive Health Report:** [sample-health-report.html](https://chadrothermel-dev.github.io/aws-health-report/sample-health-report.html) (repo file: [`docs/sample-health-report.html`](docs/sample-health-report.html))
> - **Interactive As-Built & Architecture Document:** [sample-asbuilt.html](https://chadrothermel-dev.github.io/aws-health-report/sample-asbuilt.html) (repo file: [`docs/sample-asbuilt.html`](docs/sample-asbuilt.html))
> - **Downloadable Artifacts:** [`docs/sample-asbuilt.xlsx`](docs/sample-asbuilt.xlsx) (Excel workbook) · [`docs/sample-topology.drawio`](docs/sample-topology.drawio) (editable diagrams.net / Visio) · [`samples/sample-inventory.json`](samples/sample-inventory.json)

---

## Detailed Mapping Graphs (4 Views)

Every diagram is computed deterministically from AWS control-plane metadata (no agents, no packet sniffing, no external SaaS) and includes interactive zoom (`-` / `100%` / `+` / `Fit`) and hover tooltips. Click any diagram below to open the live interactive report.

| View | What it maps |
|---|---|
| **1. Enterprise Network Topology** | 4-column architecture: **Edge / On-Premises** (Customer Gateways with peer IP & BGP ASN, Direct Connect bandwidth/VIFs, CloudFront) → **Transit & Hubs** (Transit Gateways with ASN & cross-region peerings, Inspection/Hub VPCs with AWS Network Firewall) → **Spoke & Workload VPCs** (Account, Region, CIDRs, AZ count, Flow Logs `FL:ON`/`NO-FL`, `CIDR OVERLAP` alerts, service badges) → **External Partner VPCs & AWS PrivateLink / Gateway Services** (`S3`, `Secrets Manager`, `SSM`, etc.). VPN edges display live tunnel telemetry (`2/2 UP`, amber `1/2 UP`, red dotted `0/2 UP`). |
| **2. Per-VPC Deep Architecture Diagram** | One container per VPC showing Flow Logs & Overlap status, attached Gateways (`IGW`, `TGW`, `Gateway VPCE`, `Route 53 Private Zones`), and every subnet grouped by **Tier** (`PUBLIC`, `FIREWALL`, `PRIVATE-NAT`, `PRIVATE-TGW`, `ISOLATED`) and **Availability Zone**, with IPv4 utilization bars, Route Table targets + **`BLACKHOLE ROUTE`** alerts, NACL badges, and color-coded chips for **18 AWS resource kinds** (`EC2`, `ALB`, `NLB`, `GWLB`, `CLB`, `RDS`, `EKS`, `ECS`, `LMB`, `NAT`, `NFW`, `VPCE`, `EFS`, `MEM`, `R53`, `ENI`). Red-bordered chips highlight public IPs, IMDSv1, missing WAF, or public RDS. |
| **3. Security Exposure & SG Blast-Radius Map** | 4-tier attack-surface flow: **Internet (`0.0.0.0/0` / `::/0`) & CloudFront** → **Public Entry Points** (Internet-facing LBs, Public EC2s, Public RDS, Public S3, Public EKS APIs) → **Security Group-to-Security Group Trust Chains** (`sg-alb -> sg-app :8080 -> sg-rds :5432`) → **Private Data Stores**. Direct Internet-to-management/DB/S3/EKS violations glow red. |
| **4. Organization & Cross-Account Trust Map** | AWS Organization account cards grouped by OU showing **GuardDuty (`GD`)**, **CloudTrail (`CT`)**, and **Security Hub (`SH %`)** status per account, plus directed cross-account **IAM Role Trust** (flagging external roles missing `ExternalId`) and **Cross-Account VPC Peering** edges to trusted partners vs. unverified external AWS accounts. |

### 1. Enterprise Network Topology
[![Enterprise Network Topology](docs/topology-overview.png)](https://chadrothermel-dev.github.io/aws-health-report/sample-health-report.html)

### 2. Per-VPC Detailed Architecture (Subnets, AZs, Route Tables & Resources)
[![Per-VPC Architecture Diagram](docs/topology-vpc.png)](https://chadrothermel-dev.github.io/aws-health-report/sample-asbuilt.html#vpcs)

### 3. Security Exposure & Security Group Trust Map
[![Security Exposure and SG Map](docs/security-exposure.png)](https://chadrothermel-dev.github.io/aws-health-report/sample-health-report.html)

### 4. AWS Organization & Cross-Account Trust Map
[![AWS Organization and Cross-Account Map](docs/org-accounts.png)](https://chadrothermel-dev.github.io/aws-health-report/sample-health-report.html)

### As-Built Documentation Cover
[![AWS As-Built Report Cover](docs/asbuilt-cover.png)](https://chadrothermel-dev.github.io/aws-health-report/sample-asbuilt.html)

---

## Quick Start

### 1. Try it offline with the sample AWS Organization (no AWS account needed)

```powershell
.\Invoke-AwsHealthReport.ps1 -SampleData .\samples\sample-inventory.json -ConfigPath .\config\Settings.sample.psd1 -ReportType Both -Open
```

### 2. Connect to a live AWS account or AWS Organization (read-only)

1. Attach the AWS managed **`SecurityAudit`** + **`ViewOnlyAccess`** (or **`ReadOnlyAccess`**) policies to your reporting IAM user/role.
2. For multi-account AWS Organizations scanning, deploy a read-only role (default name `AwsHealthReportReadOnlyRole`) in member accounts trusting your management/audit account, and set `Auth.OrganizationScan = $true` in your settings copy.
3. Copy and edit your config:

```powershell
Copy-Item .\config\Settings.psd1 .\config\Settings.prod.psd1   # git-ignored
.\Invoke-AwsHealthReport.ps1 -ConfigPath .\config\Settings.prod.psd1 -Profile my-audit-profile -ReportType Both -Open
```

**Supported Authentication Methods (zero AWS modules required):**
- `Env`: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`
- `Profile`: `~/.aws/credentials` and `~/.aws/config` (including `role_arn` + `source_profile` chaining)
- `CredentialFile`: DPAPI-encrypted `Get-Credential | Export-Clixml .\config\aws.cred.xml`
- `InstanceRole`: EC2 IMDSv2 metadata token
- `Partition`: Commercial (`aws`), **AWS GovCloud (`aws-us-gov`)**, and China (`aws-cn`)

---

## What It Checks (45 Checks)

- **Retirements (6):** `RET-001` Deprecated Lambda runtimes · `RET-002` EKS Extended Support versions · `RET-003` EOL RDS/Aurora engine versions · `RET-004` Legacy EC2 families (t2/m4/c4/r4/i3) · `RET-005` Classic Load Balancers & GP2 EBS volumes · `RET-006` Open AWS Health retirement events
- **Networking (10):** `NET-001` Security Groups open to `0.0.0.0/0` on sensitive ports · `NET-002` VPCs without Flow Logs · `NET-003` Inactive VPC Peerings / TGW attachments · `NET-004` Overlapping VPC CIDRs · `NET-005` Site-to-Site VPN tunnels DOWN & degraded Direct Connect VIFs · `NET-006` Blackhole routes · `NET-007` EC2 instances with public IPs · `NET-008` Subnet IPv4 exhaustion · `NET-009` Default VPCs in active use · `NET-010` External cross-account peerings
- **IAM & Identity (5):** `IAM-001` Root MFA / root access keys · `IAM-002` Console IAM users without MFA · `IAM-003` Stale access keys (>90d) / inactive users · `IAM-004` Wildcard `*:*` admin roles & external trusts missing `ExternalId` · `IAM-005` Weak password policy
- **Security (5):** `SEC-001` GuardDuty disabled · `SEC-002` Security Hub disabled / low score · `SEC-003` CloudTrail multi-region / validation / KMS · `SEC-004` KMS CMK rotation off · `SEC-005` Secrets Manager rotation off
- **Data & Storage (7):** `DAT-001` Public S3 buckets / BPA disabled · `DAT-002` S3 encryption, TLS-only policy, versioning, logging · `DAT-003` Publicly accessible RDS/Aurora · `DAT-004` RDS encryption, Single-AZ prod, backup retention, deletion protection · `DAT-005` Unencrypted EBS/EFS & public snapshots · `DAT-006` ElastiCache encryption & Multi-AZ · `DAT-007` DynamoDB PITR off in prod
- **Compute (4):** `CMP-001` EC2 IMDSv2 not enforced · `CMP-002` EC2 not SSM managed / no IAM profile · `CMP-003` EKS public API `0.0.0.0/0` & control plane logging · `CMP-004` Internet-facing ALB/CloudFront missing WAF or weak TLS
- **Cost & Orphans (4):** `ORP-001` Unattached EBS volumes · `ORP-002` Unassociated Elastic IPs · `ORP-003` Empty Load Balancers, detached ENIs, unused SGs · `ORP-004` Long-stopped EC2 & aged snapshots
- **Governance & Resilience (4):** `CMP-005` Prod workloads without AWS Backup / failed jobs · `GOV-001` AWS Config disabled / non-compliant rules · `GOV-002` Missing required tags · `ADV-001` Trusted Advisor high-impact recommendations

---

## Development & Testing

```powershell
# Regenerate sample AWS Organization inventory
.\samples\New-SampleAwsOrg.ps1 | Set-Content .\samples\sample-inventory.json -Encoding UTF8

# Run full Pester test suite (SigV4 signing, client pagination/retry, all 4 graphs, 45 checks, all exporters)
Invoke-Pester .\tests -Output Detailed
```

## License

[MIT](LICENSE)

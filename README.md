# AWS VPC Network Security & Exposure Analyzer

A Python-based AWS cloud security assessment tool built with **Boto3** to identify network security misconfigurations, analyze exposure risks, and generate security reports.

## Project Overview

The AWS VPC Network Security & Exposure Analyzer evaluates the network configuration of a selected Amazon VPC using read-only AWS API calls.

It examines security groups, network ACLs, subnets, route tables, and Internet Gateways to identify potentially risky configurations and provide remediation recommendations.

## Key Features

- **Security Group Analysis:** Detects publicly accessible SSH (22), RDP (3389), HTTP (80), and HTTPS (443) rules.
- **Network ACL Analysis:** Identifies potentially risky inbound and outbound network access rules.
- **Subnet Analysis:** Classifies subnets as public or private based on routing and public IP configuration.
- **Route Table Analysis:** Examines default routes and Internet Gateway connectivity.
- **Internet Gateway Analysis:** Identifies VPC connectivity to the public internet.
- **Risk Classification:** Categorizes findings by Critical, High, Medium, and Low severity.
- **Automated Reporting:** Generates JSON and HTML security reports.
- **Remediation Guidance:** Provides recommendations for identified findings.

## Technology Stack

- Python 3
- AWS Boto3
- Amazon VPC
- AWS EC2 APIs
- JSON
- HTML
- Python unittest

## Project Architecture

```text
aws-vpc-network-security-analyzer/
│
├── src/
│   └── analyzer.py
│
├── tests/
│   └── test_analyzer.py
│
├── reports/
│   ├── security_report.json
│   └── security_report.html
│
├── .gitignore
├── README.md
└── requirements.txt
```

## AWS Resources Analyzed

- Amazon VPC
- Subnets
- Security Groups
- Network ACLs
- Route Tables
- Internet Gateways

## Security Assessment Results

Tested against a dedicated AWS VPC lab environment in the `ap-south-1` region.

| Assessment | Result |
|---|---:|
| VPC subnets | 2 |
| Route tables | 3 |
| Security groups | 3 |
| Network ACLs | 3 |
| Internet Gateways | 1 |
| Total findings | 11 |
| Critical findings | 0 |
| High findings | 2 |
| Medium findings | 9 |
| Low findings | 0 |

*These results represent the configuration of the test environment at the time of analysis. Findings are configuration-based indicators and do not automatically establish that a resource has been compromised.*

## Automated Testing

The project includes unit tests for security group and network ACL analysis.

Run the tests:

```bash
python -m unittest discover -s tests -v
```

**Test result: 13 tests passed.**

## Installation and Usage

### 1. Clone the repository

```bash
git clone https://github.com/dhirenpadia2080/aws-vpc-network-security-analyzer.git
```

### 2. Navigate to the project

```bash
cd aws-vpc-network-security-analyzer
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure AWS credentials

Configure AWS credentials using an authorized AWS IAM identity with the required read-only EC2 permissions.

```bash
aws configure
```

Select the appropriate AWS region, such as:

```text
ap-south-1
```

### 5. Run the analyzer

```bash
python src/analyzer.py
```

The analyzer generates:

- `reports/security_report.json`
- `reports/security_report.html`

## Security Considerations

- Uses AWS API calls to inspect configuration.
- Does not intentionally modify or delete AWS resources.
- Requires appropriate read-only permissions for the resources being analyzed.
- Never commit AWS credentials, access keys, secret keys, or tokens to GitHub.

## Learning Outcomes

Through this project, I gained practical experience in:

- AWS VPC network security assessment.
- Security Group and Network ACL analysis.
- Identifying public network exposure.
- Python automation using Boto3.
- AWS infrastructure security monitoring.
- JSON and HTML report generation.
- Unit testing and security remediation recommendations.

## Author

**Dhiren Padia**

GitHub: https://github.com/dhirenpadia2080

---

*Developed as part of my hands-on AWS Cloud Security portfolio.*

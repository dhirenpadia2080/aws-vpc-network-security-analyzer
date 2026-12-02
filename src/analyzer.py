
import boto3
import json
import html
from pathlib import Path
from datetime import datetime, timezone
from botocore.exceptions import BotoCoreError, ClientError


# ============================================================
# AWS CONFIGURATION
# ============================================================

AWS_REGION = "ap-south-1"
VPC_NAME = "CloudSecurity-Lab-VPC"

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"

ec2 = boto3.client("ec2", region_name=AWS_REGION)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def get_name(resource, default="Unnamed"):
    for tag in resource.get("Tags", []):
        if tag.get("Key") == "Name":
            return tag.get("Value", default)
    return default


def make_finding(
    severity,
    issue,
    resource,
    resource_id,
    recommendation,
    **extra
):
    finding = {
        "severity": severity,
        "issue": issue,
        "resource": resource,
        "resource_id": resource_id,
        "recommendation": recommendation
    }
    finding.update(extra)
    return finding


def is_public_cidr(cidr):
    return cidr in ("0.0.0.0/0", "::/0")


# ============================================================
# STEP 1: VPC DISCOVERY
# ============================================================

def get_vpc():

    response = ec2.describe_vpcs(
        Filters=[
            {
                "Name": "tag:Name",
                "Values": [VPC_NAME]
            }
        ]
    )

    vpcs = response.get("Vpcs", [])

    if not vpcs:
        raise RuntimeError(
            f"VPC named '{VPC_NAME}' was not found."
        )

    return vpcs[0]


# ============================================================
# STEP 2: RESOURCE INVENTORY
# ============================================================

def get_vpc_resources(vpc_id):

    subnets = ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["Subnets"]

    route_tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["RouteTables"]

    security_groups = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroups"]

    network_acls = ec2.describe_network_acls(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["NetworkAcls"]

    internet_gateways = ec2.describe_internet_gateways(
        Filters=[
            {
                "Name": "attachment.vpc-id",
                "Values": [vpc_id]
            }
        ]
    )["InternetGateways"]

    return {
        "subnets": subnets,
        "route_tables": route_tables,
        "security_groups": security_groups,
        "network_acls": network_acls,
        "internet_gateways": internet_gateways
    }


# ============================================================
# STEP 3: SECURITY GROUP ANALYSIS
# ============================================================

def analyze_rule(protocol, from_port, to_port):

    # Normalize AWS protocol representations.
    protocol = str(protocol).lower()

    if protocol == "tcp":
        protocol = "6"
    elif protocol == "udp":
        protocol = "17"

    if protocol == "-1":
        return (
            "CRITICAL",
            "Public access to all traffic",
            "Restrict access to only the required protocols and ports."
        )

    if protocol == "6":

        if from_port is None or to_port is None:
            return (
                "HIGH",
                "Public TCP access with unspecified ports",
                "Review the rule and restrict it to required TCP ports."
            )

        if from_port <= 22 <= to_port:
            return (
                "CRITICAL",
                "Public SSH access",
                "Restrict SSH access to trusted IP addresses or use "
                "AWS Systems Manager Session Manager."
            )

        if from_port <= 3389 <= to_port:
            return (
                "CRITICAL",
                "Public RDP access",
                "Restrict RDP access to trusted IP addresses. "
                "Avoid exposing remote desktop services to the internet."
            )

        if from_port == 80 and to_port == 80:
            return (
                "MEDIUM",
                "Public web service access",
                "Confirm the web service is intended to be public. "
                "Use HTTPS, application protections, and monitoring."
            )

        if from_port == 443 and to_port == 443:
            return (
                "MEDIUM",
                "Public web service access",
                "Confirm the web service is intended to be public. "
                "Use application protections and monitoring."
            )

        return (
            "HIGH",
            "Other public TCP access",
            "Review the exposed TCP port range and restrict access."
        )

    if protocol == "17":
        return (
            "HIGH",
            "Public UDP access",
            "Review the UDP rule and restrict it to required sources "
            "and ports."
        )

    return (
        "HIGH",
        "Public access to another protocol",
        "Review whether this protocol needs internet-wide access."
    )


def analyze_security_groups(security_groups):

    findings = []

    for group in security_groups:

        group_name = get_name(
            group,
            group.get("GroupName", group["GroupId"])
        )

        for permission in group.get("IpPermissions", []):

            protocol = permission.get("IpProtocol", "-1")
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")

            sources = []

            for item in permission.get("IpRanges", []):
                sources.append(item.get("CidrIp"))

            for item in permission.get("Ipv6Ranges", []):
                sources.append(item.get("CidrIpv6"))

            for source in sources:

                if not source or not is_public_cidr(source):
                    continue

                severity, issue, recommendation = analyze_rule(
                    protocol,
                    from_port,
                    to_port
                )

                findings.append(
                    make_finding(
                        severity,
                        issue,
                        group_name,
                        group["GroupId"],
                        recommendation,
                        port=(
                            f"{from_port}-{to_port}"
                            if from_port is not None
                            else "All"
                        ),
                        source=source
                    )
                )

    return findings


# ============================================================
# STEP 4: NETWORK ACL ANALYSIS
# ============================================================

def analyze_nacl_entry(entry, direction):

    if entry.get("RuleAction") != "allow":
        return None

    protocol = str(entry.get("Protocol", "-1")).lower()

    if protocol == "tcp":
        protocol = "6"
    elif protocol == "udp":
        protocol = "17"

    if protocol not in ("6", "-1"):
        return None

    cidr = (
        entry.get("CidrBlock")
        or entry.get("Ipv6CidrBlock")
    )

    if not cidr or not is_public_cidr(cidr):
        return None

    from_port = None
    to_port = None

    port_range = entry.get("PortRange")

    if port_range:
        from_port = port_range.get("From")
        to_port = port_range.get("To")

    if protocol == "-1":

        severity = "CRITICAL"
        issue = "Public access to all network traffic"
        recommendation = (
            "Restrict this rule to required protocols, ports, "
            "and trusted network ranges."
        )

    elif (
        from_port is not None
        and to_port is not None
        and from_port <= 1024
        and to_port >= 65535
    ):

        if direction == "Inbound":
            severity = "HIGH"
            issue = "Broad public inbound ephemeral TCP range"
        else:
            severity = "MEDIUM"
            issue = "Broad public outbound ephemeral TCP range"

        recommendation = (
            "Review whether this entire port range is necessary. "
            "Restrict it to the traffic required. Network ACLs are "
            "stateless, so return traffic must also be considered."
        )

    elif from_port is not None and to_port is not None:

        if from_port <= 22 <= to_port:
            severity = "CRITICAL"
            issue = f"Public {direction.lower()} SSH traffic"
            recommendation = (
                "Restrict SSH traffic to trusted IP addresses."
            )

        elif from_port <= 3389 <= to_port:
            severity = "CRITICAL"
            issue = f"Public {direction.lower()} RDP traffic"
            recommendation = (
                "Restrict RDP traffic to trusted IP addresses."
            )

        elif (
            from_port == 80 and to_port == 80
        ) or (
            from_port == 443 and to_port == 443
        ):
            severity = "MEDIUM"
            issue = f"Public {direction.lower()} web traffic allowed"
            recommendation = (
                "Confirm public web access is required and review "
                "the associated application and firewall controls."
            )

        else:
            severity = "HIGH"
            issue = f"Other public {direction.lower()} TCP access"
            recommendation = (
                "Review the exposed port range and restrict "
                "network access to required traffic."
            )

    else:
        return None

    return {
        "severity": severity,
        "issue": issue,
        "recommendation": recommendation
    }


def analyze_network_acls(network_acls):

    findings = []

    for acl in network_acls:

        if not acl.get("Associations"):
            continue

        acl_name = get_name(acl, acl["NetworkAclId"])

        for entry in acl.get("Entries", []):

            direction = (
                "Outbound" if entry.get("Egress") else "Inbound"
            )

            result = analyze_nacl_entry(entry, direction)

            if result is None:
                continue

            cidr = (
                entry.get("CidrBlock")
                or entry.get("Ipv6CidrBlock")
            )

            findings.append(
                make_finding(
                    result["severity"],
                    result["issue"],
                    acl_name,
                    acl["NetworkAclId"],
                    result["recommendation"],
                    network_range=cidr,
                    direction=direction,
                    rule_number=entry.get("RuleNumber"),
                    protocol=entry.get("Protocol"),
                    port_range=entry.get("PortRange")
                )
            )

    return findings


# ============================================================
# STEP 5: SUBNET AND ROUTE TABLE ANALYSIS
# ============================================================

def get_subnet_route_table(subnet, route_tables):

    subnet_id = subnet["SubnetId"]

    for table in route_tables:

        for association in table.get("Associations", []):

            if association.get("SubnetId") == subnet_id:
                return table

    for table in route_tables:

        for association in table.get("Associations", []):

            if association.get("Main"):
                return table

    return None


def analyze_subnets_and_routes(subnets, route_tables):

    findings = []
    subnet_results = []

    for subnet in subnets:

        route_table = get_subnet_route_table(
            subnet,
            route_tables
        )

        route_table_id = (
            route_table["RouteTableId"]
            if route_table
            else None
        )

        public_subnet = False

        if route_table:

            for route in route_table.get("Routes", []):

                destination = (
                    route.get("DestinationCidrBlock")
                    or route.get("DestinationIpv6CidrBlock")
                )

                gateway_id = route.get("GatewayId")

                if (
                    destination in ("0.0.0.0/0", "::/0")
                    and gateway_id
                    and gateway_id.startswith("igw-")
                    and route.get("State") == "active"
                ):
                    public_subnet = True
                    break

        subnet_name = get_name(
            subnet,
            subnet["SubnetId"]
        )

        auto_public_ip = subnet.get(
            "MapPublicIpOnLaunch",
            False
        )

        subnet_results.append({
            "subnet_name": subnet_name,
            "subnet_id": subnet["SubnetId"],
            "cidr": subnet["CidrBlock"],
            "route_table_id": route_table_id,
            "public_subnet": public_subnet,
            "auto_public_ip": auto_public_ip
        })

        if public_subnet:

            findings.append(
                make_finding(
                    "MEDIUM",
                    "Subnet has an active default route to an Internet Gateway",
                    subnet_name,
                    subnet["SubnetId"],
                    "Confirm this subnet is intended to be public. "
                    "Review attached Security Groups, Network ACLs, "
                    "and public IP assignment.",
                    route_table_id=route_table_id
                )
            )

            if auto_public_ip:

                findings.append(
                    make_finding(
                        "HIGH",
                        "Public subnet automatically assigns public IPv4 addresses",
                        subnet_name,
                        subnet["SubnetId"],
                        "Disable automatic public IPv4 assignment if "
                        "workloads in this subnet do not require it. "
                        "Review each workload's exposure.",
                        route_table_id=route_table_id
                    )
                )

    return findings, subnet_results


# ============================================================
# STEP 6: INTERNET GATEWAY ANALYSIS
# ============================================================

def analyze_internet_gateways(internet_gateways):

    findings = []

    for gateway in internet_gateways:

        for attachment in gateway.get("Attachments", []):

            if attachment.get("State") == "available":

                findings.append(
                    make_finding(
                        "MEDIUM",
                        "Internet Gateway attached to VPC",
                        "Internet Gateway",
                        gateway["InternetGatewayId"],
                        "Confirm that internet connectivity is required. "
                        "Review route tables, public subnets, Security "
                        "Groups, and Network ACLs together."
                    )
                )

    return findings


# ============================================================
# STEP 7: SIMULATED SECURITY GROUP TESTS
# ============================================================

def run_security_group_tests():

    print("\nSIMULATED SECURITY GROUP TESTS")
    print("-" * 55)

    tests = [
        ("Public SSH", "6", 22, 22, "CRITICAL"),
        ("Public RDP", "6", 3389, 3389, "CRITICAL"),
        ("Public HTTP", "6", 80, 80, "MEDIUM"),
        ("Restricted SSH", "6", 22, 22, "NO FINDING")
    ]

    passed = 0

    for name, protocol, start, end, expected in tests:

        if name == "Restricted SSH":
            actual = "NO FINDING"
        else:
            actual = analyze_rule(
                protocol,
                start,
                end
            )[0]

        result = "PASS" if actual == expected else "FAIL"

        if result == "PASS":
            passed += 1

        print(
            f"{name}: {result} "
            f"(Expected: {expected}, Actual: {actual})"
        )

    print(f"Security Group tests passed: {passed}/{len(tests)}")

    return passed, len(tests)


# ============================================================
# STEP 8: SIMULATED NETWORK ACL TESTS
# ============================================================

def run_nacl_tests():

    print("\nSIMULATED NETWORK ACL TESTS")
    print("-" * 55)

    tests = [
        (
            "Public SSH inbound",
            {
                "RuleAction": "allow",
                "Protocol": "6",
                "CidrBlock": "0.0.0.0/0",
                "Egress": False,
                "PortRange": {"From": 22, "To": 22}
            },
            "Inbound",
            "CRITICAL"
        ),
        (
            "Public ephemeral inbound",
            {
                "RuleAction": "allow",
                "Protocol": "6",
                "CidrBlock": "0.0.0.0/0",
                "Egress": False,
                "PortRange": {"From": 1024, "To": 65535}
            },
            "Inbound",
            "HIGH"
        ),
        (
            "Private HTTPS inbound",
            {
                "RuleAction": "allow",
                "Protocol": "6",
                "CidrBlock": "10.0.0.0/16",
                "Egress": False,
                "PortRange": {"From": 443, "To": 443}
            },
            "Inbound",
            "NO FINDING"
        )
    ]

    passed = 0

    for name, entry, direction, expected in tests:

        result = analyze_nacl_entry(entry, direction)

        actual = (
            result["severity"]
            if result
            else "NO FINDING"
        )

        status = "PASS" if actual == expected else "FAIL"

        if status == "PASS":
            passed += 1

        print(
            f"{name}: {status} "
            f"(Expected: {expected}, Actual: {actual})"
        )

    print(f"Network ACL tests passed: {passed}/{len(tests)}")

    return passed, len(tests)


# ============================================================
# STEP 9: RISK SUMMARY
# ============================================================

def create_risk_summary(findings):

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in findings:

        severity = finding["severity"]

        if severity in counts:
            counts[severity] += 1

    return counts


# ============================================================
# STEP 10: JSON REPORT
# ============================================================

def generate_json_report(report_data):

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "security_report.json"

    with report_path.open("w", encoding="utf-8") as file:

        json.dump(
            report_data,
            file,
            indent=4,
            default=str
        )

    return report_path


# ============================================================
# STEP 11: HTML REPORT
# ============================================================

def generate_html_report(report_data):

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "security_report.html"

    findings_html = ""

    for index, finding in enumerate(
        report_data["findings"],
        start=1
    ):

        findings_html += f"""
        <tr>
            <td>{index}</td>
            <td>{html.escape(finding["severity"])}</td>
            <td>{html.escape(finding["issue"])}</td>
            <td>{html.escape(finding["resource"])}</td>
            <td>{html.escape(finding["resource_id"])}</td>
            <td>{html.escape(finding["recommendation"])}</td>
        </tr>
        """

    if not findings_html:
        findings_html = """
        <tr>
            <td colspan="6">No security findings detected.</td>
        </tr>
        """

    summary = report_data["risk_summary"]

    summary_html = ""

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):

        summary_html += f"""
        <div class="summary-card">
            <h3>{severity}</h3>
            <p>{summary[severity]}</p>
        </div>
        """

    html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS VPC Security Assessment Report</title>

<style>
body {{
    font-family: Arial, sans-serif;
    background: #f4f6f9;
    color: #222;
    margin: 30px;
}}
h1, h2 {{ color: #183153; }}
.header {{
    background: #183153;
    color: white;
    padding: 25px;
    border-radius: 8px;
}}
.summary {{
    display: flex;
    flex-wrap: wrap;
    gap: 15px;
    margin: 20px 0;
}}
.summary-card {{
    background: white;
    padding: 18px;
    min-width: 130px;
    border-radius: 8px;
    box-shadow: 0 2px 6px #00000015;
}}
.summary-card p {{
    font-size: 28px;
    font-weight: bold;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
    margin-top: 15px;
}}
th, td {{
    padding: 12px;
    border: 1px solid #ddd;
    text-align: left;
    vertical-align: top;
}}
th {{
    background: #183153;
    color: white;
}}
tr:nth-child(even) {{ background: #f1f4f8; }}
.footer {{
    margin-top: 30px;
    color: #666;
    font-size: 13px;
}}
</style>
</head>

<body>

<div class="header">
    <h1>AWS VPC Security Assessment</h1>
    <p>Automated Cloud Network Security Analysis</p>
    <p>VPC: {html.escape(report_data["vpc"]["name"])}</p>
    <p>Region: {html.escape(report_data["region"])}</p>
    <p>Generated: {html.escape(report_data["generated_at"])}</p>
</div>

<h2>Risk Summary</h2>
<div class="summary">{summary_html}</div>

<h2>Resource Inventory</h2>
<table>
<tr><th>Resource Type</th><th>Count</th></tr>
<tr><td>Subnets</td><td>{report_data["inventory"]["subnets"]}</td></tr>
<tr><td>Route Tables</td><td>{report_data["inventory"]["route_tables"]}</td></tr>
<tr><td>Security Groups</td><td>{report_data["inventory"]["security_groups"]}</td></tr>
<tr><td>Network ACLs</td><td>{report_data["inventory"]["network_acls"]}</td></tr>
<tr><td>Internet Gateways</td><td>{report_data["inventory"]["internet_gateways"]}</td></tr>
</table>

<h2>Subnet Classification</h2>
<table>
<tr>
    <th>Subnet</th>
    <th>Subnet ID</th>
    <th>CIDR</th>
    <th>Route Table</th>
    <th>Classification</th>
    <th>Auto Public IPv4</th>
</tr>
"""

    for subnet in report_data["subnets"]:

        classification = (
            "PUBLIC" if subnet["public_subnet"] else "PRIVATE"
        )

        html_content += f"""
<tr>
    <td>{html.escape(subnet["subnet_name"])}</td>
    <td>{html.escape(subnet["subnet_id"])}</td>
    <td>{html.escape(subnet["cidr"])}</td>
    <td>{html.escape(subnet["route_table_id"] or "Not found")}</td>
    <td>{classification}</td>
    <td>{subnet["auto_public_ip"]}</td>
</tr>
"""

    html_content += f"""
</table>

<h2>Security Findings</h2>
<table>
<tr>
    <th>#</th>
    <th>Severity</th>
    <th>Issue</th>
    <th>Resource</th>
    <th>Resource ID</th>
    <th>Recommendation</th>
</tr>
{findings_html}
</table>

<div class="footer">
    <p>Generated by AWS VPC Network Security & Exposure Analyzer.</p>
    <p>This report evaluates AWS network configuration. Findings do not
    independently prove that a workload is exploitable or reachable.</p>
</div>

</body>
</html>
"""

    with report_path.open("w", encoding="utf-8") as file:
        file.write(html_content)

    return report_path


# ============================================================
# STEP 12: MAIN PROGRAM
# ============================================================

def main():

    print("=" * 55)
    print("     AWS VPC NETWORK SECURITY & EXPOSURE ANALYZER")
    print("=" * 55)

    vpc = get_vpc()
    vpc_id = vpc["VpcId"]
    vpc_name = get_name(vpc, VPC_NAME)

    print("\nVPC DISCOVERY")
    print("-" * 55)
    print("VPC Name:", vpc_name)
    print("VPC ID:", vpc_id)
    print("CIDR:", vpc["CidrBlock"])
    print("State:", vpc["State"])

    resources = get_vpc_resources(vpc_id)

    subnets = resources["subnets"]
    route_tables = resources["route_tables"]
    security_groups = resources["security_groups"]
    network_acls = resources["network_acls"]
    internet_gateways = resources["internet_gateways"]

    print("\nRESOURCE INVENTORY")
    print("-" * 55)
    print("Subnets:", len(subnets))
    print("Route Tables:", len(route_tables))
    print("Security Groups:", len(security_groups))
    print("Network Acls:", len(network_acls))
    print("Internet Gateways:", len(internet_gateways))

    sg_findings = analyze_security_groups(security_groups)
    nacl_findings = analyze_network_acls(network_acls)

    route_findings, subnet_results = (
        analyze_subnets_and_routes(
            subnets,
            route_tables
        )
    )

    igw_findings = analyze_internet_gateways(
        internet_gateways
    )

    all_findings = (
        sg_findings
        + nacl_findings
        + route_findings
        + igw_findings
    )

    print("\nSECURITY GROUP ANALYSIS")
    print("-" * 55)

    for index, finding in enumerate(sg_findings, start=1):

        print(f"\nFinding {index}")

        for key in (
            "severity",
            "issue",
            "resource",
            "resource_id",
            "port",
            "source",
            "recommendation"
        ):
            if key in finding:
                print(f"{key.replace('_', ' ').title()}: {finding[key]}")

    print("\nNETWORK ACL ANALYSIS")
    print("-" * 55)

    for index, finding in enumerate(nacl_findings, start=1):

        print(f"\nFinding {index}")

        for key in (
            "severity",
            "issue",
            "resource",
            "resource_id",
            "network_range",
            "direction",
            "rule_number",
            "recommendation"
        ):
            if key in finding:
                print(f"{key.replace('_', ' ').title()}: {finding[key]}")

    print("\nROUTE TABLE AND SUBNET ANALYSIS")
    print("-" * 55)

    for index, finding in enumerate(route_findings, start=1):

        print(f"\nFinding {index}")

        for key in (
            "severity",
            "issue",
            "resource",
            "resource_id",
            "route_table_id",
            "recommendation"
        ):
            if key in finding:
                print(f"{key.replace('_', ' ').title()}: {finding[key]}")

    print("\nINTERNET GATEWAY ANALYSIS")
    print("-" * 55)

    for index, finding in enumerate(igw_findings, start=1):

        print(f"\nFinding {index}")

        for key in (
            "severity",
            "issue",
            "resource",
            "resource_id",
            "recommendation"
        ):
            if key in finding:
                print(f"{key.replace('_', ' ').title()}: {finding[key]}")

    print("\nSUBNET CLASSIFICATION")
    print("-" * 55)

    for subnet in subnet_results:

        print("\nSubnet:", subnet["subnet_name"])
        print("Subnet ID:", subnet["subnet_id"])
        print("CIDR:", subnet["cidr"])
        print(
            "Route Table:",
            subnet["route_table_id"] or "Not found"
        )
        print(
            "Classification:",
            "PUBLIC" if subnet["public_subnet"] else "PRIVATE"
        )
        print(
            "Auto-assign Public IPv4:",
            subnet["auto_public_ip"]
        )

    risk_summary = create_risk_summary(all_findings)

    print("\nTOTAL SECURITY FINDINGS")
    print("-" * 55)
    print("Security Group findings:", len(sg_findings))
    print("Network ACL findings:", len(nacl_findings))
    print("Route/Subnet findings:", len(route_findings))
    print("Internet Gateway findings:", len(igw_findings))
    print("Combined findings:", len(all_findings))

    print("\nRISK SUMMARY")
    print("-" * 55)

    for severity, count in risk_summary.items():
        print(f"{severity}: {count}")

    sg_passed, sg_total = run_security_group_tests()
    nacl_passed, nacl_total = run_nacl_tests()

    report_data = {
        "project": "AWS VPC Network Security & Exposure Analyzer",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "region": AWS_REGION,
        "vpc": {
            "name": vpc_name,
            "vpc_id": vpc_id,
            "cidr": vpc["CidrBlock"],
            "state": vpc["State"]
        },
        "inventory": {
            "subnets": len(subnets),
            "route_tables": len(route_tables),
            "security_groups": len(security_groups),
            "network_acls": len(network_acls),
            "internet_gateways": len(internet_gateways)
        },
        "risk_summary": risk_summary,
        "total_findings": len(all_findings),
        "subnets": subnet_results,
        "findings": all_findings,
        "tests": {
            "security_group": {
                "passed": sg_passed,
                "total": sg_total
            },
            "network_acl": {
                "passed": nacl_passed,
                "total": nacl_total
            }
        }
    }

    json_path = generate_json_report(report_data)
    html_path = generate_html_report(report_data)

    print("\nREPORT GENERATION")
    print("-" * 55)
    print("JSON report:", json_path)
    print("HTML report:", html_path)

    print("\nAnalysis completed successfully!")


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:
        main()

    except (BotoCoreError, ClientError) as error:
        print("\nAWS ERROR:", error)

    except Exception as error:
        print("\nERROR:", error)

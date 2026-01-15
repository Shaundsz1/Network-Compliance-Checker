# Network Compliance Checker

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![Netmiko](https://img.shields.io/badge/Netmiko-Latest-green.svg)
![Status](https://img.shields.io/badge/Status-Active-success.svg)

A Python-based network security compliance auditing tool that automatically validates Cisco device configurations against organizational security policies. Generates professional HTML reports showing compliance scores and detailed findings.

## 🎯 Features

- **Automated Security Auditing**: Connects to network devices via SSH and validates configurations
- **Policy-as-Code**: Define security policies in simple YAML format
- **Multi-Device Support**: Check unlimited devices from a single inventory file
- **Compliance Scoring**: Calculate overall compliance percentage for each device
- **Professional Reports**: Generate color-coded HTML reports with detailed findings
- **Customizable Policies**: Easily add or modify compliance checks
- **Severity Ratings**: Prioritize issues by severity (Critical, High, Medium, Low)

## 📊 Compliance Checks

Current implementation includes checks for:

- ✅ **NTP Configuration** - Validates correct time servers are configured
- ✅ **SSH Version** - Ensures SSH version 2 is enforced
- ✅ **Telnet Security** - Verifies Telnet is disabled
- ✅ **SNMP Security** - Checks for insecure community strings
- ✅ **Syslog Configuration** - Validates centralized logging
- ✅ **Login Banners** - Ensures legal warning banners are present
- ✅ **Password Encryption** - Verifies password encryption is enabled

## 🛠️ Installation

### Prerequisites

- Python 3.8 or higher
- SSH access to network devices
- Valid device credentials

### Setup

1. **Clone the repository:**
```bash
git clone https://github.com/Shaundsz1/network-compliance-checker.git
cd network-compliance-checker
```

2. **Create virtual environment:**
```bash
python3 -m venv venv
source venv/bin/activate
```

3. **Install dependencies:**
```bash
pip install -r requirements.txt
```

## ⚙️ Configuration

### 1. Define Security Policies

Edit `policy_rules.yaml` to define your organization's security requirements:
```yaml
compliance_policies:
  
  ntp_servers:
    description: "NTP servers must be configured"
    required_servers:
      - "time.nist.gov"
      - "pool.ntp.org"
    severity: "high"
```

### 2. Add Your Devices

Copy the example file and add your devices:
```bash
cp device_inventory.yaml.example device_inventory.yaml
```

Edit with your network devices:
```yaml
devices:
  - device_type: cisco_ios
    host: 192.168.1.1
    username: admin
    password: your_password
    port: 22
    device_name: Core-Router-01
```

## 🚀 Usage

Run the compliance checker:
```bash
python3 compliance_checker.py
```

### Output Example
```
================================================================================
NETWORK COMPLIANCE CHECKER
================================================================================

📡 Connecting to Cat8k-Sandbox...
✅ Connected! Retrieving configuration...

🔍 Running compliance checks on Cat8k-Sandbox...
  ❌ NTP servers must be configured: FAIL
  ✅ Telnet must be disabled: PASS
  ✅ Password encryption must be enabled: PASS

📊 Compliance Score: 42.9% (3/7 checks passed)

✅ Report generated: reports/compliance_report_20260114_205814.html
```

### View the Report

Open the generated HTML report:
```bash
open reports/compliance_report_[timestamp].html
```

## 📁 Project Structure
```
network-compliance-checker/
├── compliance_checker.py      # Main script
├── policy_rules.yaml          # Security policy definitions
├── device_inventory.yaml      # Device connection details
├── reports/                   # Generated HTML reports
├── requirements.txt           # Python dependencies
├── README.md                  # This file
└── .gitignore                # Git ignore rules
```

## 🔒 Security Best Practices

⚠️ **Important Security Notes:**

- **Never commit credentials** to version control
- Add `device_inventory.yaml` to `.gitignore`
- Use environment variables or secret management for production
- Consider using SSH keys instead of passwords
- Restrict file permissions: `chmod 600 device_inventory.yaml`

## 📈 Adding Custom Checks

To add a new compliance check:

1. Define the policy in `policy_rules.yaml`
2. Create check function in `compliance_checker.py`
3. Register the function in the `check_functions` dictionary

## 🔍 Supported Device Types

- `cisco_ios` - Cisco IOS
- `cisco_xe` - Cisco IOS-XE
- `cisco_nxos` - Cisco NX-OS
- `cisco_asa` - Cisco ASA
- `juniper_junos` - Juniper JunOS
- `arista_eos` - Arista EOS

See [Netmiko documentation](https://github.com/ktbyers/netmiko) for the complete list.

## 👤 Author

**Shaun Dsouza**
- GitHub: [@Shaundsz1](https://github.com/Shaundsz1)

## 🙏 Acknowledgments

- Built with [Netmiko](https://github.com/ktbyers/netmiko) by Kirk Byers
- Tested on Cisco DevNet Sandbox infrastructure

## 📚 Related Projects

- [Network Backup Automation](https://github.com/Shaundsz1/network-backup-automation)

---

**⭐ Star this repository if you find it helpful!**

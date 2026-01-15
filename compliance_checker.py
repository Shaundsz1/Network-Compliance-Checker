#!/usr/bin/env python3
"""
Network Compliance Checker
Validates network device configurations against security policies
"""
import yaml
from netmiko import ConnectHandler
from datetime import datetime
import re
import os
from jinja2 import Template
def load_yaml_file(filename):
    """
    Load and parse a YAML file
    
    Args:
        filename (str): Path to YAML file
        
    Returns:
        dict: Parsed YAML content
    """
    try:
        with open(filename, 'r') as file:
            return yaml.safe_load(file)
    except FileNotFoundError:
        print(f"❌ Error: {filename} not found!")
        return None
    except yaml.YAMLError as e:
        print(f"❌ Error parsing {filename}: {e}")
        return None
    {
    'compliance_policies': {
        'ntp_servers': {
            'description': 'NTP servers must be configured',
            'required_servers': ['time.nist.gov', 'pool.ntp.org'],
            'severity': 'high'
        },
        # ... more policies
    }
}
def get_device_config(device):
    """
    Connect to a network device and retrieve its running configuration
    
    Args:
        device (dict): Device connection parameters
        
    Returns:
        tuple: (device_name, config_text) or (device_name, None) on failure
    """
    device_name = device.get('device_name', device['host'])
    
    try:
        print(f"\n📡 Connecting to {device_name}...")
        
        # Create a clean copy of connection parameters
        connection_params = {
            'device_type': device['device_type'],
            'host': device['host'],
            'username': device['username'],
            'password': device['password'],
            'port': device.get('port', 22)
        }
        # DEBUG: Print what we're using
        print(f"DEBUG - Host: {connection_params['host']}")
        print(f"DEBUG - Username: {connection_params['username']}")
        print(f"DEBUG - Password: {connection_params['password']}")
        print(f"DEBUG - Device Type: {connection_params['device_type']}")
        # Establish SSH connection
        connection = ConnectHandler(**connection_params)
        
        print(f"✅ Connected! Retrieving configuration...")
        
        # Get running configuration
        config = connection.send_command('show running-config')
        
        # Disconnect
        connection.disconnect()
        
        print(f"✅ Configuration retrieved ({len(config)} characters)")
        
        return device_name, config
        
    except Exception as e:
        print(f"❌ Failed to connect to {device_name}: {e}")
        return device_name, None
def check_ntp_servers(config, policy):
    """
    Check if required NTP servers are configured
    
    Args:
        config (str): Device running configuration
        policy (dict): Policy definition with required_servers
        
    Returns:
        dict: Check result with status and message
    """
    required_servers = policy.get('required_servers', [])
    
    # Find all NTP servers in config using regex
    # Pattern: "ntp server <IP or hostname>"
    ntp_pattern = r'ntp server (\S+)'
    configured_servers = re.findall(ntp_pattern, config)
    
    # Check which required servers are missing
    missing_servers = [srv for srv in required_servers if srv not in configured_servers]
    
    if not missing_servers:
        return {
            'status': 'PASS',
            'message': f'All required NTP servers configured: {", ".join(configured_servers)}',
            'severity': policy.get('severity', 'medium')
        }
    else:
        return {
            'status': 'FAIL',
            'message': f'Missing NTP servers: {", ".join(missing_servers)}. Found: {", ".join(configured_servers) if configured_servers else "None"}',
            'severity': policy.get('severity', 'medium')
        }    
def check_ssh_version(config, policy):
    """
    Check if SSH version 2 is enforced
    """
    required_version = policy.get('required_version', '2')
    
    # Look for "ip ssh version 2"
    if f'ip ssh version {required_version}' in config:
        return {
            'status': 'PASS',
            'message': f'SSH version {required_version} is configured',
            'severity': policy.get('severity', 'critical')
        }
    else:
        return {
            'status': 'FAIL',
            'message': f'SSH version {required_version} not enforced',
            'severity': policy.get('severity', 'critical')
        }
def check_snmp_communities(config, policy):
    """
    Check if forbidden SNMP communities are configured
    """
    forbidden = policy.get('forbidden_communities', [])
    
    # Find all SNMP communities in config
    snmp_pattern = r'snmp-server community (\S+)'
    configured_communities = re.findall(snmp_pattern, config)
    
    # Check for forbidden communities
    found_forbidden = [comm for comm in forbidden if comm in configured_communities]
    
    if found_forbidden:
        return {
            'status': 'FAIL',
            'message': f'Insecure SNMP communities found: {", ".join(found_forbidden)}',
            'severity': policy.get('severity', 'high')
        }
    else:
        if configured_communities:
            return {
                'status': 'PASS',
                'message': f'No forbidden communities. Configured: {", ".join(configured_communities)}',
                'severity': policy.get('severity', 'high')
            }
        else:
            return {
                'status': 'PASS',
                'message': 'No SNMP communities configured',
                'severity': policy.get('severity', 'high')
            }
def check_login_banner(config, policy):
    """
    Check if login banner is configured
    """
    # Look for "banner login" or "banner motd"
    if 'banner login' in config or 'banner motd' in config:
        return {
            'status': 'PASS',
            'message': 'Login banner is configured',
            'severity': policy.get('severity', 'medium')
        }
    else:
        return {
            'status': 'FAIL',
            'message': 'No login banner configured',
            'severity': policy.get('severity', 'medium')
        }
def check_password_encryption(config, policy):
    """
    Check if service password-encryption is enabled
    """
    if 'service password-encryption' in config:
        return {
            'status': 'PASS',
            'message': 'Password encryption is enabled',
            'severity': policy.get('severity', 'high')
        }
    else:
        return {
            'status': 'FAIL',
            'message': 'Password encryption is not enabled',
            'severity': policy.get('severity', 'high')
        }
def check_logging(config, policy):
    """
    Check if logging to syslog server is configured
    """
    required_server = policy.get('required_server')
    
    # Find all logging hosts
    logging_pattern = r'logging host (\S+)|logging (\S+)'
    matches = re.findall(logging_pattern, config)
    
    # Flatten the matches (regex with | creates tuples)
    configured_servers = [m[0] or m[1] for m in matches]
    
    if required_server and required_server in configured_servers:
        return {
            'status': 'PASS',
            'message': f'Logging to {required_server} is configured',
            'severity': policy.get('severity', 'high')
        }
    elif configured_servers:
        return {
            'status': 'WARNING',
            'message': f'Logging configured but not to required server {required_server}. Found: {", ".join(configured_servers)}',
            'severity': policy.get('severity', 'high')
        }
    else:
        return {
            'status': 'FAIL',
            'message': f'No logging configured. Required server: {required_server}',
            'severity': policy.get('severity', 'high')
        }
def check_telnet(config, policy):
    """
    Check if telnet is disabled
    """
    # Look for VTY lines without "transport input ssh"
    # If we find "transport input telnet" or "transport input all", it's bad
    
    if 'transport input telnet' in config or 'transport input all' in config:
        return {
            'status': 'FAIL',
            'message': 'Telnet is enabled (insecure)',
            'severity': policy.get('severity', 'critical')
        }
    elif 'transport input ssh' in config:
        return {
            'status': 'PASS',
            'message': 'Only SSH is allowed for remote access',
            'severity': policy.get('severity', 'critical')
        }
    else:
        return {
            'status': 'WARNING',
            'message': 'Cannot determine transport input method',
            'severity': policy.get('severity', 'critical')
        }
def run_compliance_check(policy_name, config, policy_details):
    """
    Run the appropriate compliance check based on policy name
    
    Args:
        policy_name (str): Name of the policy to check
        config (str): Device configuration
        policy_details (dict): Policy requirements
        
    Returns:
        dict: Check result
    """
    # Map policy names to check functions
    check_functions = {
        'ntp_servers': check_ntp_servers,
        'ssh_version': check_ssh_version,
        'snmp': check_snmp_communities,
        'login_banner': check_login_banner,
        'service_password_encryption': check_password_encryption,
        'logging': check_logging,
        'telnet': check_telnet
    }
    
    # Get the appropriate check function
    check_function = check_functions.get(policy_name)
    
    if check_function:
        result = check_function(config, policy_details)
        result['policy_name'] = policy_name
        result['description'] = policy_details.get('description', policy_name)
        return result
    else:
        return {
            'policy_name': policy_name,
            'description': policy_details.get('description', policy_name),
            'status': 'SKIP',
            'message': f'No check function implemented for {policy_name}',
            'severity': policy_details.get('severity', 'low')
        }
def check_device_compliance(device_name, config, policies):
    """
    Run all compliance checks for a single device
    
    Args:
        device_name (str): Name of the device
        config (str): Device configuration
        policies (dict): All compliance policies
        
    Returns:
        dict: All check results for this device
    """
    print(f"\n🔍 Running compliance checks on {device_name}...")
    
    results = {}
    pass_count = 0
    fail_count = 0
    warning_count = 0
    
    # Run each policy check
    for policy_name, policy_details in policies.items():
        result = run_compliance_check(policy_name, config, policy_details)
        results[policy_name] = result
        
        # Count results
        status = result['status']
        if status == 'PASS':
            pass_count += 1
            print(f"  ✅ {result['description']}: PASS")
        elif status == 'FAIL':
            fail_count += 1
            print(f"  ❌ {result['description']}: FAIL - {result['message']}")
        elif status == 'WARNING':
            warning_count += 1
            print(f"  ⚠️  {result['description']}: WARNING - {result['message']}")
        else:
            print(f"  ⏭️  {result['description']}: SKIPPED")
    
    # Calculate compliance score
    total_checks = pass_count + fail_count + warning_count
    compliance_percentage = (pass_count / total_checks * 100) if total_checks > 0 else 0
    
    print(f"\n📊 Compliance Score: {compliance_percentage:.1f}% ({pass_count}/{total_checks} checks passed)")
    
    return {
        'results': results,
        'summary': {
            'pass': pass_count,
            'fail': fail_count,
            'warning': warning_count,
            'total': total_checks,
            'compliance_percentage': compliance_percentage
        }
    }
def main():
    """
    Main function to run compliance checker
    """
    print("="*80)
    print("NETWORK COMPLIANCE CHECKER")
    print("="*80)
    print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Load policy rules
    print("\n📋 Loading policy rules...")
    policy_data = load_yaml_file('policy_rules.yaml')
    if not policy_data:
        print("❌ Failed to load policies. Exiting.")
        return
    
    policies = policy_data.get('compliance_policies', {})
    print(f"✅ Loaded {len(policies)} compliance policies")
    
    # Load device inventory
    print("\n📋 Loading device inventory...")
    inventory_data = load_yaml_file('device_inventory.yaml')
    if not inventory_data:
        print("❌ Failed to load inventory. Exiting.")
        return
    
    devices = inventory_data.get('devices', [])
    print(f"✅ Loaded {len(devices)} device(s)")
    
    # Check each device
    all_results = {}
    
    for device in devices:
        device_name, config = get_device_config(device)
        
        if config:
            # Run compliance checks
            device_results = check_device_compliance(device_name, config, policies)
            all_results[device_name] = device_results
        else:
            print(f"⏭️  Skipping {device_name} - failed to retrieve config")
            all_results[device_name] = {
                'error': 'Failed to retrieve configuration',
                'summary': {'pass': 0, 'fail': 0, 'warning': 0, 'total': 0, 'compliance_percentage': 0}
            }
    
    # Generate report (we'll add this next)
    print("\n📄 Generating compliance report...")
    generate_html_report(all_results, policies)
    
    print("\n" + "="*80)
    print("COMPLIANCE CHECK COMPLETE")
    print("="*80)
    print(f"End Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Report saved to: reports/compliance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")


def generate_html_report(all_results, policies):
    """
    Generate an HTML compliance report
    """
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    report_file = f"reports/compliance_report_{timestamp}.html"
    
    # HTML template
    html_template = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Network Compliance Report</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }
            h1 { color: #333; }
            .device-section { background: white; padding: 20px; margin: 20px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            .summary { display: flex; gap: 20px; margin: 20px 0; }
            .summary-box { flex: 1; padding: 15px; border-radius: 5px; text-align: center; }
            .pass { background-color: #d4edda; color: #155724; }
            .fail { background-color: #f8d7da; color: #721c24; }
            .warning { background-color: #fff3cd; color: #856404; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; }
            th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
            th { background-color: #007bff; color: white; }
            .status-pass { color: #28a745; font-weight: bold; }
            .status-fail { color: #dc3545; font-weight: bold; }
            .status-warning { color: #ffc107; font-weight: bold; }
            .severity-critical { background-color: #dc3545; color: white; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; }
            .severity-high { background-color: #fd7e14; color: white; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; }
            .severity-medium { background-color: #ffc107; color: black; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; }
            .severity-low { background-color: #6c757d; color: white; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; }
        </style>
    </head>
    <body>
        <h1>🔒 Network Compliance Report</h1>
        <p><strong>Generated:</strong> """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
        
        {% for device_name, device_data in results.items() %}
        <div class="device-section">
            <h2>Device: {{ device_name }}</h2>
            
            {% if 'error' in device_data %}
                <p style="color: red;">❌ Error: {{ device_data.error }}</p>
            {% else %}
                <div class="summary">
                    <div class="summary-box pass">
                        <h3>{{ device_data.summary.pass }}</h3>
                        <p>Passed</p>
                    </div>
                    <div class="summary-box fail">
                        <h3>{{ device_data.summary.fail }}</h3>
                        <p>Failed</p>
                    </div>
                    <div class="summary-box warning">
                        <h3>{{ device_data.summary.warning }}</h3>
                        <p>Warnings</p>
                    </div>
                    <div class="summary-box">
                        <h3>{{ "%.1f"|format(device_data.summary.compliance_percentage) }}%</h3>
                        <p>Compliance Score</p>
                    </div>
                </div>
                
                <table>
                    <thead>
                        <tr>
                            <th>Policy</th>
                            <th>Status</th>
                            <th>Severity</th>
                            <th>Details</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for policy_name, result in device_data.results.items() %}
                        <tr>
                            <td>{{ result.description }}</td>
                            <td class="status-{{ result.status.lower() }}">{{ result.status }}</td>
                            <td><span class="severity-{{ result.severity }}">{{ result.severity.upper() }}</span></td>
                            <td>{{ result.message }}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            {% endif %}
        </div>
        {% endfor %}
    </body>
    </html>
    """
    
    # Render template
    template = Template(html_template)
    html_content = template.render(results=all_results)
    
    # Save to file
    with open(report_file, 'w') as f:
        f.write(html_content)
    
    print(f"✅ Report generated: {report_file}")
    return report_file
if __name__ == "__main__":
    main()
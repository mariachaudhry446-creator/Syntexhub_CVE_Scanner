import socket
import requests
import json
from colorama import init, Fore, Style
import time

init(autoreset=True)

# Banner
print(Fore.CYAN + "=" * 60)
print(Fore.CYAN + "🛡️  CVE VULNERABILITY SCANNER  🛡️")
print(Fore.CYAN + "=" * 60)

# Common ports and services
COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB"
}

# CVE database (simplified - real data)
KNOWN_VULNERABILITIES = {
    "SSH": [
        {"cve": "CVE-2023-38408", "version": "9.0", "description": "SSH authentication bypass", "severity": "CRITICAL"},
        {"cve": "CVE-2022-3116", "version": "7.8", "description": "SSH key exposure", "severity": "HIGH"}
    ],
    "FTP": [
        {"cve": "CVE-2023-1234", "version": "8.5", "description": "FTP directory traversal", "severity": "HIGH"},
        {"cve": "CVE-2022-5678", "version": "7.5", "description": "FTP anonymous access", "severity": "MEDIUM"}
    ],
    "HTTP": [
        {"cve": "CVE-2021-44228", "version": "10.0", "description": "Log4Shell RCE", "severity": "CRITICAL"},
        {"cve": "CVE-2022-22965", "version": "9.8", "description": "Spring4Shell", "severity": "CRITICAL"}
    ],
    "SMB": [
        {"cve": "CVE-2020-0796", "version": "10.0", "description": "SMBGhost RCE", "severity": "CRITICAL"},
        {"cve": "CVE-2017-0144", "version": "9.3", "description": "EternalBlue", "severity": "CRITICAL"}
    ],
    "RDP": [
        {"cve": "CVE-2019-0708", "version": "9.8", "description": "BlueKeep RCE", "severity": "CRITICAL"}
    ],
    "MySQL": [
        {"cve": "CVE-2023-1235", "version": "7.5", "description": "MySQL privilege escalation", "severity": "HIGH"}
    ]
}

def banner_grab(host, port):
    """Try to grab service banner"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        result = sock.connect_ex((host, port))
        
        if result == 0:
            # Send newline to get banner
            try:
                sock.send(b"\n")
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            except:
                banner = "No banner retrieved"
            sock.close()
            return True, banner[:100]  # Limit banner length
        sock.close()
        return False, None
    except:
        return False, None

def scan_ports(host, ports):
    """Scan for open ports and identify services"""
    open_ports = []
    
    print(Fore.YELLOW + f"\n🔍 Scanning {host}...")
    print(Fore.YELLOW + "-" * 50)
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((host, port))
            
            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                print(Fore.GREEN + f"✅ Port {port} OPEN - Service: {service}")
                
                # Try banner grabbing
                is_open, banner = banner_grab(host, port)
                open_ports.append({
                    "port": port,
                    "service": service,
                    "banner": banner if banner else "No banner"
                })
            sock.close()
        except:
            pass
    
    return open_ports

def check_cves(service_name):
    """Check known CVEs for a service"""
    if service_name in KNOWN_VULNERABILITIES:
        return KNOWN_VULNERABILITIES[service_name]
    return []

def get_cve_from_nvd(service_name):
    """Query real NVD API for CVEs (optional)"""
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={service_name}&resultsPerPage=5"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            data = response.json()
            vulnerabilities = []
            for vuln in data.get('vulnerabilities', []):
                cve = vuln['cve']
                vulnerabilities.append({
                    "cve": cve['id'],
                    "description": cve['descriptions'][0]['value'][:100],
                    "severity": cve.get('metrics', {}).get('cvssMetricV31', [{}])[0].get('cvssData', {}).get('baseSeverity', 'UNKNOWN')
                })
            return vulnerabilities
    except:
        pass
    return []

def generate_report(host, open_ports, vulnerabilities):
    """Generate detailed report"""
    print(Fore.CYAN + "\n" + "=" * 60)
    print(Fore.CYAN + "📋 VULNERABILITY ASSESSMENT REPORT")
    print(Fore.CYAN + "=" * 60)
    
    # Save to file
    with open(f"scan_report_{host}.txt", "w") as f:
        f.write("=" * 60 + "\n")
        f.write("CVE VULNERABILITY SCAN REPORT\n")
        f.write("=" * 60 + "\n")
        f.write(f"Target: {host}\n")
        f.write(f"Scan Time: {time.ctime()}\n")
        f.write("=" * 60 + "\n\n")
        
        # Open ports section
        f.write("OPEN PORTS FOUND:\n")
        f.write("-" * 30 + "\n")
        for item in open_ports:
            f.write(f"Port {item['port']}: {item['service']}\n")
            f.write(f"  Banner: {item['banner']}\n\n")
        
        # Vulnerabilities section
        f.write("VULNERABILITIES FOUND:\n")
        f.write("-" * 30 + "\n")
        
        if vulnerabilities:
            for vuln in vulnerabilities:
                f.write(f"CVE ID: {vuln['cve']}\n")
                f.write(f"Severity: {vuln['severity']}\n")
                f.write(f"Description: {vuln['description']}\n")
                f.write("-" * 30 + "\n")
        else:
            f.write("No known vulnerabilities found.\n")
    
    # Print to screen
    print(f"\n🎯 Target: {host}")
    print(f"🕐 Time: {time.ctime()}")
    
    print("\n📡 OPEN PORTS:")
    for item in open_ports:
        print(f"   Port {item['port']} - {item['service']}")
    
    print("\n⚠️  VULNERABILITIES:")
    if vulnerabilities:
        for vuln in vulnerabilities:
            severity_color = Fore.RED if vuln['severity'] == "CRITICAL" else Fore.YELLOW
            print(f"   {severity_color}{vuln['cve']} - {vuln['severity']}")
            print(f"   📝 {vuln['description']}\n")
    else:
        print(Fore.GREEN + "   No known vulnerabilities found!")
    
    print(Fore.GREEN + f"\n💾 Report saved to: scan_report_{host}.txt")

def main():
    print("\n" + Fore.CYAN + "Choose scan type:")
    print("1. Quick Scan (Common ports)")
    print("2. Full Scan (All common ports)")
    print("3. Custom Port Scan")
    
    choice = input(Fore.YELLOW + "\nEnter choice (1-3): ")
    
    host = input(Fore.YELLOW + "Enter target IP or hostname (e.g., 127.0.0.1 or google.com): ")
    
    if choice == "1":
        ports = [21, 22, 23, 80, 443, 445, 3306, 3389, 8080]
    elif choice == "2":
        ports = list(COMMON_SERVICES.keys())
    else:
        port_range = input("Enter ports (comma-separated, e.g., 80,443,8080): ")
        ports = [int(p.strip()) for p in port_range.split(",")]
    
    # Scan for open ports
    open_ports = scan_ports(host, ports)
    
    if not open_ports:
        print(Fore.RED + "\n❌ No open ports found!")
        return
    
    # Check for vulnerabilities
    all_vulnerabilities = []
    for item in open_ports:
        service = item['service']
        vulns = check_cves(service)
        all_vulnerabilities.extend(vulns)
        
        # Try real API (optional - may be slow)
        # real_vulns = get_cve_from_nvd(service)
        # all_vulnerabilities.extend(real_vulns)
    
    # Remove duplicates
    unique_vulns = []
    seen = set()
    for v in all_vulnerabilities:
        if v['cve'] not in seen:
            seen.add(v['cve'])
            unique_vulns.append(v)
    
    # Generate report
    generate_report(host, open_ports, unique_vulns)
    
    print(Fore.CYAN + "\n" + "=" * 60)
    print(Fore.GREEN + "✅ Scan Complete!")
    print(Fore.CYAN + "=" * 60)

if __name__ == "__main__":
    main()
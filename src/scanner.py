import socket
import threading
import argparse
import requests
import subprocess
import platform
import re
from datetime import datetime

# Function to search NIST National Vulnerability Database (NVD)
def check_cve(banner):
    if len(banner) < 3:
        return ""
    search_term = " ".join(banner.split()[:2])
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={search_term}&resultsPerPage=1"
    
    try:
        headers = {"User-Agent": "NetRecon-Security-Tool"}
        response = requests.get(url, headers=headers, timeout=3)
        
        if response.status_code == 200:
            data = response.json()
            total_vulns = data.get("totalResults", 0)
            
            if total_vulns > 0:
                cve_id = data["vulnerabilities"][0]["cve"]["id"]
                return f" 🚨 WARNING: Found {total_vulns} related CVEs! (Top: {cve_id})"
    except Exception as e:
        pass
    return ""

# Function to guess OS based on TTL value from Ping
def os_fingerprint(ip):
    # Determine the OS of the attacker to use the correct ping command
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    command = ['ping', param, '1', ip]
    
    try:
        # Run ping command in the background
        output = subprocess.check_output(command, stderr=subprocess.STDOUT, universal_newlines=True)
        
        # Search for "TTL=" or "ttl=" in the output using Regex
        match = re.search(r'TTL=(\d+)', output, re.IGNORECASE)
        if match:
            ttl = int(match.group(1))
            
            if ttl <= 64:
                return "Linux/Unix (TTL <= 64)"
            elif ttl <= 128:
                return "Windows (TTL <= 128)"
            else:
                return "Network Device/Solaris (TTL > 128)"
        return "Unknown (TTL not found)"
    except subprocess.CalledProcessError:
        return "Host Unreachable or Ping Blocked"

def get_banner(s):
    try:
        return s.recv(1024).decode('utf-8', errors='ignore').strip()
    except:
        return ""

def scan_port(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0) 
        
        result = s.connect_ex((ip, port))
        
        if result == 0:
            banner = ""
            cve_alert = ""
            try:
                s.send(b"GET / HTTP/1.1\r\n\r\n") 
                banner = get_banner(s)
            except:
                pass
            
            if banner:
                clean_banner = banner[:50].replace('\n', ' ').replace('\r', '')
                cve_alert = check_cve(clean_banner)
                print(f"[+] Port {port} is OPEN! \t Service: {clean_banner}{cve_alert}")
            else:
                print(f"[+] Port {port} is OPEN! \t Service: Unknown")
            
        s.close()
    except Exception as e:
        pass

def main():
    parser = argparse.ArgumentParser(description="Professional Python Port Scanner & Vulnerability Checker")
    parser.add_argument("-t", "--target", help="Target IP Address", required=True)
    parser.add_argument("-sp", "--startport", help="Start Port (Default: 1)", type=int, default=1)
    parser.add_argument("-ep", "--endport", help="End Port (Default: 1024)", type=int, default=1024)
    
    args = parser.parse_args()
    
    target_ip = args.target
    start_port = args.startport
    end_port = args.endport
    
    print("-" * 75)
    print(f"Scanning Target: {target_ip}")
    
    # OS Fingerprinting step before port scan
    print(f"Detecting OS...  : {os_fingerprint(target_ip)}")
    
    print(f"Time Started   : {datetime.now()}")
    print("-" * 75)
    
    threads = []
    
    for port in range(start_port, end_port + 1):
        t = threading.Thread(target=scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()
        
    print("-" * 75)
    print("Scan Completed!")

if __name__ == "__main__":
    main()
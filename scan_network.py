import psutil # type: ignore
import socket
import re
import requests
import json
from datetime import datetime

OTX_API_KEY = "1cfa22f3e594f27dff8a672b0d9aef6224d7ca4f49b7953e62efc8df45ce72cc"
OTX_API_URL = "https://otx.alienvault.com/api/v1/indicators"
HEADERS = { "X-OTX-API-KEY": OTX_API_KEY }

def extract_network_indicators():
    indicators = {"ips": set(), "domains": set(), "hostnames": set()}
    for conn in psutil.net_connections(kind='inet'):
        if conn.raddr:
            ip = conn.raddr.ip
            if ip.startswith("127.") or ip.startswith("0.") or ip.startswith("169.254"):
                continue
            indicators["ips"].add(ip)
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                indicators["hostnames"].add(hostname)
                if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", hostname):
                    indicators["domains"].add(hostname)
            except socket.herror:
                pass
    return indicators

def query_otx(indicator_type, indicator):
    try:
        url = f"{OTX_API_URL}/{indicator_type}/{indicator}/general"
        response = requests.get(url, headers=HEADERS, timeout=10)
        if response.status_code == 200:
            data = response.json()
            if data.get("pulse_info", {}).get("count", 0) > 0:
                return data
    except Exception as e:
        print(f"[!] Error querying OTX for {indicator}: {e}")
    return None

def main():
    print("[*] Collecting network indicators from system...")
    indicators = extract_network_indicators()
    print(f"[+] {len(indicators['ips'])} IPs, {len(indicators['domains'])} domains, {len(indicators['hostnames'])} hostnames extracted.")

    suspicious = []

    for ip in indicators["ips"]:
        print(f"[*] Checking IP: {ip}")
        result = query_otx("IPv4", ip)
        if result:
            print(f"[!] Suspicious IP: {ip}")
            suspicious.append({"type": "ip", "value": ip, "details": result})

    for domain in indicators["domains"]:
        print(f"[*] Checking Domain: {domain}")
        result = query_otx("domain", domain)
        if result:
            print(f"[!] Suspicious domain: {domain}")
            suspicious.append({"type": "domain", "value": domain, "details": result})

    for hostname in indicators["hostnames"]:
        print(f"[*] Checking Hostname: {hostname}")
        result = query_otx("hostname", hostname)
        if result:
            print(f"[!] Suspicious hostname: {hostname}")
            suspicious.append({"type": "hostname", "value": hostname, "details": result})

    if suspicious:
        output_file = f"/tmp/network_suspicious_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(output_file, "w") as f:
            json.dump(suspicious, f, indent=4)
        print(f"[✓] Suspicious entries saved to {output_file}")
    else:
        print("[✓] No suspicious network indicators found.")

if __name__ == "__main__":
    main()

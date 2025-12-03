#!/usr/bin/env python3
"""
SpectraMap - Advanced DNS Enumeration & Attack Surface Mapping Tool
Author: Saurav Phuyal (Github - @saurav-z)
License: MIT
"""

import argparse
import requests
import dns.resolver
import dns.reversename
import socket
import concurrent.futures
import json
import os
import sys
import time
from datetime import datetime
from typing import List, Dict, Set, Any
from jinja2 import Template
from colorama import Fore, Style, init

# Initialize Colorama
init(autoreset=True)

# Configuration
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 8080, 8443]
RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'SPF']
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (SpectraMap Security Tool)"

class SpectraMap:
    def __init__(self, target: str, scan_ports: bool, full_scan: bool, output: str, threads: int):
        self.target = target
        self.scan_ports_flag = scan_ports
        self.full_scan = full_scan
        self.output_dir = output
        self.threads = threads
        self.results = {}
        self.subdomains: Set[str] = set()
        self.recommendations: List[Dict] = []
        
        # Setup Resolver
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 2
        self.resolver.lifetime = 2
        # Use Google and Cloudflare for reliability
        self.resolver.nameservers = ['8.8.8.8', '1.1.1.1']

    def print_banner(self):
        banner = f"""
{Fore.CYAN}   _____                 _           __  __            
  / ____|               | |         |  \/  |           
 | (___  _ __   ___  ___| |_ _ __ __| \  / | __ _ _ __ 
  \___ \| '_ \ / _ \/ __| __| '__/ _` | |\/| |/ _` | '_ \\
  ____) | |_) |  __/ (__| |_| | | (_| | |  | | (_| | |_) |
 |_____/| .__/ \___|\___|\__|_|  \__,_|_|  |_|\__,_| .__/ 
        | |                                        | |    
        |_|                                        |_|    {Style.RESET_ALL}
        
{Fore.YELLOW}:: Deep Recon & DNS Analysis Tool :: {Fore.GREEN}v1.0.0{Style.RESET_ALL}
{Fore.BLUE}[*] Target:{Style.RESET_ALL} {self.target}
{Fore.BLUE}[*] Threads:{Style.RESET_ALL} {self.threads}
        """
        print(banner)

    def fetch_crt_sh(self) -> Set[str]:
        """Fetches subdomains from Certificate Transparency Logs (No Wordlist)."""
        print(f"{Fore.CYAN}[*] Querying Certificate Transparency Logs (crt.sh)...{Style.RESET_ALL}")
        subs = set()
        subs.add(self.target) # Add root domain
        
        try:
            url = f"https://crt.sh/?q=%.{self.target}&output=json"
            headers = {'User-Agent': USER_AGENT}
            req = requests.get(url, headers=headers, timeout=20)
            
            if req.status_code == 200:
                data = req.json()
                for entry in data:
                    name_value = entry['name_value']
                    # Handle multi-line entries
                    for sub in name_value.split('\n'):
                        if '*' not in sub: # Ignore wildcards
                            subs.add(sub.lower())
            else:
                print(f"{Fore.RED}[!] crt.sh returned status {req.status_code}{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error querying crt.sh: {e}{Style.RESET_ALL}")
            
        print(f"{Fore.GREEN}[+] Found {len(subs)} unique subdomains via CT logs.{Style.RESET_ALL}")
        return subs

    def resolve_dns(self, domain: str) -> Dict:
        """Resolves all DNS records for a given domain."""
        data = {"domain": domain, "records": {}, "ips": []}
        
        for r_type in RECORD_TYPES:
            try:
                answers = self.resolver.resolve(domain, r_type)
                data["records"][r_type] = [r.to_text() for r in answers]
                
                # Collect IPs for port scanning
                if r_type in ['A', 'AAAA']:
                    for r in answers:
                        data["ips"].append(r.to_text())
                        
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                continue
            except Exception:
                continue

        # PTR Check (Reverse DNS) on found IPs
        ptr_records = []
        if data["ips"]:
            for ip in data["ips"]:
                try:
                    # Basic check if it looks like an IP
                    addr = dns.reversename.from_address(ip)
                    ptr = self.resolver.resolve(addr, "PTR")
                    for r in ptr:
                        ptr_records.append(f"{ip} -> {r.to_text()}")
                except Exception:
                    pass
        if ptr_records:
            data["records"]["PTR"] = ptr_records

        return data

    def check_mail_security(self, domain: str, records: Dict):
        """Analyzes TXT records for SPF, DMARC, and DKIM gaps."""
        txt_records = records.get('TXT', [])
        mx_records = records.get('MX', [])
        
        has_spf = False
        has_dmarc = False
        
        # Check SPF
        for txt in txt_records:
            if "v=spf1" in txt:
                has_spf = True
                if "~all" in txt:
                    self.recommendations.append({
                        "domain": domain,
                        "severity": "Medium",
                        "issue": "SPF Soft Fail (~all) detected",
                        "fix": "Change SPF record to end with '-all' (Hard Fail) to prevent spoofing."
                    })
                elif "+all" in txt:
                     self.recommendations.append({
                        "domain": domain,
                        "severity": "High",
                        "issue": "SPF Allows All (+all)",
                        "fix": "Immediately remove '+all'. This allows anyone to send email as you."
                    })

        # Check DMARC (Need to query _dmarc.domain explicitly if not found in root TXT)
        try:
             dmarc_answers = self.resolver.resolve(f"_dmarc.{domain}", "TXT")
             for r in dmarc_answers:
                 if "v=DMARC1" in r.to_text():
                     has_dmarc = True
        except:
            pass

        if mx_records and not has_spf:
            self.recommendations.append({
                "domain": domain,
                "severity": "High",
                "issue": "Missing SPF Record",
                "fix": "Create a TXT record with 'v=spf1...' to define authorized mail servers."
            })
            
        if mx_records and not has_dmarc:
             self.recommendations.append({
                "domain": domain,
                "severity": "Medium",
                "issue": "Missing DMARC Record",
                "fix": "Create a '_dmarc' TXT record to control what happens to unauthenticated emails."
            })

    def scan_port_single(self, ip: str, port: int) -> int:
        """Checks a single port."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.0)
            result = s.connect_ex((ip, port))
            s.close()
            return port if result == 0 else 0
        except:
            return 0

    def scan_ports(self, ip_list: List[str]) -> Dict[str, List[int]]:
        """Threaded port scanner."""
        open_ports_map = {}
        ports_to_scan = range(1, 65535) if self.full_scan else COMMON_PORTS
        
        for ip in ip_list:
            open_ports = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
                future_to_port = {executor.submit(self.scan_port_single, ip, port): port for port in ports_to_scan}
                for future in concurrent.futures.as_completed(future_to_port):
                    p = future.result()
                    if p != 0:
                        open_ports.append(p)
            
            if open_ports:
                open_ports.sort()
                open_ports_map[ip] = open_ports
                
        return open_ports_map

    def generate_html_report(self):
        """Generates a modern, interactive HTML report."""
        print(f"{Fore.CYAN}[*] Generating HTML Report...{Style.RESET_ALL}")
        
        html_template = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SpectraMap Report - {{ target }}</title>
            <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
            <link href="https://cdn.datatables.net/1.13.4/css/dataTables.bootstrap5.min.css" rel="stylesheet">
            <style>
                body { background-color: #f8f9fa; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
                .navbar { background: linear-gradient(90deg, #1e3c72 0%, #2a5298 100%); }
                .card { margin-bottom: 20px; border: none; shadow: 0 4px 8px rgba(0,0,0,0.1); border-radius: 10px; }
                .card-header { background-color: #ffffff; border-bottom: 2px solid #f0f0f0; font-weight: bold; color: #1e3c72; }
                .badge-high { background-color: #dc3545; }
                .badge-medium { background-color: #ffc107; color: #000; }
                .badge-low { background-color: #17a2b8; }
                .footer { text-align: center; padding: 20px; color: #6c757d; font-size: 0.9em; }
            </style>
        </head>
        <body>
            <nav class="navbar navbar-dark navbar-expand-lg mb-4">
                <div class="container">
                    <a class="navbar-brand" href="#">SpectraMap <span class="badge bg-info text-dark">v1.0</span></a>
                    <span class="navbar-text text-white">Target: {{ target }} | Scan Date: {{ scan_date }}</span>
                </div>
            </nav>

            <div class="container">
                <div class="row">
                    <div class="col-md-4">
                        <div class="card text-center p-3">
                            <h3>{{ total_subs }}</h3>
                            <p class="text-muted">Subdomains Found</p>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card text-center p-3">
                            <h3>{{ total_ips }}</h3>
                            <p class="text-muted">Unique IP Addresses</p>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card text-center p-3">
                            <h3 class="text-danger">{{ recommendations|length }}</h3>
                            <p class="text-muted">Security Issues</p>
                        </div>
                    </div>
                </div>

                {% if recommendations %}
                <div class="card">
                    <div class="card-header">🛡️ Security Recommendations & Misconfigurations</div>
                    <div class="card-body">
                        <table class="table table-hover">
                            <thead>
                                <tr>
                                    <th>Severity</th>
                                    <th>Domain</th>
                                    <th>Issue</th>
                                    <th>Recommendation</th>
                                </tr>
                            </thead>
                            <tbody>
                                {% for rec in recommendations %}
                                <tr>
                                    <td>
                                        <span class="badge badge-{{ rec.severity|lower }}">{{ rec.severity }}</span>
                                    </td>
                                    <td>{{ rec.domain }}</td>
                                    <td>{{ rec.issue }}</td>
                                    <td>{{ rec.fix }}</td>
                                </tr>
                                {% endfor %}
                            </tbody>
                        </table>
                    </div>
                </div>
                {% endif %}

                <div class="card">
                    <div class="card-header">🌐 Subdomain & DNS Asset Map</div>
                    <div class="card-body">
                        <div class="table-responsive">
                            <table id="mainTable" class="table table-striped table-bordered" style="width:100%">
                                <thead>
                                    <tr>
                                        <th>Subdomain</th>
                                        <th>IP Address(es)</th>
                                        <th>Open Ports</th>
                                        <th>MX Records</th>
                                        <th>Other Records</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {% for sub, data in results.items() %}
                                    <tr>
                                        <td class="fw-bold">{{ sub }}</td>
                                        <td>
                                            {% for ip in data.ips %}
                                                <div><a href="https://ipinfo.io/{{ ip }}" target="_blank">{{ ip }}</a></div>
                                            {% endfor %}
                                        </td>
                                        <td>
                                            {% for ip, ports in data.ports.items() %}
                                                {% if ports %}
                                                    <small><strong>{{ ip }}:</strong> {{ ports|join(', ') }}</small><br>
                                                {% endif %}
                                            {% endfor %}
                                        </td>
                                        <td>
                                            {% for mx in data.records.MX %}
                                                <small>{{ mx }}</small><br>
                                            {% endfor %}
                                        </td>
                                        <td>
                                            <button class="btn btn-sm btn-outline-secondary" type="button" data-bs-toggle="collapse" data-bs-target="#collapse{{ loop.index }}" aria-expanded="false">
                                                View Raw
                                            </button>
                                            <div class="collapse mt-2" id="collapse{{ loop.index }}">
                                                <div class="card card-body bg-light">
                                                    <pre style="font-size: 0.8em;">{{ data.records | tojson(indent=2) }}</pre>
                                                </div>
                                            </div>
                                        </td>
                                    </tr>
                                    {% endfor %}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>

            <div class="footer">
                Generated by SpectraMap | Open Source Intelligence Tool
            </div>

            <script src="https://code.jquery.com/jquery-3.5.1.js"></script>
            <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
            <script src="https://cdn.datatables.net/1.13.4/js/jquery.dataTables.min.js"></script>
            <script src="https://cdn.datatables.net/1.13.4/js/dataTables.bootstrap5.min.js"></script>
            <script>
                $(document).ready(function () {
                    $('#mainTable').DataTable({
                        "pageLength": 25,
                        "order": [[ 0, "asc" ]]
                    });
                });
            </script>
        </body>
        </html>
        """
        
        # Calculate stats for dashboard
        total_ips = set()
        for res in self.results.values():
            for ip in res['ips']:
                total_ips.add(ip)

        t = Template(html_template)
        html_out = t.render(
            target=self.target,
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            results=self.results,
            recommendations=self.recommendations,
            total_subs=len(self.results),
            total_ips=len(total_ips)
        )
        
        fname = os.path.join(self.output_dir, f"spectramap_report_{self.target}.html")
        with open(fname, "w", encoding='utf-8') as f:
            f.write(html_out)
            
        print(f"{Fore.GREEN}[SUCCESS] Report generated: {fname}{Style.RESET_ALL}")

    def run(self):
        self.print_banner()
        
        # 1. Get Subdomains
        self.subdomains = self.fetch_crt_sh()
        if not self.subdomains:
            print(f"{Fore.RED}[!] No subdomains found. Exiting.{Style.RESET_ALL}")
            return

        # 2. DNS Enumeration (Threaded)
        print(f"{Fore.CYAN}[*] Starting DNS enumeration on {len(self.subdomains)} domains...{Style.RESET_ALL}")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_domain = {executor.submit(self.resolve_dns, sub): sub for sub in self.subdomains}
            
            completed = 0
            for future in concurrent.futures.as_completed(future_to_domain):
                data = future.result()
                
                # Check Mail Security on every domain that has MX or TXT
                self.check_mail_security(data['domain'], data['records'])
                
                # Only store interesting results (those that resolved)
                if data['records'] or data['ips']:
                    self.results[data['domain']] = data
                    self.results[data['domain']]['ports'] = {} # Init port dict

                completed += 1
                sys.stdout.write(f"\rProgress: {completed}/{len(self.subdomains)}")
                sys.stdout.flush()
        print("\n")

        # 3. Port Scanning
        if self.scan_ports_flag:
            print(f"{Fore.CYAN}[*] Starting Port Scanning (Timeout: 1s)...{Style.RESET_ALL}")
            domains_with_ips = [d for d, v in self.results.items() if v['ips']]
            
            for idx, domain in enumerate(domains_with_ips):
                ips = self.results[domain]['ips']
                ports_map = self.scan_ports(ips)
                self.results[domain]['ports'] = ports_map
                
                sys.stdout.write(f"\rScanning hosts: {idx+1}/{len(domains_with_ips)}")
                sys.stdout.flush()
            print("\n")

        # 4. Generate Report
        self.generate_html_report()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SpectraMap - DNS & Attack Surface Mapper")
    parser.add_argument("domain", help="Target domain (e.g., example.com)")
    parser.add_argument("--ports", action="store_true", help="Enable port scanning (Top 20 common ports)")
    parser.add_argument("--full-ports", action="store_true", help="Scan ALL 65535 ports (Very Slow)")
    parser.add_argument("--output", default=".", help="Output directory for reports")
    parser.add_argument("--threads", type=int, default=20, help="Number of threads (default: 20)")
    
    args = parser.parse_args()
    
    try:
        scanner = SpectraMap(args.domain, args.ports, args.full_ports, args.output, args.threads)
        scanner.run()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Interrupted by user. Exiting...{Style.RESET_ALL}")
        sys.exit(0)
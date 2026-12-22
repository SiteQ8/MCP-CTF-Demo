#!/usr/bin/env python3
"""
MCP-CTF-Demo server, by Ali AlEnezi (https://github.com/SiteQ8/MCP-CTF-Demo)

Six checks that an MCP client can call by name. The answers come back as JSON,
so a language model can read one and decide which check to ask for next.

  recon_dns        DNS records of a domain, and which of 20 common names exist
  recon_ports      which of 22 TCP ports are open, and the first 200 characters each one sends
  recon_headers    the security headers of a page
  vuln_ssl         the TLS version, the cipher and the certificate of a server
  exploit_chain    which attack paths the findings point to, by four fixed rules
  report_generate  the findings and a rating, in one document

  python3 mcp_security_server.py --port 8080

The first four contact the address you give them. Use them only on systems you
own or have written permission to test.
"""

import json
import socket
import ssl
import subprocess
import sys
import urllib.request
import urllib.error
from urllib.parse import urlparse
import argparse
import re
from http.server import HTTPServer, BaseHTTPRequestHandler
from datetime import datetime

VERSION = "1.0"

# Services that should not be open to everyone: FTP, Telnet, RDP, Redis, Elasticsearch
EXPOSED = [21, 23, 3389, 6379, 9200]

# The six checks

def recon_dns(domain):
    """DNS records of a domain, and which of the common names under it exist"""
    results = {"domain": domain, "records": {}, "subdomains": []}
    
    for rtype in ["A", "MX", "TXT", "NS", "CNAME", "AAAA"]:
        try:
            out = subprocess.check_output(
                ["dig", "+short", rtype, domain],
                timeout=10, stderr=subprocess.DEVNULL
            ).decode().strip()
            if out:
                results["records"][rtype] = out.split("\n")
        except Exception:
            pass
    
    # the common names, one after another
    common_subs = ["www", "mail", "api", "dev", "staging", "admin", "vpn",
                   "ftp", "ssh", "test", "blog", "shop", "app", "portal",
                   "cdn", "media", "docs", "status", "git", "ci"]
    for sub in common_subs:
        try:
            socket.getaddrinfo(f"{sub}.{domain}", None, socket.AF_INET, 
                             socket.SOCK_STREAM, 0, socket.AI_CANONNAME)
            results["subdomains"].append(f"{sub}.{domain}")
        except socket.gaierror:
            pass
    
    results["timestamp"] = datetime.now().isoformat()
    return results

def recon_ports(target, ports=None):
    """Which of the ports are open, one after another"""
    if ports is None:
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
                 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200]
    
    results = {"target": target, "open_ports": [], "closed": 0}
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            result = sock.connect_ex((target, port))
            if result == 0:
                service = get_service_name(port)
                banner = grab_banner(target, port)
                results["open_ports"].append({
                    "port": port,
                    "service": service,
                    "banner": banner,
                    "state": "open"
                })
            else:
                results["closed"] += 1
            sock.close()
        except Exception:
            results["closed"] += 1
    
    results["timestamp"] = datetime.now().isoformat()
    return results

def get_service_name(port):
    services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch"
    }
    return services.get(port, f"unknown-{port}")

def grab_banner(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((target, port))
        if port in [80, 8080]:
            sock.send(b"HEAD / HTTP/1.0\r\nHost: " + target.encode() + b"\r\n\r\n")
        banner = sock.recv(1024).decode(errors="ignore").strip()[:200]
        sock.close()
        return banner
    except Exception:
        return ""

def recon_headers(url):
    """The security headers of a page"""
    results = {"url": url, "headers": {}, "security_issues": [], "score": 0}
    
    try:
        req = urllib.request.Request(url, method="HEAD")
        req.add_header("User-Agent", "MCP-Security-Scanner/1.0")
        resp = urllib.request.urlopen(req, timeout=10)
        
        for key, val in resp.headers.items():
            results["headers"][key] = val
        
        results["status_code"] = resp.status
        
        # the seven headers, and what is lost without each
        security_headers = {
            "Strict-Transport-Security": "Strict-Transport-Security is missing, so a visitor can be kept on plain HTTP",
            "Content-Security-Policy": "Content-Security-Policy is missing, so nothing limits an injected script",
            "X-Frame-Options": "X-Frame-Options is missing, so another site may frame the page",
            "X-Content-Type-Options": "X-Content-Type-Options is missing, so a browser may guess the type of a file",
            "X-XSS-Protection": "X-XSS-Protection is missing",
            "Referrer-Policy": "Referrer-Policy is missing, so each browser decides what it passes on",
            "Permissions-Policy": "Permissions-Policy is missing"
        }
        
        max_score = len(security_headers)
        current = 0
        
        for header, issue in security_headers.items():
            if header.lower() not in [h.lower() for h in results["headers"]]:
                results["security_issues"].append({
                    "severity": "HIGH" if header in ["Strict-Transport-Security", "Content-Security-Policy"] else "MEDIUM",
                    "finding": issue
                })
            else:
                current += 1
        
        # headers that name the software
        for header in ["Server", "X-Powered-By", "X-AspNet-Version"]:
            if header in results["headers"]:
                results["security_issues"].append({
                    "severity": "LOW",
                    "finding": f"The {header} header names the software: {results['headers'][header]}"
                })
        
        results["score"] = round(current / max_score * 100)
        
    except Exception as e:
        results["error"] = str(e)
    
    results["timestamp"] = datetime.now().isoformat()
    return results

def vuln_ssl(host, port=443):
    """The TLS version, the cipher and the certificate of a server"""
    results = {"host": host, "port": port, "issues": [], "certificate": {}}
    
    def connect(ctx):
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version(), ssock.cipher(), ssock.getpeercert()
    
    def names(parts):
        return ", ".join(f"{key}={value}" for part in parts for key, value in part)
    
    try:
        ctx = ssl.create_default_context()
        try:
            proto, cipher, cert = connect(ctx)
        except ssl.SSLCertVerificationError as e:
            # Python gives the fields of a certificate only when it trusts it.
            # When it does not, the reason is what matters, and the rest is read without it.
            results["issues"].append({
                "severity": "HIGH",
                "finding": f"The certificate is not trusted: {e.verify_message}"
            })
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            proto, cipher, cert = connect(ctx)
        
        results["protocol"] = proto
        results["cipher"] = cipher
        
        if cert:
            results["certificate"] = {
                "subject": names(cert.get("subject", ())),
                "issuer": names(cert.get("issuer", ())),
                "notBefore": cert.get("notBefore", ""),
                "notAfter": cert.get("notAfter", ""),
                "serialNumber": cert.get("serialNumber", "")
            }
        
        # versions nobody should still answer with
        if proto in ["TLSv1", "TLSv1.1", "SSLv3"]:
            results["issues"].append({
                "severity": "CRITICAL",
                "finding": f"The protocol is out of date: {proto}"
            })
        
        # ciphers that are broken
        cipher_name = cipher[0] if cipher else ""
        if "RC4" in cipher_name or "DES" in cipher_name:
            results["issues"].append({
                "severity": "HIGH",
                "finding": f"The cipher is weak: {cipher_name}"
            })
    
    except Exception as e:
        results["error"] = str(e)
    
    results["timestamp"] = datetime.now().isoformat()
    return results

def exploit_chain(findings):
    """Which attack paths the findings point to, by four fixed rules"""
    chains = []
    
    open_ports = findings.get("open_ports", [])
    header_issues = findings.get("header_issues", [])
    ssl_issues = findings.get("ssl_issues", [])
    subdomains = findings.get("subdomains", [])
    
    # 1. more names than anyone keeps an eye on
    if len(subdomains) > 5:
        chains.append({
            "name": "A forgotten subdomain",
            "risk": "HIGH",
            "steps": [
                f"{len(subdomains)} subdomains exist",
                "One of them may still point to a service that was given up",
                "Whoever takes that service over has the name with it",
                "A false page there would look like a page of the owner"
            ],
            "mitre": "T1584.001, Compromise Infrastructure: Domains"
        })
    
    # 2. a service that should not be open to everyone
    risky_ports = [p for p in open_ports if p.get("port") in EXPOSED]
    if risky_ports:
        chains.append({
            "name": "An exposed service",
            "risk": "CRITICAL",
            "steps": [
                "Open to everyone: " + ", ".join(p["service"] for p in risky_ports),
                "A default or weak password would be enough to enter",
                "So would a known flaw in the version it runs",
                "The rest of the network is within reach from there"
            ],
            "mitre": "T1190, Exploit Public-Facing Application"
        })
    
    # 3. a site to read
    if any(p.get("port") in [80, 443, 8080, 8443] for p in open_ports):
        chains.append({
            "name": "A web application",
            "risk": "HIGH",
            "steps": [
                "The site names or betrays the software behind it",
                "Headers that limit a script or keep a visitor on TLS may be missing",
                "The OWASP Top 10 lists the faults to look for first",
                "A script placed in a page would run in the browser of its visitors"
            ],
            "mitre": "T1189, Drive-by Compromise"
        })
    
    # 4. anything wrong with TLS
    if ssl_issues:
        chains.append({
            "name": "A weak TLS connection",
            "risk": "HIGH",
            "steps": [
                "Found on the TLS connection: " + ", ".join(i["finding"] for i in ssl_issues),
                "Someone between a visitor and the server could step in",
                "A weak protocol or cipher would let them read what passes",
                "Passwords and session tokens pass there"
            ],
            "mitre": "T1557, Adversary-in-the-Middle"
        })
    
    return {
        "attack_chains": chains,
        "total_chains": len(chains),
        "highest_risk": "CRITICAL" if any(c["risk"] == "CRITICAL" for c in chains) else "HIGH" if chains else "NONE",
        "timestamp": datetime.now().isoformat()
    }

def generate_report(target, all_findings):
    """The findings and a rating, in one document"""
    report = {
        "title": f"Security assessment of {target}",
        "tool": f"MCP-CTF-Demo {VERSION}, by Ali AlEnezi (@SiteQ8)",
        "target": target,
        "timestamp": datetime.now().isoformat(),
        "executive_summary": "",
        "findings": all_findings,
        "risk_rating": "UNKNOWN",
        "recommendations": []
    }
    
    # the rating comes from every list of findings, and from the services that are open
    issues = [f for key in ("issues", "header_issues", "ssl_issues") for f in all_findings.get(key, [])]
    exposed = [p for p in all_findings.get("open_ports", []) if p.get("port") in EXPOSED]
    critical = sum(1 for f in issues if f.get("severity") == "CRITICAL")
    high = sum(1 for f in issues if f.get("severity") == "HIGH")
    
    if critical > 0 or exposed:
        report["risk_rating"] = "CRITICAL"
    elif high > 2:
        report["risk_rating"] = "HIGH"
    elif high > 0:
        report["risk_rating"] = "MEDIUM"
    elif all_findings:
        report["risk_rating"] = "LOW"
    
    def count(number, one, many):
        return f"{number} {one if number == 1 else many}"
    
    report["executive_summary"] = (
        f"{count(len(issues), 'finding', 'findings')} on {target}, {critical} critical and {high} high, and "
        f"{count(len(exposed), 'service', 'services')} open that should not be open to everyone. "
        f"The rating is {report['risk_rating']}."
    ) if all_findings else "No findings were passed to this report, so it has no rating."
    
    report["recommendations"] = [
        "Add the security headers that are missing, HSTS and CSP first",
        "Close the services nobody needs from outside",
        "Move to TLS 1.3 where the clients allow it",
        "Put a web application firewall in front of the site",
        "Limit how many requests one client may send",
        "Detect by behaviour, because an agent moves faster than a person"
    ]
    
    return report

# The server

TOOLS = {
    "recon_dns": {
        "description": "DNS records of a domain, and which of 20 common names under it exist",
        "parameters": {"domain": {"type": "string", "description": "Target domain"}}
    },
    "recon_ports": {
        "description": "Which of 22 common TCP ports are open, and the first 200 characters each one sends",
        "parameters": {"target": {"type": "string", "description": "Target IP or hostname"}}
    },
    "recon_headers": {
        "description": "The security headers of a page: which are missing, and a score out of 100",
        "parameters": {"url": {"type": "string", "description": "Target URL"}}
    },
    "vuln_ssl": {
        "description": "The TLS version, the cipher and the certificate of a server, and why the certificate is not trusted when it is not",
        "parameters": {"host": {"type": "string", "description": "Target hostname"}}
    },
    "exploit_chain": {
        "description": "Which attack paths the findings point to, each with its MITRE ATT&CK technique",
        "parameters": {"findings": {"type": "object", "description": "Combined findings from other tools"}}
    },
    "report_generate": {
        "description": "The findings, a rating and what to do first, in one document",
        "parameters": {
            "target": {"type": "string"},
            "findings": {"type": "object", "description": "The lists open_ports, header_issues, ssl_issues and issues, each as the checks return it"}
        }
    }
}

class MCPHandler(BaseHTTPRequestHandler):
    def other_site(self):
        """A page of another website must not reach these tools through the visitor's browser."""
        origin = self.headers.get("Origin")
        return origin is not None and urlparse(origin).hostname not in ("localhost", "127.0.0.1", "::1")

    def allow_origin(self):
        origin = self.headers.get("Origin")
        if origin and not self.other_site():
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")

    def do_POST(self):
        if self.other_site():
            self.send_json({"error": "Requests from other websites are refused"}, 403)
            return

        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)
        
        try:
            request = json.loads(body)
        except json.JSONDecodeError:
            self.send_json({"error": "Invalid JSON"}, 400)
            return
        
        method = request.get("method", "")
        params = request.get("params", {})
        
        if method == "tools/list":
            self.send_json({"tools": [
                {"name": k, **v} for k, v in TOOLS.items()
            ]})
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {})
            result = self.execute_tool(tool_name, tool_args)
            self.send_json({"result": result})
        else:
            self.send_json({"error": f"Unknown method: {method}"}, 404)
    
    def execute_tool(self, name, args):
        try:
            if name == "recon_dns":
                return recon_dns(args.get("domain", ""))
            elif name == "recon_ports":
                return recon_ports(args.get("target", ""))
            elif name == "recon_headers":
                return recon_headers(args.get("url", ""))
            elif name == "vuln_ssl":
                return vuln_ssl(args.get("host", ""))
            elif name == "exploit_chain":
                return exploit_chain(args.get("findings", {}))
            elif name == "report_generate":
                return generate_report(args.get("target", ""), args.get("findings", {}))
            else:
                return {"error": f"Unknown tool: {name}"}
        except Exception as e:
            return {"error": str(e)}
    
    def send_json(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.allow_origin()
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())
    
    def do_OPTIONS(self):
        self.send_response(403 if self.other_site() else 200)
        self.allow_origin()
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
    
    def log_message(self, format, *args):
        print(f"{datetime.now().strftime('%H:%M:%S')}  {format % args}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Six security checks that an MCP client can call by name")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on")
    parser.add_argument("--host", default="127.0.0.1", help="Address to listen on, this machine only if left out")
    args = parser.parse_args()
    
    server = HTTPServer((args.host, args.port), MCPHandler)
    print(f"MCP-CTF-Demo {VERSION}, {len(TOOLS)} tools, listening on http://{args.host}:{args.port}")
    server.serve_forever()

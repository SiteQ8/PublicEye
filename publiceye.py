#!/usr/bin/env python3
"""
PublicEye asks public sources about a domain, an address, a mailbox or a user
name, and writes the answers to a report.

Use it only on systems you own or have written permission to test, and look
people up only for lawful, defensive work.

Author: Ali AlEnezi (SiteQ8)
License: MIT
"""

import argparse
import html
import json
import sys
import os
import re
import socket
import ssl
import hashlib
import csv
import datetime
import ipaddress
import concurrent.futures
from pathlib import Path
from urllib.parse import urlparse

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

VERSION = "3.0.0"
BANNER = r"""
    ____        __    ___      ______
   / __ \__  __/ /_  / (_)____/ ____/_  _____
  / /_/ / / / / __ \/ / / ___/ __/ / / / / _ \
 / ____/ /_/ / /_/ / / / /__/ /___/ /_/ /  __/
/_/    \__,_/_.___/_/_/\___/_____/\__, /\___/
                                 /____/
    What public sources say about a name or an address, {version}
    Only for systems you own or have written permission to test
""".format(version=VERSION)

# Configuration
OUTPUT_DIR = Path("./publiceye_reports")
CONFIG = {
    "user_agent": f"PublicEye-OSINT/{VERSION} (+https://github.com/SiteQ8/PublicEye)",
    "timeout": 10,
    "max_threads": 10,
    "output_format": "json",
    "verbose": False,
}


# Utilities
class Colors:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"
    C = "\033[96m"; W = "\033[97m"; D = "\033[90m"; N = "\033[0m"; BOLD = "\033[1m"


def log(msg, level="info"):
    colors = {"info": Colors.C, "pass": Colors.G, "fail": Colors.R, "warn": Colors.Y, "data": Colors.W}
    tag = {"info": "INFO", "pass": "PASS", "fail": "FAIL", "warn": "WARN", "data": "DATA"}
    c = colors.get(level, Colors.W)
    print(f"  {c}[{tag.get(level, 'INFO')}]{Colors.N} {msg}")


def detail(msg):
    """One question and what came back. Only -v shows it."""
    if CONFIG["verbose"]:
        print(f"  {Colors.D}       {msg}{Colors.N}")


def many(n, one, more):
    """1 record, 2 records."""
    return f"{n} {one if n == 1 else more}"


def reason(error):
    """The first line of an error, or its name when it says nothing."""
    text = str(error).strip()
    return f"{type(error).__name__}: {text.splitlines()[0][:120]}" if text else type(error).__name__


def safe_request(url):
    """Get a page, or None when it does not answer."""
    if not HAS_REQUESTS:
        return None
    try:
        headers = {"User-Agent": CONFIG["user_agent"]}
        resp = requests.get(url, headers=headers, timeout=CONFIG["timeout"], verify=True)
        detail(f"GET {url}: {resp.status_code}, {len(resp.content)} bytes")
        return resp
    except Exception as e:
        detail(f"GET {url}: {reason(e)}")
        return None


def ask_dns(name, rtype):
    """The records of a name. Raises when there are none, as dnspython does."""
    try:
        answers = dns.resolver.resolve(name, rtype)
    except Exception as e:
        detail(f"DNS {rtype} {name}: {reason(e)}")
        raise
    detail(f"DNS {rtype} {name}: {many(len(answers), 'record', 'records')}")
    return answers


# Domain intelligence
class DomainIntel:
    """DNS records, WHOIS, web headers, robots.txt and sitemap."""

    @staticmethod
    def run(target):
        results = {"module": "domain_intel", "target": target, "findings": {}}
        log(f"Domain: {target}", "info")

        # DNS Records
        if HAS_DNS:
            for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "SRV"]:
                try:
                    answers = ask_dns(target, rtype)
                    records = [str(r) for r in answers]
                    results["findings"][f"dns_{rtype.lower()}"] = records
                    log(f"DNS {rtype}: {', '.join(records[:3])}", "data")
                except Exception:
                    pass

        # WHOIS
        if HAS_WHOIS:
            try:
                w = whois.whois(target)
                whois_data = {
                    "registrar": str(w.registrar or ""),
                    "creation_date": str(w.creation_date or ""),
                    "expiration_date": str(w.expiration_date or ""),
                    "name_servers": w.name_servers or [],
                    "status": w.status if isinstance(w.status, list) else [str(w.status or "")],
                    "org": str(w.org or ""),
                    "country": str(w.country or ""),
                }
                results["findings"]["whois"] = whois_data
                log(f"Registrar: {whois_data['registrar']}", "data")
                log(f"Registered to: {whois_data['org']}", "data")
            except Exception as e:
                log("WHOIS gave no answer", "warn")
                detail(f"WHOIS {target}: {reason(e)}")

        # HTTP Headers
        resp = safe_request(f"https://{target}")
        if resp is not None:
            interesting = {}
            for h in ["Server", "X-Powered-By", "X-Frame-Options", "Content-Security-Policy",
                       "Strict-Transport-Security", "X-Content-Type-Options", "X-XSS-Protection",
                       "Access-Control-Allow-Origin", "X-AspNet-Version", "X-Generator"]:
                if h in resp.headers:
                    interesting[h] = resp.headers[h]
            results["findings"]["http_headers"] = interesting
            results["findings"]["http_status"] = resp.status_code
            results["findings"]["http_redirect_chain"] = [r.url for r in resp.history]
            for h, v in interesting.items():
                log(f"HTTP {h}: {v}", "data")

        # Security Headers Assessment
        if resp is not None:
            security_headers = ["Strict-Transport-Security", "Content-Security-Policy",
                                "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
                                "Referrer-Policy", "Permissions-Policy"]
            missing = [h for h in security_headers if h not in resp.headers]
            present = [h for h in security_headers if h in resp.headers]
            results["findings"]["security_headers"] = {"present": present, "missing": missing}
            score = len(present) / len(security_headers) * 100
            results["findings"]["security_score"] = round(score, 1)
            level = "pass" if score >= 70 else "warn" if score >= 40 else "fail"
            log(f"Security headers: {len(present)} of {len(security_headers)} present", level)

        # Robots.txt
        resp_robots = safe_request(f"https://{target}/robots.txt")
        if resp_robots and resp_robots.status_code == 200:
            disallowed = re.findall(r"Disallow:\s*(.+)", resp_robots.text)
            results["findings"]["robots_disallowed"] = disallowed[:20]
            log(f"Robots.txt: {many(len(disallowed), 'path', 'paths')} kept from search engines", "data")

        # Sitemap
        resp_sitemap = safe_request(f"https://{target}/sitemap.xml")
        if resp_sitemap and resp_sitemap.status_code == 200:
            urls = re.findall(r"<loc>(.*?)</loc>", resp_sitemap.text)
            results["findings"]["sitemap_urls"] = len(urls)
            log(f"Sitemap: {many(len(urls), 'page', 'pages')} listed", "data")

        return results


# SSL and TLS analysis
class SSLAnalysis:
    """The certificate a server shows, and how long it has left."""

    @staticmethod
    def run(target, port=443):
        results = {"module": "ssl_analysis", "target": target, "findings": {}}
        log(f"Certificate: {target}:{port}", "info")

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((target, port), timeout=CONFIG["timeout"]) as sock:
                with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol = ssock.version()

                    # Certificate info
                    subject = dict(x[0] for x in cert.get("subject", []))
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    san = [e[1] for e in cert.get("subjectAltName", [])]

                    cert_data = {
                        "subject_cn": subject.get("commonName", ""),
                        "issuer_cn": issuer.get("commonName", ""),
                        "issuer_org": issuer.get("organizationName", ""),
                        "not_before": cert.get("notBefore", ""),
                        "not_after": cert.get("notAfter", ""),
                        "serial": cert.get("serialNumber", ""),
                        "san": san,
                        "protocol": protocol,
                        "cipher_suite": cipher[0] if cipher else "",
                        "cipher_bits": cipher[2] if cipher else 0,
                    }

                    results["findings"]["certificate"] = cert_data
                    log(f"Subject: {cert_data['subject_cn']}", "data")
                    log(f"Issuer: {cert_data['issuer_org']} ({cert_data['issuer_cn']})", "data")
                    log(f"Protocol: {protocol}, cipher: {cipher[0] if cipher else 'none'}", "data")
                    log(f"Names on it: {len(san)}", "data")
                    log(f"Valid until: {cert_data['not_after']}", "data")

                    # Expiry check
                    try:
                        expiry = datetime.datetime.strptime(cert_data["not_after"], "%b %d %H:%M:%S %Y %Z")
                        days_left = (expiry - datetime.datetime.utcnow()).days
                        results["findings"]["days_until_expiry"] = days_left
                        level = "pass" if days_left > 30 else "warn" if days_left > 7 else "fail"
                        log(f"Certificate expires in {many(days_left, 'day', 'days')}", level)
                    except Exception:
                        pass

        except Exception as e:
            log(f"No certificate to read: {e}", "fail")
            results["findings"]["error"] = str(e)

        return results


# Subdomain enumeration
class SubdomainEnum:
    """Names from the certificate logs, then a list of common names tried in DNS."""

    COMMON_SUBS = [
        "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "ns1", "ns2",
        "mx", "blog", "dev", "staging", "test", "api", "app", "admin", "portal",
        "vpn", "remote", "cdn", "static", "assets", "media", "images", "docs",
        "help", "support", "status", "monitor", "grafana", "jenkins", "gitlab",
        "jira", "confluence", "wiki", "owa", "autodiscover", "exchange", "cpanel",
        "whm", "plesk", "db", "mysql", "postgres", "redis", "elastic", "kibana",
        "prometheus", "sentry", "vault", "consul", "k8s", "docker", "registry",
        "ci", "cd", "build", "deploy", "stage", "uat", "qa", "prod", "backup",
        "internal", "intranet", "extranet", "partner", "client", "demo", "sandbox",
        "shop", "store", "pay", "billing", "invoice", "crm", "erp", "hr", "cloud",
    ]

    @staticmethod
    def run(target):
        results = {"module": "subdomain_enum", "target": target, "findings": {"subdomains": []}}
        log(f"Subdomains: {target}", "info")

        found = []

        # Passive: crt.sh certificate transparency
        resp = safe_request(f"https://crt.sh/?q=%.{target}&output=json")
        if resp and resp.status_code == 200:
            try:
                crt_data = resp.json()
                ct_subs = set()
                for entry in crt_data:
                    names = entry.get("name_value", "").split("\n")
                    for name in names:
                        name = name.strip().lower()
                        if name.endswith(f".{target}") and "*" not in name:
                            ct_subs.add(name)
                found.extend(ct_subs)
                log(f"Names in the certificate logs: {len(ct_subs)}", "data")
            except Exception as e:
                detail(f"crt.sh sent something that is no list: {reason(e)}")

        # Active: DNS brute force
        if HAS_DNS:
            log("Trying common names in DNS", "info")
            resolver = dns.resolver.Resolver()
            resolver.timeout = 3
            resolver.lifetime = 3

            def check_sub(sub):
                fqdn = f"{sub}.{target}"
                try:
                    resolver.resolve(fqdn, "A")
                    return fqdn
                except Exception as e:
                    detail(f"DNS A {fqdn}: {type(e).__name__}")
                    return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=CONFIG["max_threads"]) as executor:
                futures = {executor.submit(check_sub, s): s for s in SubdomainEnum.COMMON_SUBS}
                for future in concurrent.futures.as_completed(futures):
                    result = future.result()
                    if result and result not in found:
                        found.append(result)

        found = sorted(set(found))
        results["findings"]["subdomains"] = found
        results["findings"]["count"] = len(found)
        log(f"Subdomains found: {len(found)}", "pass" if found else "warn")
        for sub in found[:15]:
            log(f"  {sub}", "data")
        if len(found) > 15:
            log(f"  and {len(found) - 15} more", "data")

        return results


# IP intelligence
class IPIntel:
    """Reverse DNS, country and network of an address."""

    @staticmethod
    def run(target):
        results = {"module": "ip_intel", "target": target, "findings": {}}
        log(f"Address: {target}", "info")

        # Resolve if hostname
        ip = target
        try:
            if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target):
                ip = socket.gethostbyname(target)
                results["findings"]["resolved_ip"] = ip
                log(f"Resolved to: {ip}", "data")
        except Exception:
            log("The name does not resolve", "fail")
            return results

        # IP type
        try:
            addr = ipaddress.ip_address(ip)
            results["findings"]["ip_version"] = addr.version
            results["findings"]["is_private"] = addr.is_private
            results["findings"]["is_global"] = addr.is_global
            results["findings"]["is_multicast"] = addr.is_multicast
            results["findings"]["is_loopback"] = addr.is_loopback
            log(f"IPv{addr.version}, {'private' if addr.is_private else 'public'}", "data")
        except Exception:
            pass

        # Reverse DNS
        try:
            rdns = socket.gethostbyaddr(ip)
            results["findings"]["reverse_dns"] = rdns[0]
            log(f"Reverse DNS: {rdns[0]}", "data")
        except Exception as e:
            results["findings"]["reverse_dns"] = None
            detail(f"Reverse DNS {ip}: {reason(e)}")

        # Geolocation via ip-api.com
        resp = safe_request(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,zip,lat,lon,isp,org,as,query")
        if resp and resp.status_code == 200:
            try:
                geo = resp.json()
                if geo.get("status") == "success":
                    results["findings"]["geolocation"] = geo
                    log(f"Location: {geo.get('city')}, {geo.get('regionName')}, {geo.get('country')}", "data")
                    log(f"ISP: {geo.get('isp')}", "data")
                    log(f"Org: {geo.get('org')}", "data")
                    log(f"ASN: {geo.get('as')}", "data")
                    log(f"Coordinates: {geo.get('lat')}, {geo.get('lon')}", "data")
            except Exception:
                pass

        return results


# Email intelligence
class EmailIntel:
    """Who receives the mail of a domain, and whether SPF, DMARC and DKIM are there."""

    @staticmethod
    def run(target):
        results = {"module": "email_intel", "target": target, "findings": {}}

        # Detect if target is email or domain
        if "@" in target:
            domain = target.split("@")[1]
            results["findings"]["email"] = target
            results["findings"]["domain"] = domain
            log(f"Mailbox: {target}", "info")

            # Email format validation
            email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
            results["findings"]["valid_format"] = bool(re.match(email_regex, target))
        else:
            domain = target
            log(f"Mail of the domain: {target}", "info")

        # MX Records
        if HAS_DNS:
            try:
                mx_records = ask_dns(domain, "MX")
                mx_list = sorted([(r.preference, str(r.exchange).rstrip(".")) for r in mx_records])
                results["findings"]["mx_records"] = mx_list
                for pref, mx in mx_list:
                    log(f"MX [{pref}]: {mx}", "data")

                # Detect email provider
                mx_str = " ".join([m[1].lower() for m in mx_list])
                if "google" in mx_str or "gmail" in mx_str:
                    provider = "Google Workspace"
                elif "outlook" in mx_str or "microsoft" in mx_str:
                    provider = "Microsoft 365"
                elif "protonmail" in mx_str:
                    provider = "ProtonMail"
                elif "zoho" in mx_str:
                    provider = "Zoho Mail"
                elif "mimecast" in mx_str:
                    provider = "Mimecast"
                elif "barracuda" in mx_str:
                    provider = "Barracuda"
                else:
                    provider = "Another provider, or a server of its own"
                results["findings"]["email_provider"] = provider
                log(f"Mail provider: {provider}", "data")
            except Exception:
                pass

        # SPF Record
        if HAS_DNS:
            try:
                txt_records = ask_dns(domain, "TXT")
                for r in txt_records:
                    txt = str(r).strip('"')
                    if txt.startswith("v=spf1"):
                        results["findings"]["spf"] = txt
                        log(f"SPF: {txt[:80]}", "data")
            except Exception:
                pass

        # DMARC Record
        if HAS_DNS:
            try:
                dmarc = ask_dns(f"_dmarc.{domain}", "TXT")
                for r in dmarc:
                    txt = str(r).strip('"')
                    if "v=DMARC1" in txt:
                        results["findings"]["dmarc"] = txt
                        policy = re.search(r"p=(\w+)", txt)
                        if policy:
                            log(f"DMARC policy: {policy.group(1)}", "data")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                results["findings"]["dmarc"] = None
                log("DMARC: none", "warn")
            except Exception:
                results["findings"]["dmarc"] = "DNS did not answer"
                log("DMARC: DNS did not answer", "warn")

        # DKIM (common selectors)
        if HAS_DNS:
            selectors = ["default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mail", "s1", "s2"]
            found_dkim = []
            for sel in selectors:
                try:
                    ask_dns(f"{sel}._domainkey.{domain}", "TXT")
                    found_dkim.append(sel)
                except Exception:
                    pass
            results["findings"]["dkim_selectors"] = found_dkim
            if found_dkim:
                log(f"DKIM selectors that answered: {', '.join(found_dkim)}", "data")

        return results


# Technology fingerprinting
class TechFingerprint:
    """What a page and its headers give away about the software behind it."""

    SIGNATURES = {
        "WordPress": ["/wp-content/", "/wp-includes/", "wp-json"],
        "Drupal": ["Drupal", "/sites/default/", "drupal.js"],
        "Joomla": ["/media/jui/", "Joomla!", "/administrator/"],
        "Shopify": ["cdn.shopify.com", "shopify"],
        "Wix": ["wixstatic.com", "wix.com"],
        "Squarespace": ["squarespace.com", "sqsp.net"],
        "React": ["react", "_next/", "__NEXT_DATA__"],
        "Angular": ["ng-version", "angular", "ng-app"],
        "Vue.js": ["vue.js", "__vue__", "v-cloak"],
        "jQuery": ["jquery", "jQuery"],
        "Bootstrap": ["bootstrap"],
        "Cloudflare": ["cloudflare", "cf-ray"],
        "AWS": ["amazonaws.com", "aws", "x-amz-"],
        "Nginx": ["nginx"],
        "Apache": ["Apache"],
        "IIS": ["Microsoft-IIS"],
        "PHP": ["X-Powered-By: PHP", ".php"],
        "ASP.NET": ["ASP.NET", "aspnet", "__VIEWSTATE"],
        "Node.js": ["X-Powered-By: Express", "node"],
        "Google Analytics": ["google-analytics.com", "gtag", "UA-", "G-"],
        "Google Tag Manager": ["googletagmanager.com", "GTM-"],
        "Cloudflare CDN": ["cdnjs.cloudflare.com"],
        "reCAPTCHA": ["recaptcha", "g-recaptcha"],
        "hCaptcha": ["hcaptcha"],
    }

    @staticmethod
    def run(target):
        results = {"module": "tech_fingerprint", "target": target, "findings": {"technologies": []}}
        log(f"Software: {target}", "info")

        resp = safe_request(f"https://{target}")
        if resp is None:
            resp = safe_request(f"http://{target}")
        if resp is None:
            log("The site did not answer", "fail")
            return results

        body = resp.text.lower()
        headers_str = str(resp.headers).lower()
        combined = body + " " + headers_str

        detected = []
        for tech, sigs in TechFingerprint.SIGNATURES.items():
            for sig in sigs:
                if sig.lower() in combined:
                    detected.append(tech)
                    break

        results["findings"]["technologies"] = sorted(set(detected))
        results["findings"]["count"] = len(set(detected))

        for tech in sorted(set(detected)):
            log(f"Seen: {tech}", "data")

        # Server header
        server = resp.headers.get("Server", "")
        if server:
            results["findings"]["server"] = server
            log(f"Server: {server}", "data")

        # Powered by
        powered = resp.headers.get("X-Powered-By", "")
        if powered:
            results["findings"]["powered_by"] = powered

        return results


# Port scanner (lightweight)
class PortScanner:
    """Tries common TCP ports. This one touches the target itself, so have permission first."""

    COMMON_PORTS = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch",
        27017: "MongoDB",
    }

    @staticmethod
    def run(target, ports=None):
        results = {"module": "port_scanner", "target": target, "findings": {"open_ports": []}}
        log(f"Ports: {target}", "info")

        # Resolve hostname
        try:
            ip = socket.gethostbyname(target)
        except Exception:
            log("The name does not resolve", "fail")
            return results

        scan_ports = ports or PortScanner.COMMON_PORTS.keys()

        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((ip, port))
                sock.close()
                detail(f"Port {port}/tcp: {'open' if result == 0 else os.strerror(result)}")
                if result == 0:
                    return port
            except Exception:
                pass
            return None

        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=CONFIG["max_threads"]) as executor:
            futures = {executor.submit(scan_port, p): p for p in scan_ports}
            for future in concurrent.futures.as_completed(futures):
                port = future.result()
                if port:
                    service = PortScanner.COMMON_PORTS.get(port, "Unknown")
                    open_ports.append({"port": port, "service": service, "state": "open"})
                    log(f"Port {port}/tcp is open: {service}", "data")

        open_ports.sort(key=lambda x: x["port"])
        results["findings"]["open_ports"] = open_ports
        results["findings"]["total_open"] = len(open_ports)
        results["findings"]["total_scanned"] = len(list(scan_ports))
        log(f"Open ports: {len(open_ports)} of {len(list(scan_ports))} tried", "pass")

        return results


# Social media discovery
class SocialDiscovery:
    """Asks each site whether a user name has a page there."""

    PLATFORMS = {
        "GitHub": "https://github.com/{user}",
        "X": "https://x.com/{user}",
        "Instagram": "https://www.instagram.com/{user}/",
        "LinkedIn": "https://www.linkedin.com/in/{user}/",
        "Reddit": "https://www.reddit.com/user/{user}",
        "TikTok": "https://www.tiktok.com/@{user}",
        "YouTube": "https://www.youtube.com/@{user}",
        "Pinterest": "https://www.pinterest.com/{user}/",
        "Medium": "https://medium.com/@{user}",
        "Twitch": "https://www.twitch.tv/{user}",
        "Keybase": "https://keybase.io/{user}",
        "HackerOne": "https://hackerone.com/{user}",
        "Bugcrowd": "https://bugcrowd.com/{user}",
        "DEV": "https://dev.to/{user}",
        "Mastodon": "https://mastodon.social/@{user}",
    }

    @staticmethod
    def run(username):
        results = {"module": "social_discovery", "target": username, "findings": {"profiles": []}}
        log(f"User name: {username}", "info")

        if not HAS_REQUESTS:
            log("The requests package is missing", "fail")
            return results

        def check_platform(name, url_template):
            url = url_template.format(user=username)
            try:
                resp = requests.get(url, headers={"User-Agent": CONFIG["user_agent"]},
                                    timeout=CONFIG["timeout"], allow_redirects=True)
                detail(f"GET {url}: {resp.status_code}")
                if resp.status_code == 200:
                    return {"platform": name, "url": url, "status": "found"}
            except Exception as e:
                detail(f"GET {url}: {reason(e)}")
            return None

        found = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            futures = {executor.submit(check_platform, name, url): name
                       for name, url in SocialDiscovery.PLATFORMS.items()}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
                    log(f"{result['platform']} answered: {result['url']}", "data")

        results["findings"]["profiles"] = found
        results["findings"]["platforms_checked"] = len(SocialDiscovery.PLATFORMS)
        results["findings"]["profiles_found"] = len(found)
        log(f"Sites that answered with a page: {len(found)} of {len(SocialDiscovery.PLATFORMS)}", "pass")

        return results


# Report generation
class Reporter:
    """Writes the results as JSON, CSV or HTML."""

    @staticmethod
    def save(data, target, fmt="json"):
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        safe_target = re.sub(r"[^\w\-.]", "_", target)

        if fmt == "json":
            path = OUTPUT_DIR / f"publiceye-{safe_target}-{timestamp}.json"
            with open(path, "w") as f:
                json.dump(data, f, indent=2, default=str)
        elif fmt == "csv":
            path = OUTPUT_DIR / f"publiceye-{safe_target}-{timestamp}.csv"
            with open(path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["module", "key", "value"])
                for module_data in data.get("modules", []):
                    mod = module_data.get("module", "")
                    for key, val in module_data.get("findings", {}).items():
                        writer.writerow([mod, key, json.dumps(val, default=str)])
        elif fmt == "html":
            path = OUTPUT_DIR / f"publiceye-{safe_target}-{timestamp}.html"
            Reporter._write_html(data, path)

        log(f"Report saved: {path}", "pass")
        return str(path)

    # What the HTML report calls a module or a finding. The JSON and the CSV keep the names on the left.
    NAMES = {
        "domain_intel": "Domain", "ssl_analysis": "Certificate", "subdomain_enum": "Subdomains", "ip_intel": "Address",
        "email_intel": "Mail", "tech_fingerprint": "Software behind the page", "port_scanner": "Ports", "social_discovery": "User name",
        "whois": "WHOIS", "org": "Organization", "http_headers": "Web headers", "http_status": "Answer of the site",
        "http_redirect_chain": "Redirects on the way", "security_score": "Security headers present, percent",
        "robots_disallowed": "Paths kept from search engines", "sitemap_urls": "Pages in the sitemap",
        "subject_cn": "Issued to", "issuer_cn": "Issued by", "issuer_org": "Issuer", "not_before": "Valid from", "not_after": "Valid until",
        "san": "Names on it", "days_until_expiry": "Days left", "count": "How many", "resolved_ip": "Resolves to", "ip_version": "IP version",
        "is_global": "Reachable from the internet", "reverse_dns": "Reverse DNS", "geolocation": "Location", "regionName": "Region",
        "zip": "Postal code", "lat": "Latitude", "lon": "Longitude", "isp": "Provider", "as": "Network", "query": "Address",
        "mx_records": "Mail servers", "email_provider": "Mail provider", "spf": "SPF", "dmarc": "DMARC", "dkim_selectors": "DKIM found under",
        "total_open": "Open", "total_scanned": "Tried", "platforms_checked": "Sites asked", "profiles_found": "Sites with a page",
    }

    @staticmethod
    def _name(key):
        """The name of a finding in words: dns_mx is DNS MX, open_ports is Open ports."""
        key = str(key)
        if key in Reporter.NAMES:
            return Reporter.NAMES[key]
        if key.startswith("dns_"):
            return key.replace("_", " ").upper()
        return key.replace("_", " ").capitalize() if key.islower() else key

    @staticmethod
    def _plain(value, inside=False):
        """A value as a person would write it. A list has one thing on a line, or commas when it is inside another."""
        if value is None or value == "" or value == [] or value == {}:
            return "none" if inside else "None found"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        if isinstance(value, dict) and not inside:
            return "\n".join(f"{Reporter._name(k)}: {Reporter._plain(v, True)}" for k, v in value.items())
        if isinstance(value, dict):
            value = list(value.values())
        if isinstance(value, (list, tuple, set)):
            return (", " if inside else "\n").join(Reporter._plain(v, True) for v in value)
        return str(value)

    @staticmethod
    def _write_html(data, path):
        esc = html.escape
        parts = ""
        for mod in data.get("modules", []):
            rows = ""
            for key, value in mod.get("findings", {}).items():
                text = Reporter._plain(value)
                rows += f"<tr><th>{esc(Reporter._name(key))}</th><td>{esc(text[:500] + ' …' if len(text) > 500 else text)}</td></tr>\n"
            parts += f"<h2>{esc(Reporter._name(mod.get('module', '')))}</h2>\n<table>{rows}</table>\n"

        when = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        target = esc(str(data.get("target", "")))
        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PublicEye report: {target}</title>
<style>
body {{ max-width: 960px; margin: 0 auto; padding: 40px 24px; background: #fff; color: #12201a; font: 16px/1.6 system-ui, "Segoe UI", Roboto, sans-serif; }}
h1 {{ margin: 0; font-size: 30px; line-height: 1.25; }}
h2 {{ margin: 36px 0 8px; padding-bottom: 6px; border-bottom: 1px solid #12201a; font-size: 20px; color: #0f2a20; }}
p {{ color: #47574f; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ padding: 8px 16px 8px 0; border-bottom: 1px solid #d3dcd6; text-align: left; vertical-align: top; }}
th {{ width: 220px; font-weight: 600; }}
td {{ white-space: pre-wrap; overflow-wrap: anywhere; font: 14px/1.6 ui-monospace, Menlo, Consolas, monospace; }}
@media (max-width: 600px) {{ th, td {{ display: block; width: auto; }} th {{ padding-bottom: 0; border: 0; }} }}
</style>
</head>
<body>
<h1>{target}</h1>
<p>Written by PublicEye {VERSION} on {when}. Long values are cut here, and a JSON or CSV report has them whole.</p>
{parts}<p>What public sources say can be old or wrong, so check a finding before you act on it.</p>
</body>
</html>
"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(page)


# CLI interface
def main():
    parser = argparse.ArgumentParser(
        description="Asks public sources about a domain, an address, a mailbox or a user name.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modules:
  domain       DNS records, WHOIS, web headers, robots.txt and sitemap
  ssl          The certificate, its names and its days left
  subdomains   Names from the certificate logs and a list of common ones
  ip           Reverse DNS, country, network
  email        MX, SPF, DMARC and DKIM
  tech         What the web page gives away about its software
  ports        Tries 23 common TCP ports on the target itself
  social       Asks 15 sites whether a user name has a page
  full         Every module that suits the target

Use it only on systems you own or have written permission to test.

Examples:
  publiceye.py -t example.com -m domain
  publiceye.py -t example.com -m full
  publiceye.py -t 192.0.2.10 -m ip
  publiceye.py -t user@example.com -m email
  publiceye.py -t johndoe -m social
  publiceye.py -t example.com -m subdomains -o html
        """
    )
    parser.add_argument("-t", "--target", required=True, help="A domain, an IP address, an email address or a user name")
    parser.add_argument("-m", "--module", required=True, help="One module or several with commas between them")
    parser.add_argument("-o", "--output", choices=["json", "csv", "html"], default="json", help="Format of the report; an HTML copy is always written too")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each question and what came back, also when nothing did")
    parser.add_argument("--threads", type=int, default=10, help="How many requests at once")
    parser.add_argument("--timeout", type=int, default=10, help="Seconds to wait for an answer")
    parser.add_argument("--version", action="version", version=f"PublicEye {VERSION}")

    args = parser.parse_args()

    CONFIG["verbose"] = args.verbose
    CONFIG["max_threads"] = args.threads
    CONFIG["timeout"] = args.timeout

    print(BANNER)
    for package, there, without in (("dnspython", HAS_DNS, "DNS is not asked"),
                                    ("requests", HAS_REQUESTS, "no site or service is asked"),
                                    ("python-whois", HAS_WHOIS, "WHOIS is not asked")):
        if not there:
            log(f"The {package} package is missing, so {without}", "warn")

    modules_to_run = args.module.lower().split(",")
    all_results = {"target": args.target, "timestamp": datetime.datetime.now().isoformat(),
                   "version": VERSION, "modules": []}

    MODULE_MAP = {
        "domain": DomainIntel,
        "ssl": SSLAnalysis,
        "subdomains": SubdomainEnum,
        "ip": IPIntel,
        "email": EmailIntel,
        "tech": TechFingerprint,
        "ports": PortScanner,
        "social": SocialDiscovery,
    }

    if "full" in modules_to_run:
        # Determine applicable modules based on target type
        if "@" in args.target:
            modules_to_run = ["email"]
        elif re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", args.target):
            modules_to_run = ["ip", "ports"]
        elif "." in args.target:
            modules_to_run = ["domain", "ssl", "subdomains", "ip", "email", "tech", "ports"]
        else:
            modules_to_run = ["social"]

    for mod_name in modules_to_run:
        mod_class = MODULE_MAP.get(mod_name)
        if mod_class:
            print(f"\n{'='*60}")
            result = mod_class.run(args.target)
            all_results["modules"].append(result)
        else:
            log(f"Unknown module: {mod_name}", "warn")

    # Save report
    print(f"\n{'='*60}")
    Reporter.save(all_results, args.target, args.output)
    Reporter.save(all_results, args.target, "html")

    # Summary
    total_findings = sum(len(m.get("findings", {})) for m in all_results["modules"])
    print(f"\n{Colors.BOLD}{'='*60}{Colors.N}")
    print("  Done")
    print(f"{'='*60}")
    print(f"  Target:   {args.target}")
    print(f"  Modules:  {len(all_results['modules'])}")
    print(f"  Findings: {total_findings}")
    print(f"  Output:   {OUTPUT_DIR}/")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()

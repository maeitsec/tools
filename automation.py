#!/usr/bin/env python3
"""
Deltek Offensive Security - Unified VAPT Toolkit
Author: @maeitsec
Purpose: Authorized penetration testing and security assessments
"""

import argparse
import concurrent.futures
import logging
import os
import re
import socket
import ssl
import sys
from datetime import datetime
from urllib.parse import urlparse

import requests
import urllib3

# Suppress SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Optional imports
try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False
    print("[!] dnspython not installed. DNS features disabled. Run: pip install dnspython")

try:
    import idna
    HAS_IDNA = True
except ImportError:
    HAS_IDNA = False

__version__ = "2.0.0"

# ============================================================================
# CONFIGURATION
# ============================================================================

DNS_TIME = 3
DNS_TRIES = 2
RESOLVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]

STATS = {
    "total": 0,
    "success": 0,
    "failed": 0,
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "issues": {}
}

# ============================================================================
# TERMINAL COLORS
# ============================================================================

class Colors:
    PURPLE = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    GRAY = '\033[90m'
    LIGHTCYAN = '\033[96m'
    LIGHTYELLOW = '\033[93m'
    WHITE = '\033[97m'
    ORANGE = '\033[38;5;208m'

# ============================================================================
# BANNERS
# ============================================================================

def print_main_banner():
    banner = f"""
{Colors.PURPLE}╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   ██████╗ ███████╗██╗  ████████╗███████╗██╗  ██╗     ██████╗ ███████╗███████╗║
║   ██╔══██╗██╔════╝██║  ╚══██╔══╝██╔════╝██║ ██╔╝    ██╔═══██╗██╔════╝██╔════╝║
║   ██║  ██║█████╗  ██║     ██║   █████╗  █████╔╝     ██║   ██║█████╗  ███████╗║
║   ██║  ██║██╔══╝  ██║     ██║   ██╔══╝  ██╔═██╗     ██║   ██║██╔══╝  ╚════██║║
║   ██████╔╝███████╗███████╗██║   ███████╗██║  ██╗    ╚██████╔╝██║     ███████║║
║   ╚═════╝ ╚══════╝╚══════╝╚═╝   ╚══════╝╚═╝  ╚═╝     ╚═════╝ ╚═╝     ╚══════╝║
║                                                                              ║
║                    OFFENSIVE SECURITY TOOLKIT v{__version__}                        ║
║                         Authorized Testing Only                              ║
╚══════════════════════════════════════════════════════════════════════════════╝{Colors.ENDC}
"""
    print(banner)

def print_tool_menu():
    menu = f"""
{Colors.PURPLE}┌──────────────────────────────────────────────────────────────────────────────┐
│                           AVAILABLE SECURITY TOOLS                           │
├──────────────────────────────────────────────────────────────────────────────┤{Colors.ENDC}
│  {Colors.BOLD}[1]{Colors.ENDC} Security Headers Checker    │  {Colors.BOLD}[6]{Colors.ENDC} HTTP Methods & CORS Checker   │
│  {Colors.BOLD}[2]{Colors.ENDC} DNS Reconnaissance          │  {Colors.BOLD}[7]{Colors.ENDC} Cookie Security Analyzer      │
│  {Colors.BOLD}[3]{Colors.ENDC} SSL/TLS Scanner             │  {Colors.BOLD}[8]{Colors.ENDC} Robots.txt & Sitemap Analyzer │
│  {Colors.BOLD}[4]{Colors.ENDC} Subdomain Enumerator        │  {Colors.BOLD}[9]{Colors.ENDC} Full Web Application Scan     │
│  {Colors.BOLD}[5]{Colors.ENDC} Common Files Scanner        │  {Colors.BOLD}[10]{Colors.ENDC} Exit                          │
{Colors.PURPLE}└──────────────────────────────────────────────────────────────────────────────┘{Colors.ENDC}
"""
    print(menu)

# ============================================================================
# SECURITY HEADERS CHECKER
# ============================================================================

class SecurityHeadersChecker:
    SECURITY_HEADERS = {
        'Strict-Transport-Security': {'severity': 'HIGH', 'description': 'Prevents downgrade attacks and cookie hijacking'},
        'Content-Security-Policy': {'severity': 'HIGH', 'description': 'Prevents XSS and data injection attacks'},
        'X-Frame-Options': {'severity': 'MEDIUM', 'description': 'Prevents clickjacking attacks'},
        'X-Content-Type-Options': {'severity': 'MEDIUM', 'description': 'Prevents MIME-type sniffing'},
        'X-XSS-Protection': {'severity': 'LOW', 'description': 'Legacy XSS filter (deprecated)'},
        'Referrer-Policy': {'severity': 'LOW', 'description': 'Controls referrer information'},
        'Permissions-Policy': {'severity': 'MEDIUM', 'description': 'Controls browser features'},
        'Cross-Origin-Opener-Policy': {'severity': 'MEDIUM', 'description': 'Prevents cross-origin attacks'},
        'Cross-Origin-Resource-Policy': {'severity': 'MEDIUM', 'description': 'Controls cross-origin resource loading'},
        'Cross-Origin-Embedder-Policy': {'severity': 'MEDIUM', 'description': 'Controls cross-origin embedding'}
    }

    def __init__(self, timeout=10, follow_redirects=True):
        self.timeout = timeout
        self.follow_redirects = follow_redirects

    def check_url(self, url, verify_ssl=True):
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        result = {'url': url, 'status': None, 'headers': {}, 'missing_headers': [], 'vulnerabilities': [], 'score': 0}

        try:
            response = requests.get(url, timeout=self.timeout, verify=verify_ssl, allow_redirects=self.follow_redirects)
            result['status'] = response.status_code
            result['headers'] = dict(response.headers)

            for header, info in self.SECURITY_HEADERS.items():
                if header not in response.headers:
                    result['missing_headers'].append(header)
                    result['vulnerabilities'].append({'header': header, 'severity': info['severity'], 'description': info['description']})
                else:
                    result['score'] += 10

        except requests.exceptions.SSLError as e:
            result['status'] = 'SSL_ERROR'
            result['error'] = str(e)
        except requests.exceptions.ConnectionError as e:
            result['status'] = 'CONNECTION_ERROR'
            result['error'] = str(e)
        except requests.exceptions.Timeout as e:
            result['status'] = 'TIMEOUT'
            result['error'] = str(e)
        except Exception as e:
            result['status'] = 'ERROR'
            result['error'] = str(e)

        return result

    def check_multiple_urls(self, urls, verify_ssl=True, max_workers=5):
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_url = {executor.submit(self.check_url, url, verify_ssl): url for url in urls}
            for future in concurrent.futures.as_completed(future_to_url):
                results.append(future.result())
        return results

    def print_results(self, result):
        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}SECURITY HEADERS ANALYSIS{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{result['url']}{Colors.ENDC}")

        if result['status'] in ['SSL_ERROR', 'CONNECTION_ERROR', 'TIMEOUT', 'ERROR']:
            print(f"\n{Colors.FAIL}[ERROR] {result['status']}: {result.get('error', 'Unknown')}{Colors.ENDC}")
            return

        print(f"\n{Colors.BOLD}[STATUS]{Colors.ENDC}")
        status_color = Colors.OKGREEN if result['status'] == 200 else Colors.WARNING
        print(f"{Colors.GRAY}└─{Colors.ENDC} HTTP {status_color}{result['status']}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[SECURITY SCORE]{Colors.ENDC}")
        score = result['score']
        score_color = Colors.OKGREEN if score >= 80 else Colors.WARNING if score >= 50 else Colors.FAIL
        print(f"{Colors.GRAY}└─{Colors.ENDC} {score_color}{score}/100{Colors.ENDC}")

        if result['missing_headers']:
            print(f"\n{Colors.BOLD}{Colors.FAIL}[MISSING HEADERS]{Colors.ENDC}")
            for vuln in result['vulnerabilities']:
                severity_color = {
                    'HIGH': Colors.FAIL,
                    'MEDIUM': Colors.WARNING,
                    'LOW': Colors.OKBLUE
                }.get(vuln['severity'], Colors.ENDC)
                print(f"{Colors.GRAY}├─{Colors.ENDC} {severity_color}{vuln['header']}{Colors.ENDC} ({vuln['severity']})")
                print(f"{Colors.GRAY}│  └─{Colors.ENDC} {Colors.GRAY}{vuln['description']}{Colors.ENDC}")

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")

    def print_summary(self, results):
        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}SCAN SUMMARY{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"\n{Colors.GRAY}├─{Colors.ENDC} Total Targets: {len(results)}")
        successful = sum(1 for r in results if r['status'] == 200)
        print(f"{Colors.GRAY}├─{Colors.ENDC} Successful: {Colors.OKGREEN}{successful}{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} Failed: {Colors.FAIL}{len(results) - successful}{Colors.ENDC}")
        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")

# ============================================================================
# SSL/TLS SCANNER
# ============================================================================

class SSLTLSScanner:
    def __init__(self, timeout=5):
        self.timeout = timeout

    def check_ssl_config(self, hostname, port=443):
        findings = []

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}SSL/TLS CONFIGURATION ANALYSIS{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{hostname}:{port}{Colors.ENDC}")

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    protocol = ssock.version()
                    cipher = ssock.cipher()

                    print(f"\n{Colors.BOLD}[PROTOCOL]{Colors.ENDC}")
                    if protocol in ['TLSv1.3', 'TLSv1.2']:
                        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.OKGREEN}{protocol}{Colors.ENDC}")
                    else:
                        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.FAIL}{protocol} (WEAK){Colors.ENDC}")
                        findings.append({'type': 'Weak TLS Version', 'severity': 'HIGH', 'details': protocol})

                    print(f"\n{Colors.BOLD}[CIPHER SUITE]{Colors.ENDC}")
                    print(f"{Colors.GRAY}├─{Colors.ENDC} Name: {Colors.LIGHTCYAN}{cipher[0]}{Colors.ENDC}")
                    print(f"{Colors.GRAY}├─{Colors.ENDC} Protocol: {Colors.LIGHTCYAN}{cipher[1]}{Colors.ENDC}")
                    print(f"{Colors.GRAY}└─{Colors.ENDC} Bits: {Colors.LIGHTCYAN}{cipher[2]}{Colors.ENDC}")

        except socket.timeout:
            print(f"\n{Colors.FAIL}[ERROR] Connection timeout{Colors.ENDC}")
        except ssl.SSLError as e:
            print(f"\n{Colors.FAIL}[ERROR] SSL Error: {e}{Colors.ENDC}")
        except Exception as e:
            print(f"\n{Colors.FAIL}[ERROR] {e}{Colors.ENDC}")

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
        return findings

# ============================================================================
# SUBDOMAIN ENUMERATOR
# ============================================================================

class SubdomainEnumerator:
    COMMON_SUBDOMAINS = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
        'admin', 'api', 'dev', 'staging', 'test', 'beta', 'portal', 'vpn', 'remote',
        'secure', 'cdn', 'static', 'assets', 'img', 'images', 'media', 'video',
        'blog', 'shop', 'store', 'support', 'help', 'docs', 'wiki', 'forum',
        'app', 'mobile', 'm', 'dashboard', 'panel', 'cpanel', 'whm', 'plesk'
    ]

    def __init__(self, timeout=2):
        self.timeout = timeout

    def enumerate_subdomains(self, domain):
        found = []

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}SUBDOMAIN ENUMERATION{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET DOMAIN]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{domain}{Colors.ENDC}")

        if not HAS_DNS:
            print(f"\n{Colors.FAIL}[ERROR] dnspython not installed{Colors.ENDC}")
            return found

        print(f"\n{Colors.BOLD}[SCANNING]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} Testing {len(self.COMMON_SUBDOMAINS)} common subdomains...\n")

        for subdomain in self.COMMON_SUBDOMAINS:
            fqdn = f"{subdomain}.{domain}"
            try:
                answers = dns.resolver.resolve(fqdn, 'A')
                ips = [str(rdata) for rdata in answers]
                found.append({'subdomain': fqdn, 'ips': ips})
                print(f"{Colors.OKGREEN}[+]{Colors.ENDC} {fqdn} -> {', '.join(ips)}")
            except:
                pass

        print(f"\n{Colors.BOLD}[RESULTS]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} Found {Colors.OKGREEN}{len(found)}{Colors.ENDC} subdomains")
        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
        return found

# ============================================================================
# COMMON FILES SCANNER
# ============================================================================

class CommonFilesScanner:
    SENSITIVE_PATHS = [
        '/.git/HEAD', '/.git/config', '/.svn/entries', '/.env', '/.env.local',
        '/config.php', '/wp-config.php', '/configuration.php', '/config.yml',
        '/backup.sql', '/database.sql', '/dump.sql', '/db.sql',
        '/phpinfo.php', '/info.php', '/test.php', '/admin.php',
        '/robots.txt', '/sitemap.xml', '/crossdomain.xml', '/clientaccesspolicy.xml',
        '/.htaccess', '/.htpasswd', '/web.config', '/server-status',
        '/admin/', '/administrator/', '/phpmyadmin/', '/pma/',
        '/wp-admin/', '/wp-login.php', '/wp-includes/',
        '/.well-known/security.txt', '/security.txt',
        '/api/', '/api/v1/', '/swagger.json', '/openapi.json'
    ]

    def __init__(self, timeout=5):
        self.timeout = timeout

    def scan_url(self, url):
        findings = []
        base_url = url.rstrip('/')

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}COMMON FILES & DIRECTORIES SCANNER{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{base_url}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[SCANNING]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} Testing {len(self.SENSITIVE_PATHS)} paths...\n")

        for path in self.SENSITIVE_PATHS:
            test_url = f"{base_url}{path}"
            try:
                response = requests.get(test_url, timeout=self.timeout, verify=False, allow_redirects=False)
                if response.status_code == 200:
                    severity = 'HIGH' if any(x in path for x in ['.git', '.env', '.sql', 'config']) else 'MEDIUM'
                    findings.append({'path': path, 'url': test_url, 'status': response.status_code, 'severity': severity, 'size': len(response.content)})
                    severity_color = Colors.FAIL if severity == 'HIGH' else Colors.WARNING
                    print(f"{severity_color}[{severity}]{Colors.ENDC} {path} -> {response.status_code} ({len(response.content)} bytes)")
                elif response.status_code == 403:
                    print(f"{Colors.OKBLUE}[FORBIDDEN]{Colors.ENDC} {path}")
            except:
                pass

        print(f"\n{Colors.BOLD}[RESULTS]{Colors.ENDC}")
        if findings:
            print(f"{Colors.GRAY}└─{Colors.ENDC} Found {Colors.FAIL}{len(findings)}{Colors.ENDC} accessible sensitive paths")
        else:
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.OKGREEN}No sensitive files exposed{Colors.ENDC}")

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
        return findings

# ============================================================================
# HTTP METHODS & CORS CHECKER
# ============================================================================

class HTTPMethodsCORSChecker:
    HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD', 'TRACE', 'CONNECT']

    def __init__(self, timeout=5):
        self.timeout = timeout

    def check_http_methods(self, url):
        findings = []

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}HTTP METHODS & CORS ANALYZER{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{url}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[HTTP METHODS]{Colors.ENDC}")
        dangerous_methods = []

        for method in self.HTTP_METHODS:
            try:
                response = requests.request(method, url, timeout=self.timeout, verify=False, allow_redirects=False)
                if response.status_code not in [405, 501]:
                    if method in ['TRACE', 'PUT', 'DELETE', 'CONNECT']:
                        dangerous_methods.append(method)
                        print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}{method}: {response.status_code} (DANGEROUS){Colors.ENDC}")
                    else:
                        print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.OKGREEN}{method}: {response.status_code}{Colors.ENDC}")
            except:
                pass

        if dangerous_methods:
            findings.append({'type': 'Dangerous HTTP Methods', 'methods': dangerous_methods, 'severity': 'HIGH'})

        print(f"\n{Colors.BOLD}[CORS CONFIGURATION]{Colors.ENDC}")
        try:
            response = requests.options(url, headers={'Origin': 'https://evil.com'}, timeout=self.timeout, verify=False)
            acao = response.headers.get('Access-Control-Allow-Origin', '')
            acac = response.headers.get('Access-Control-Allow-Credentials', '')

            if acao == '*':
                print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}ACAO: * (Wildcard - INSECURE){Colors.ENDC}")
                findings.append({'type': 'CORS Wildcard', 'severity': 'HIGH'})
            elif acao == 'https://evil.com':
                print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}ACAO reflects origin (VULNERABLE){Colors.ENDC}")
                findings.append({'type': 'CORS Origin Reflection', 'severity': 'HIGH'})
            elif acao:
                print(f"{Colors.GRAY}├─{Colors.ENDC} ACAO: {Colors.LIGHTCYAN}{acao}{Colors.ENDC}")

            if acac.lower() == 'true':
                print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.WARNING}ACAC: true (Credentials allowed){Colors.ENDC}")
        except Exception as e:
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.WARNING}Could not check CORS: {e}{Colors.ENDC}")

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
        return findings

# ============================================================================
# COOKIE SECURITY ANALYZER
# ============================================================================

class CookieSecurityAnalyzer:
    def __init__(self, timeout=5):
        self.timeout = timeout

    def analyze_cookies(self, url):
        findings = []

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}COOKIE SECURITY ANALYZER{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{url}{Colors.ENDC}")

        try:
            session = requests.Session()
            response = session.get(url, timeout=self.timeout, verify=False)
            cookies = session.cookies

            if not cookies:
                print(f"\n{Colors.GRAY}└─{Colors.ENDC} {Colors.WARNING}No cookies set{Colors.ENDC}")
                print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
                return findings

            print(f"\n{Colors.BOLD}[COOKIES FOUND: {len(cookies)}]{Colors.ENDC}\n")

            for cookie in cookies:
                issues = []

                if not cookie.secure:
                    issues.append('Missing Secure flag')

                has_httponly = False
                if hasattr(cookie, '_rest') and 'HttpOnly' in str(cookie._rest):
                    has_httponly = True
                if not has_httponly:
                    issues.append('Missing HttpOnly flag')

                has_samesite = False
                if hasattr(cookie, '_rest') and 'SameSite' in str(cookie._rest):
                    has_samesite = True
                if not has_samesite:
                    issues.append('Missing SameSite attribute')

                if cookie.domain and cookie.domain.startswith('.'):
                    issues.append('Overly broad domain scope')

                if 'Secure' in str(issues):
                    severity = 'HIGH'
                elif 'HttpOnly' in str(issues):
                    severity = 'MEDIUM'
                else:
                    severity = 'LOW'

                print(f"{Colors.BOLD}Cookie: {cookie.name}{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} Value: {Colors.LIGHTCYAN}{cookie.value[:50]}{'...' if len(cookie.value) > 50 else ''}{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} Domain: {Colors.LIGHTCYAN}{cookie.domain or 'Not set'}{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} Path: {Colors.LIGHTCYAN}{cookie.path}{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} Secure: {Colors.OKGREEN if cookie.secure else Colors.FAIL}{cookie.secure}{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} HttpOnly: {Colors.OKGREEN if has_httponly else Colors.FAIL}{has_httponly}{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} SameSite: {Colors.OKGREEN if has_samesite else Colors.FAIL}{has_samesite}{Colors.ENDC}")

                if issues:
                    severity_color = {'HIGH': Colors.FAIL, 'MEDIUM': Colors.WARNING, 'LOW': Colors.OKBLUE}.get(severity, Colors.ENDC)
                    print(f"{Colors.GRAY}└─{Colors.ENDC} {severity_color}Issues: {', '.join(issues)}{Colors.ENDC}")
                    findings.append({'cookie_name': cookie.name, 'issues': issues, 'severity': severity})
                else:
                    print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.OKGREEN}No security issues{Colors.ENDC}")
                print()

            if findings:
                print(f"{Colors.BOLD}{Colors.FAIL}[SECURITY ISSUES SUMMARY]{Colors.ENDC}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} Total Cookies: {len(cookies)}")
                print(f"{Colors.GRAY}├─{Colors.ENDC} Cookies with Issues: {Colors.FAIL}{len(findings)}{Colors.ENDC}")
                print(f"{Colors.GRAY}└─{Colors.ENDC} Recommendation: Implement Secure, HttpOnly, and SameSite attributes")
            else:
                print(f"{Colors.OKGREEN}[✓] All cookies have proper security attributes{Colors.ENDC}")

        except Exception as e:
            print(f"\n{Colors.FAIL}[!] Error analyzing cookies: {e}{Colors.ENDC}")

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
        return findings

# ============================================================================
# ROBOTS.TXT & SITEMAP ANALYZER
# ============================================================================

class RobotsSitemapAnalyzer:
    def __init__(self, timeout=5):
        self.timeout = timeout

    def analyze(self, url):
        findings = []
        base_url = url.rstrip('/')

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}ROBOTS.TXT & SITEMAP ANALYZER{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[TARGET URL]{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{base_url}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[ROBOTS.TXT ANALYSIS]{Colors.ENDC}")
        robots_url = f"{base_url}/robots.txt"

        try:
            response = requests.get(robots_url, timeout=self.timeout, verify=False)
            if response.status_code == 200:
                print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.OKGREEN}robots.txt found{Colors.ENDC}")
                disallowed = []
                for line in response.text.split('\n'):
                    line = line.strip()
                    if line.startswith('Disallow:'):
                        path = line.split(':', 1)[1].strip()
                        if path and path != '/':
                            disallowed.append(path)
                    elif line.startswith('Sitemap:'):
                        sitemap = line.split(':', 1)[1].strip()
                        print(f"{Colors.GRAY}├─{Colors.ENDC} Sitemap reference: {Colors.LIGHTCYAN}{sitemap}{Colors.ENDC}")

                if disallowed:
                    print(f"{Colors.GRAY}├─{Colors.ENDC} Found {len(disallowed)} disallowed paths")
                    print(f"{Colors.GRAY}├─{Colors.ENDC} Testing accessibility...\n")

                    sensitive_keywords = ['admin', 'backup', 'config', 'private', 'secret', 'internal', 'test', 'dev', 'staging', '.git', 'sql']
                    for path in disallowed[:20]:
                        test_url = f"{base_url}{path}"
                        is_sensitive = any(keyword in path.lower() for keyword in sensitive_keywords)
                        try:
                            r = requests.get(test_url, timeout=self.timeout, verify=False, allow_redirects=False)
                            if r.status_code == 200:
                                severity = 'HIGH' if is_sensitive else 'MEDIUM'
                                findings.append({'type': 'Disallowed Path Accessible', 'path': path, 'url': test_url, 'severity': severity, 'status_code': 200})
                                severity_color = Colors.FAIL if severity == 'HIGH' else Colors.WARNING
                                print(f"{Colors.GRAY}  ├─{Colors.ENDC} {severity_color}✗ ACCESSIBLE:{Colors.ENDC} {path} ({severity})")
                            elif r.status_code == 403:
                                print(f"{Colors.GRAY}  ├─{Colors.ENDC} {Colors.OKBLUE}○ FORBIDDEN:{Colors.ENDC} {path}")
                        except:
                            pass
                    if len(disallowed) > 20:
                        print(f"{Colors.GRAY}  └─{Colors.ENDC} {Colors.GRAY}... and {len(disallowed) - 20} more paths{Colors.ENDC}")
                else:
                    print(f"{Colors.GRAY}└─{Colors.ENDC} No disallowed paths found")
            else:
                print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.WARNING}robots.txt not found (404){Colors.ENDC}")
        except Exception as e:
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.FAIL}Error accessing robots.txt: {e}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}[SITEMAP.XML ANALYSIS]{Colors.ENDC}")
        sitemap_url = f"{base_url}/sitemap.xml"

        try:
            response = requests.get(sitemap_url, timeout=self.timeout, verify=False)
            if response.status_code == 200:
                print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.OKGREEN}sitemap.xml found{Colors.ENDC}")
                urls = re.findall(r'<loc>(.*?)</loc>', response.text)
                if urls:
                    print(f"{Colors.GRAY}├─{Colors.ENDC} Found {len(urls)} URLs in sitemap")
                    sensitive_keywords = ['admin', 'backup', 'config', 'private', 'api', 'internal', 'test', 'dev', 'staging']
                    interesting = [u for u in urls if any(keyword in u.lower() for keyword in sensitive_keywords)]
                    if interesting:
                        print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.WARNING}Found {len(interesting)} potentially sensitive URLs:{Colors.ENDC}")
                        for u in interesting[:10]:
                            print(f"{Colors.GRAY}│  ├─{Colors.ENDC} {Colors.LIGHTYELLOW}{u}{Colors.ENDC}")
                            findings.append({'type': 'Sensitive URL in Sitemap', 'url': u, 'severity': 'MEDIUM'})
                        if len(interesting) > 10:
                            print(f"{Colors.GRAY}│  └─{Colors.ENDC} ... and {len(interesting) - 10} more")
                    else:
                        print(f"{Colors.GRAY}└─{Colors.ENDC} No obviously sensitive URLs detected")
                else:
                    print(f"{Colors.GRAY}└─{Colors.ENDC} No URLs found in sitemap")
            else:
                print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.WARNING}sitemap.xml not found (404){Colors.ENDC}")
        except Exception as e:
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.FAIL}Error accessing sitemap.xml: {e}{Colors.ENDC}")

        if findings:
            print(f"\n{Colors.BOLD}{Colors.FAIL}[FINDINGS SUMMARY]{Colors.ENDC}")
            print(f"{Colors.GRAY}├─{Colors.ENDC} Total Issues: {Colors.FAIL}{len(findings)}{Colors.ENDC}")
            high_count = sum(1 for f in findings if f['severity'] == 'HIGH')
            medium_count = sum(1 for f in findings if f['severity'] == 'MEDIUM')
            if high_count > 0:
                print(f"{Colors.GRAY}├─{Colors.ENDC} High Severity: {Colors.FAIL}{high_count}{Colors.ENDC}")
            if medium_count > 0:
                print(f"{Colors.GRAY}└─{Colors.ENDC} Medium Severity: {Colors.WARNING}{medium_count}{Colors.ENDC}")
        else:
            print(f"\n{Colors.OKGREEN}[✓] No security issues detected in robots.txt or sitemap{Colors.ENDC}")

        print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
        return findings

# ============================================================================
# FULL WEB APPLICATION SCANNER
# ============================================================================

def run_full_web_scan(url):
    print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
    print(f"{Colors.BOLD}{Colors.PURPLE}COMPREHENSIVE WEB APPLICATION SCAN{Colors.ENDC}")
    print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

    print(f"\n{Colors.BOLD}[SCAN CONFIGURATION]{Colors.ENDC}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Target: {Colors.LIGHTCYAN}{url}{Colors.ENDC}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Start Time: {Colors.GRAY}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.ENDC}")
    print(f"{Colors.GRAY}└─{Colors.ENDC} Tests: Security Headers, SSL/TLS, Common Files, HTTP Methods, CORS, Cookies, Robots.txt")

    all_findings = []

    print(f"\n{Colors.BOLD}{Colors.ORANGE}[1/7] Running Security Headers Check...{Colors.ENDC}")
    headers_checker = SecurityHeadersChecker()
    headers_result = headers_checker.check_url(url)
    if 'vulnerabilities' in headers_result:
        all_findings.extend(headers_result['vulnerabilities'])

    if url.startswith('https://'):
        print(f"\n{Colors.BOLD}{Colors.ORANGE}[2/7] Running SSL/TLS Configuration Check...{Colors.ENDC}")
        hostname = urlparse(url).netloc
        ssl_scanner = SSLTLSScanner()
        ssl_findings = ssl_scanner.check_ssl_config(hostname)
        all_findings.extend(ssl_findings)
    else:
        print(f"\n{Colors.BOLD}{Colors.ORANGE}[2/7] Skipping SSL/TLS Check (HTTP target){Colors.ENDC}")

    print(f"\n{Colors.BOLD}{Colors.ORANGE}[3/7] Running Common Files Scanner...{Colors.ENDC}")
    files_scanner = CommonFilesScanner()
    files_findings = files_scanner.scan_url(url)
    all_findings.extend(files_findings)

    print(f"\n{Colors.BOLD}{Colors.ORANGE}[4/7] Running HTTP Methods & CORS Check...{Colors.ENDC}")
    http_checker = HTTPMethodsCORSChecker()
    http_findings = http_checker.check_http_methods(url)
    all_findings.extend(http_findings)

    print(f"\n{Colors.BOLD}{Colors.ORANGE}[5/7] Running Cookie Security Analysis...{Colors.ENDC}")
    cookie_analyzer = CookieSecurityAnalyzer()
    cookie_findings = cookie_analyzer.analyze_cookies(url)
    all_findings.extend(cookie_findings)

    print(f"\n{Colors.BOLD}{Colors.ORANGE}[6/7] Running Robots.txt & Sitemap Analysis...{Colors.ENDC}")
    robots_analyzer = RobotsSitemapAnalyzer()
    robots_findings = robots_analyzer.analyze(url)
    all_findings.extend(robots_findings)

    print(f"\n{Colors.BOLD}{Colors.ORANGE}[7/7] Running Subdomain Enumeration...{Colors.ENDC}")
    domain = urlparse(url).netloc
    subdomain_enum = SubdomainEnumerator()
    subdomains = subdomain_enum.enumerate_subdomains(domain)

    print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
    print(f"{Colors.BOLD}{Colors.PURPLE}COMPREHENSIVE SCAN SUMMARY{Colors.ENDC}")
    print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

    print(f"\n{Colors.BOLD}[SCAN STATISTICS]{Colors.ENDC}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Target: {url}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Tests Completed: 7")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Total Findings: {Colors.FAIL if all_findings else Colors.OKGREEN}{len(all_findings)}{Colors.ENDC}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Subdomains Discovered: {len(subdomains)}")
    print(f"{Colors.GRAY}└─{Colors.ENDC} Scan Duration: {Colors.GRAY}Complete{Colors.ENDC}")

    if all_findings:
        critical_count = sum(1 for f in all_findings if f.get('severity') == 'CRITICAL')
        high_count = sum(1 for f in all_findings if f.get('severity') == 'HIGH')
        medium_count = sum(1 for f in all_findings if f.get('severity') == 'MEDIUM')
        low_count = sum(1 for f in all_findings if f.get('severity') == 'LOW')

        print(f"\n{Colors.BOLD}[SEVERITY BREAKDOWN]{Colors.ENDC}")
        if critical_count > 0:
            print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}CRITICAL: {critical_count}{Colors.ENDC}")
        if high_count > 0:
            print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}HIGH: {high_count}{Colors.ENDC}")
        if medium_count > 0:
            print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.WARNING}MEDIUM: {medium_count}{Colors.ENDC}")
        if low_count > 0:
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.OKBLUE}LOW: {low_count}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}{Colors.FAIL}[RECOMMENDATION]{Colors.ENDC}")
        print(f"{Colors.GRAY}Review all findings and prioritize remediation based on severity.{Colors.ENDC}")
    else:
        print(f"\n{Colors.OKGREEN}[✓] No significant security issues detected{Colors.ENDC}")

    print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")

# ============================================================================
# DNS RECONNAISSANCE MODULE
# ============================================================================

def domain_to_ascii(domain: str) -> str:
    domain = domain.rstrip(".")
    if HAS_IDNA:
        try:
            return idna.encode(domain).decode("ascii")
        except:
            pass
    return domain

def validate_domain(d: str) -> bool:
    pattern = r"^[A-Za-z0-9._-]+\.[A-Za-z0-9-]{2,}$"
    if not d or d.startswith(".") or d.endswith(".") or d.endswith("-"):
        print(f"❌ {Colors.FAIL}Invalid domain:{Colors.ENDC} {d}")
        return False
    if not re.match(pattern, d):
        print(f"❌ {Colors.FAIL}Invalid domain:{Colors.ENDC} {d}")
        return False
    return True

def dns_query(rdtype, domain):
    if not HAS_DNS or not domain or not rdtype:
        return []
    final_data = []
    for r in RESOLVERS:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [r]
        resolver.timeout = DNS_TIME
        resolver.lifetime = DNS_TIME * DNS_TRIES
        try:
            ans = resolver.resolve(domain, rdtype)
            out = [str(rr) for rr in ans]
            if out:
                final_data = out
                break
        except Exception as e:
            logging.error("DNS query error: %s", e)
    return final_data

def get_registrar(domain: str):
    print(f"\n{Colors.BOLD}[REGISTRAR INTELLIGENCE]{Colors.ENDC}")
    print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.GRAY}Feature available in full version{Colors.ENDC}")

def get_spf_record(domain: str):
    print(f"\n{Colors.BOLD}[SPF - SENDER POLICY FRAMEWORK]{Colors.ENDC}")
    all_txt = dns_query("TXT", domain)
    if not all_txt:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ❌ {Colors.FAIL}CRITICAL: No TXT records found{Colors.ENDC}")
        STATS["issues"].setdefault("No SPF", []).append(domain)
        STATS["critical"] += 1
        return

    valid_spf_lines = [txtline for txtline in all_txt if "v=spf1" in txtline.lower()]

    if len(valid_spf_lines) == 0:
        print(f"{Colors.GRAY}└─{Colors.ENDC} ❌ {Colors.FAIL}CRITICAL: No SPF record found{Colors.ENDC}")
        STATS["issues"].setdefault("No SPF", []).append(domain)
        STATS["critical"] += 1
    elif len(valid_spf_lines) == 1:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ✅ {Colors.OKGREEN}Valid SPF record found{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{valid_spf_lines[0]}{Colors.ENDC}")
    else:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ⚠️ {Colors.WARNING}HIGH: Multiple SPF records detected{Colors.ENDC}")
        STATS["issues"].setdefault("Multiple SPF", []).append(domain)
        STATS["high"] += 1

def get_dmarc_record(domain: str):
    print(f"\n{Colors.BOLD}[DMARC - DOMAIN-BASED MESSAGE AUTHENTICATION]{Colors.ENDC}")
    recs = dns_query("TXT", f"_dmarc.{domain}")
    if not recs:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ❌ {Colors.FAIL}CRITICAL: No DMARC record found{Colors.ENDC}")
        STATS["issues"].setdefault("No DMARC", []).append(domain)
        STATS["critical"] += 1
        return

    valid_dmarc_lines = [line for line in recs if "v=dmarc1" in line.lower()]

    if len(valid_dmarc_lines) == 0:
        print(f"{Colors.GRAY}└─{Colors.ENDC} ❌ {Colors.FAIL}CRITICAL: No valid DMARC record{Colors.ENDC}")
        STATS["issues"].setdefault("No DMARC", []).append(domain)
        STATS["critical"] += 1
    elif len(valid_dmarc_lines) > 1:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ⚠️ {Colors.WARNING}HIGH: Multiple DMARC records{Colors.ENDC}")
        STATS["issues"].setdefault("Multiple DMARC", []).append(domain)
        STATS["high"] += 1
    else:
        line = valid_dmarc_lines[0]
        if "p=none" in line.lower():
            print(f"{Colors.GRAY}├─{Colors.ENDC} ⚠️ {Colors.WARNING}MEDIUM: DMARC policy set to 'none'{Colors.ENDC}")
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{line}{Colors.ENDC}")
            STATS["issues"].setdefault("DMARC p=none", []).append(domain)
            STATS["medium"] += 1
        elif "p=reject" in line.lower():
            print(f"{Colors.GRAY}├─{Colors.ENDC} ✅ {Colors.OKGREEN}DMARC p=reject - Optimal security{Colors.ENDC}")
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{line}{Colors.ENDC}")
        else:
            print(f"{Colors.GRAY}├─{Colors.ENDC} ✅ DMARC record found")
            print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.LIGHTCYAN}{line}{Colors.ENDC}")

def get_mx_records(domain: str):
    print(f"\n{Colors.BOLD}[MX - MAIL EXCHANGE RECORDS]{Colors.ENDC}")
    mx_out = dns_query("MX", domain)
    if not mx_out:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ❌ {Colors.FAIL}CRITICAL: No MX records found{Colors.ENDC}")
        STATS["issues"].setdefault("No MX", []).append(domain)
        STATS["critical"] += 1
        return

    print(f"{Colors.GRAY}├─{Colors.ENDC} ✅ {Colors.OKGREEN}Mail servers found: {len(mx_out)}{Colors.ENDC}")
    for line in mx_out:
        print(f"{Colors.GRAY}│  {Colors.ENDC} {Colors.LIGHTCYAN}{line}{Colors.ENDC}")
    print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.GRAY}MX enumeration complete{Colors.ENDC}")

def get_ns_records(domain: str):
    print(f"\n{Colors.BOLD}[NS - NAMESERVER RECORDS]{Colors.ENDC}")
    recs = dns_query("NS", domain)
    if recs:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ✅ {Colors.OKGREEN}Nameservers found: {len(recs)}{Colors.ENDC}")
        for rr in recs:
            print(f"{Colors.GRAY}│  {Colors.ENDC} {Colors.LIGHTCYAN}{rr}{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.GRAY}NS enumeration complete{Colors.ENDC}")
    else:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ❌ {Colors.FAIL}CRITICAL: No NS records found{Colors.ENDC}")
        STATS["issues"].setdefault("No NS", []).append(domain)
        STATS["critical"] += 1

def get_a_record(domain: str):
    print(f"\n{Colors.BOLD}[A - IPv4 ADDRESS RECORDS]{Colors.ENDC}")
    a = dns_query("A", domain)
    if not a:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ❌ {Colors.FAIL}HIGH: No A record found{Colors.ENDC}")
        STATS["issues"].setdefault("No A Record", []).append(domain)
        STATS["high"] += 1
    else:
        print(f"{Colors.GRAY}├─{Colors.ENDC} ✅ {Colors.OKGREEN}IPv4 addresses found: {len(a)}{Colors.ENDC}")
        for rr in a:
            print(f"{Colors.GRAY}│  {Colors.ENDC} {Colors.LIGHTCYAN}{rr}{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} {Colors.GRAY}A record enumeration complete{Colors.ENDC}")

def run_dns_checks(domain: str):
    ascii_domain = domain_to_ascii(domain)
    if not validate_domain(ascii_domain):
        STATS["failed"] += 1
        return

    STATS["total"] += 1

    print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
    print(f"{Colors.BOLD}{Colors.PURPLE}TARGET: {Colors.WHITE}{ascii_domain}{Colors.ENDC}")
    print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

    try:
        get_registrar(ascii_domain)
        get_ns_records(ascii_domain)
        get_mx_records(ascii_domain)
        get_dmarc_record(ascii_domain)
        get_spf_record(ascii_domain)
        get_a_record(ascii_domain)

        STATS["success"] += 1
        print(f"\n{Colors.OKGREEN}✅ Reconnaissance complete for {ascii_domain}{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")
    except Exception as e:
        STATS["failed"] += 1
        print(f"\n{Colors.FAIL}❌ Scan failed for {ascii_domain}: {e}{Colors.ENDC}")
        print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")

def print_dns_summary():
    print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
    print(f"{Colors.BOLD}RECONNAISSANCE SUMMARY{Colors.ENDC}")
    print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}")

    print(f"\n{Colors.BOLD}[SCAN STATISTICS]{Colors.ENDC}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Total targets scanned: {Colors.BOLD}{STATS['total']}{Colors.ENDC}")
    print(f"{Colors.GRAY}├─{Colors.ENDC} Successful: {Colors.OKGREEN}{STATS['success']}{Colors.ENDC}")
    print(f"{Colors.GRAY}└─{Colors.ENDC} Failed: {Colors.FAIL}{STATS['failed']}{Colors.ENDC}")

    total_issues = STATS["critical"] + STATS["high"] + STATS["medium"] + STATS["low"]
    if total_issues > 0:
        print(f"\n{Colors.BOLD}[RISK ASSESSMENT]{Colors.ENDC}")
        if STATS["critical"] > 0:
            print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}CRITICAL: {STATS['critical']}{Colors.ENDC}")
        if STATS["high"] > 0:
            print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.FAIL}HIGH: {STATS['high']}{Colors.ENDC}")
        if STATS["medium"] > 0:
            print(f"{Colors.GRAY}├─{Colors.ENDC} {Colors.WARNING}MEDIUM: {STATS['medium']}{Colors.ENDC}")
        print(f"{Colors.GRAY}└─{Colors.ENDC} Total issues: {Colors.BOLD}{total_issues}{Colors.ENDC}")

    if STATS["issues"]:
        print(f"\n{Colors.BOLD}{Colors.FAIL}[VULNERABILITIES IDENTIFIED]{Colors.ENDC}")
        for issue_type, domains in sorted(STATS["issues"].items()):
            severity = Colors.FAIL if "No " in issue_type else Colors.WARNING
            print(f"\n{severity}{issue_type}:{Colors.ENDC} ({len(domains)} affected)")
            for d in domains[:10]:
                print(f"{Colors.GRAY}  ├─{Colors.ENDC} {d}")
            if len(domains) > 10:
                print(f"{Colors.GRAY}  └─{Colors.ENDC} ... and {len(domains)-10} more")

    print(f"\n{Colors.PURPLE}{'═'*80}{Colors.ENDC}")
    print(f"{Colors.GRAY}[*] Scan completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.ENDC}")
    print(f"{Colors.PURPLE}{'═'*80}{Colors.ENDC}\n")

# ============================================================================
# TOOL LAUNCHERS
# ============================================================================

def run_headers_tool(args):
    checker = SecurityHeadersChecker(
        timeout=args.timeout if hasattr(args, 'timeout') else 10,
        follow_redirects=not (hasattr(args, 'no_redirect') and args.no_redirect)
    )

    urls = []
    if hasattr(args, 'url') and args.url:
        urls = [args.url]
    elif hasattr(args, 'file') and args.file:
        if not os.path.isfile(args.file):
            print(f"{Colors.FAIL}[!] File not found:{Colors.ENDC} {args.file}")
            return
        with open(args.file, "r") as f:
            urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        url = input(f"{Colors.BOLD}{Colors.PURPLE}Target URL > {Colors.ENDC}").strip()
        if url:
            urls = [url]

    if not urls:
        print(f"{Colors.FAIL}[!] No targets specified{Colors.ENDC}")
        return

    verify_ssl = not (hasattr(args, 'no_verify') and args.no_verify)
    threads = args.threads if hasattr(args, 'threads') else 5

    if len(urls) == 1:
        results = checker.check_url(urls[0], verify_ssl=verify_ssl)
        checker.print_results(results)
    else:
        results = checker.check_multiple_urls(urls, verify_ssl=verify_ssl, max_workers=threads)
        for result in results:
            checker.print_results(result)
        checker.print_summary(results)

def run_dns_tool(args):
    domains = []
    if hasattr(args, 'domain') and args.domain:
        domains = args.domain
    elif hasattr(args, 'file') and args.file:
        if not os.path.isfile(args.file):
            print(f"{Colors.FAIL}[!] File not found:{Colors.ENDC} {args.file}")
            return
        with open(args.file, "r") as f:
            domains = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        domain = input(f"{Colors.BOLD}{Colors.PURPLE}Target Domain > {Colors.ENDC}").strip()
        if domain:
            domains = [domain]

    if not domains:
        print(f"{Colors.FAIL}[!] No targets specified{Colors.ENDC}")
        return

    for dm in domains:
        run_dns_checks(dm)

    if len(domains) > 1:
        print_dns_summary()

def run_ssl_tool(args):
    scanner = SSLTLSScanner()
    hostname = args.hostname if hasattr(args, 'hostname') and args.hostname else input(f"{Colors.BOLD}{Colors.PURPLE}Target Hostname > {Colors.ENDC}").strip()
    if not hostname:
        print(f"{Colors.FAIL}[!] No hostname specified{Colors.ENDC}")
        return
    port = args.port if hasattr(args, 'port') else 443
    scanner.check_ssl_config(hostname, port)

def run_subdomain_tool(args):
    enumerator = SubdomainEnumerator()
    domain = args.domain[0] if hasattr(args, 'domain') and args.domain else input(f"{Colors.BOLD}{Colors.PURPLE}Target Domain > {Colors.ENDC}").strip()
    if not domain:
        print(f"{Colors.FAIL}[!] No domain specified{Colors.ENDC}")
        return
    enumerator.enumerate_subdomains(domain)

def run_common_files_tool(args):
    scanner = CommonFilesScanner()
    url = args.url if hasattr(args, 'url') and args.url else input(f"{Colors.BOLD}{Colors.PURPLE}Target URL > {Colors.ENDC}").strip()
    if not url:
        print(f"{Colors.FAIL}[!] No URL specified{Colors.ENDC}")
        return

import socket
import ftplib
from rich.console import Console

console = Console()

# ── Vulnerability definitions ────────────────────────────────────────────────
#
# Each rule maps an open port to a vulnerability finding.
# Extra checks (FTP anon, banner analysis) add more findings dynamically.

PORT_VULNS = {
    23:    ('Telnet Open',                   'CRITICAL', 'Telnet transmits credentials in plaintext. Replace with SSH immediately.'),
    2375:  ('Docker API Exposed (no TLS)',   'CRITICAL', 'Unauthenticated Docker daemon — full container/host compromise possible.'),
    4444:  ('Suspicious Port 4444 Open',     'CRITICAL', 'Port 4444 is commonly used by Metasploit and backdoors.'),
    27017: ('MongoDB Exposed',               'CRITICAL', 'MongoDB may have no authentication — database fully readable/writable.'),
    28017: ('MongoDB Web Interface Exposed', 'CRITICAL', 'MongoDB web admin exposed to the network.'),
    6379:  ('Redis Exposed',                 'CRITICAL', 'Redis has no authentication by default — arbitrary data read/write.'),
    9200:  ('Elasticsearch Exposed',         'CRITICAL', 'Elasticsearch may have no authentication — all data accessible.'),
    8888:  ('Jupyter Notebook Exposed',      'CRITICAL', 'Jupyter often runs without a password — remote code execution possible.'),
    5900:  ('VNC Exposed',                   'HIGH',     'VNC provides remote desktop access — check if password protected.'),
    3389:  ('RDP Exposed',                   'HIGH',     'RDP exposed to network — brute-force and BlueKeep risk.'),
    445:   ('SMB Open',                      'HIGH',     'SMB exposed — check for EternalBlue (MS17-010) and weak shares.'),
    139:   ('NetBIOS Open',                  'HIGH',     'NetBIOS exposes hostname, workgroup and share information.'),
    5985:  ('WinRM Open',                    'HIGH',     'Windows Remote Management exposed — lateral movement risk.'),
    7001:  ('WebLogic Exposed',              'HIGH',     'WebLogic has history of critical RCE vulnerabilities (CVE-2020-14882).'),
    6443:  ('Kubernetes API Exposed',        'HIGH',     'Kubernetes API server exposed — check authentication and RBAC.'),
    1433:  ('MSSQL Exposed',                 'HIGH',     'Microsoft SQL Server exposed to network — brute-force risk.'),
    1521:  ('Oracle DB Exposed',             'HIGH',     'Oracle database exposed to network — brute-force risk.'),
    3306:  ('MySQL Exposed',                 'MEDIUM',   'MySQL exposed to network — should be bound to localhost only.'),
    5432:  ('PostgreSQL Exposed',            'MEDIUM',   'PostgreSQL exposed to network — should be bound to localhost only.'),
    2049:  ('NFS Exposed',                   'MEDIUM',   'NFS may expose filesystem mounts without authentication.'),
    111:   ('RPCbind Open',                  'MEDIUM',   'RPCbind can reveal running RPC services and aid in enumeration.'),
    161:   ('SNMP Open',                     'MEDIUM',   'SNMP v1/v2 uses community strings (often "public") in plaintext.'),
    5000:  ('HTTP Service on Port 5000',     'MEDIUM',   'Development server (Flask/Docker registry) possibly exposed.'),
    3000:  ('HTTP Service on Port 3000',     'MEDIUM',   'Development server (Grafana/Node) possibly exposed.'),
    9090:  ('Prometheus Exposed',            'MEDIUM',   'Prometheus metrics endpoint may leak internal infrastructure data.'),
    9000:  ('HTTP Service on Port 9000',     'MEDIUM',   'SonarQube or development server possibly exposed.'),
    22:    ('SSH Open',                      'INFO',     'SSH is open — ensure key-based auth is enforced and root login is disabled.'),
    21:    ('FTP Open',                      'INFO',     'FTP transmits data in plaintext — consider SFTP/FTPS.'),
    80:    ('HTTP (no HTTPS)',               'INFO',     'Unencrypted HTTP service — check if HTTPS redirect is enforced.'),
    25:    ('SMTP Open',                     'INFO',     'SMTP open — verify relay restrictions to prevent spam abuse.'),
    631:   ('IPP Printer Service',           'INFO',     'Printer service exposed — may allow unauthorized printing or info leak.'),
}

BANNER_VULNS = [
    ('apache/2.2',    'Outdated Apache 2.2',     'HIGH',   'Apache 2.2 is end-of-life with multiple known CVEs.'),
    ('apache/2.4.4',  'Outdated Apache 2.4.4',   'HIGH',   'Apache 2.4.4 is vulnerable to CVE-2017-7679 and others.'),
    ('openssl/1.0',   'Outdated OpenSSL 1.0',    'HIGH',   'OpenSSL 1.0.x is end-of-life — Heartbleed era vulnerabilities.'),
    ('php/5.',        'Outdated PHP 5.x',         'HIGH',   'PHP 5 is end-of-life with many known vulnerabilities.'),
    ('php/7.0',       'Outdated PHP 7.0',         'MEDIUM', 'PHP 7.0 is end-of-life.'),
    ('php/7.1',       'Outdated PHP 7.1',         'MEDIUM', 'PHP 7.1 is end-of-life.'),
    ('iis/6.0',       'Outdated IIS 6.0',         'HIGH',   'IIS 6.0 (Windows 2003) is end-of-life with critical CVEs.'),
    ('iis/7.0',       'Outdated IIS 7.0',         'MEDIUM', 'IIS 7.0 is outdated.'),
    ('vsftpd 2.3.4',  'Backdoored vsFTPd 2.3.4', 'CRITICAL','vsFTPd 2.3.4 contains a known backdoor (CVE-2011-2523).'),
    ('openssh_7.2',   'Outdated OpenSSH 7.2',     'MEDIUM', 'OpenSSH 7.2 is vulnerable to CVE-2016-6210 (user enum).'),
    ('x-powered-by: php/5', 'PHP 5.x Detected',  'HIGH',   'PHP 5 is end-of-life — upgrade immediately.'),
    ('server: microsoft-iis/6', 'IIS 6.0',        'HIGH',   'IIS 6.0 is end-of-life with critical vulnerabilities.'),
]

HTTP_DEFAULT_PAGES = [
    ('Apache2 Ubuntu Default Page',  'Default Apache Page',       'LOW',  'Default web server page — no application deployed.'),
    ('Welcome to nginx',             'Default Nginx Page',         'LOW',  'Default web server page — no application deployed.'),
    ('IIS Windows Server',           'Default IIS Page',           'LOW',  'Default IIS page — may reveal server version.'),
    ('phpinfo()',                     'PHPInfo Page Exposed',       'HIGH', 'phpinfo() reveals full server configuration.'),
    ('php version',                  'PHP Version Disclosed',      'MEDIUM','Server discloses PHP version.'),
    ('test page for the apache',     'Apache Test Page',           'LOW',  'Apache test page is publicly accessible.'),
    ('directory listing',            'Directory Listing Enabled',  'MEDIUM','Web server directory listing is enabled.'),
    ('<title>index of /',            'Directory Listing Enabled',  'MEDIUM','Web server directory listing is enabled.'),
    ('drupal',                       'Drupal Detected',            'INFO', 'Drupal CMS detected — check for unpatched modules.'),
    ('wordpress',                    'WordPress Detected',          'INFO', 'WordPress detected — check for outdated plugins.'),
    ('joomla',                       'Joomla Detected',            'INFO', 'Joomla CMS detected.'),
]


def _check_ftp_anon(ip):
    """Try anonymous FTP login. Returns True if successful."""
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, 21, timeout=5)
        ftp.login('anonymous', 'anonymous@test.com')
        ftp.quit()
        return True
    except ftplib.error_perm:
        return False
    except Exception:
        return False


def _check_http_content(ip, port, banner):
    """Check HTTP banner/response for default pages or sensitive info."""
    findings = []
    content  = banner.lower()
    for signature, title, severity, description in HTTP_DEFAULT_PAGES:
        if signature.lower() in content:
            findings.append({
                'title':       title,
                'severity':    severity,
                'description': description,
                'detail':      f'Detected on port {port}',
            })
    return findings


def _check_banner_vulns(port, banner):
    """Detect outdated or vulnerable versions in service banners."""
    findings = []
    b = banner.lower()
    for signature, title, severity, description in BANNER_VULNS:
        if signature.lower() in b:
            findings.append({
                'title':       title,
                'severity':    severity,
                'description': description,
                'detail':      f'Banner: {banner[:100]}',
            })
            break
    return findings


class VulnChecker:
    def run(self, scan_results):
        """
        scan_results: {ip: {port: {service, banner}}}
        Returns:      {ip: [finding, ...]}
        """
        console.print('\n[bold cyan]=== MODULE 3: VULNERABILITY ASSESSMENT ===[/bold cyan]\n')

        all_findings = {}

        for ip, ports in scan_results.items():
            findings = []

            for port, info in ports.items():
                service = info.get('service', '')
                banner  = info.get('banner', '')

                # Port-based vulnerability
                if port in PORT_VULNS:
                    title, severity, description = PORT_VULNS[port]
                    findings.append({
                        'title':       title,
                        'severity':    severity,
                        'description': description,
                        'detail':      f'Port {port} ({service}) is open',
                    })

                # Banner-based vulnerabilities
                if banner:
                    findings.extend(_check_banner_vulns(port, banner))

                # HTTP content checks
                if port in (80, 8000, 8008, 8080, 3000, 5000, 9000, 9090, 8888):
                    findings.extend(_check_http_content(ip, port, banner))

            # FTP anonymous login check
            if 21 in ports:
                console.print(f'[*] Checking FTP anonymous login on {ip}...')
                if _check_ftp_anon(ip):
                    findings.append({
                        'title':       'FTP Anonymous Login Allowed',
                        'severity':    'HIGH',
                        'description': 'FTP server accepts anonymous logins — unauthenticated file access.',
                        'detail':      f'Anonymous login succeeded on {ip}:21',
                    })

            # Deduplicate findings by title
            seen   = set()
            unique = []
            for f in findings:
                if f['title'] not in seen:
                    seen.add(f['title'])
                    unique.append(f)

            # Sort by severity
            order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
            unique.sort(key=lambda x: order.get(x['severity'], 9))

            all_findings[ip] = unique
            self._print_host(ip, ports, unique)

        return all_findings

    def _print_host(self, ip, ports, findings):
        sev_color = {'CRITICAL': 'bold red', 'HIGH': 'red', 'MEDIUM': 'yellow', 'LOW': 'blue', 'INFO': 'dim'}

        if not findings:
            console.print(f'  [cyan]{ip}[/cyan] — [green]No vulnerabilities detected[/green]')
            return

        critical = sum(1 for f in findings if f['severity'] == 'CRITICAL')
        high     = sum(1 for f in findings if f['severity'] == 'HIGH')
        medium   = sum(1 for f in findings if f['severity'] == 'MEDIUM')

        summary_parts = []
        if critical: summary_parts.append(f'[bold red]{critical} CRITICAL[/bold red]')
        if high:     summary_parts.append(f'[red]{high} HIGH[/red]')
        if medium:   summary_parts.append(f'[yellow]{medium} MEDIUM[/yellow]')

        console.print(f'\n  [cyan]{ip}[/cyan] — {" | ".join(summary_parts)}')

        for f in findings:
            color = sev_color.get(f['severity'], 'white')
            console.print(f'    [{color}][{f["severity"]}][/{color}] {f["title"]}')
            console.print(f'          [dim]{f["description"]}[/dim]')

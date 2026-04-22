import socket
import threading
from queue import Queue, Empty
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn

console = Console()

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161,
    443, 445, 465, 587, 631, 993, 995,
    1433, 1521, 2049, 2375, 2376,
    3000, 3306, 3389, 4444,
    5000, 5432, 5900, 5985,
    6379, 6443,
    7001, 8000, 8008, 8080, 8443, 8888,
    9000, 9090, 9200,
    27017, 28017,
]

SERVICE_NAMES = {
    21:    'FTP',
    22:    'SSH',
    23:    'Telnet',
    25:    'SMTP',
    53:    'DNS',
    80:    'HTTP',
    110:   'POP3',
    111:   'RPCbind',
    135:   'MSRPC',
    139:   'NetBIOS',
    143:   'IMAP',
    161:   'SNMP',
    443:   'HTTPS',
    445:   'SMB',
    465:   'SMTPS',
    587:   'SMTP/TLS',
    631:   'IPP',
    993:   'IMAPS',
    995:   'POP3S',
    1433:  'MSSQL',
    1521:  'Oracle DB',
    2049:  'NFS',
    2375:  'Docker (unencrypted)',
    2376:  'Docker TLS',
    3000:  'HTTP-alt / Grafana',
    3306:  'MySQL',
    3389:  'RDP',
    4444:  'Metasploit / backdoor',
    5000:  'HTTP-alt / Flask',
    5432:  'PostgreSQL',
    5900:  'VNC',
    5985:  'WinRM (HTTP)',
    6379:  'Redis',
    6443:  'Kubernetes API',
    7001:  'WebLogic',
    8000:  'HTTP-alt',
    8008:  'HTTP-alt',
    8080:  'HTTP-alt / Proxy',
    8443:  'HTTPS-alt',
    8888:  'Jupyter Notebook',
    9000:  'HTTP-alt / SonarQube',
    9090:  'Prometheus',
    9200:  'Elasticsearch',
    27017: 'MongoDB',
    28017: 'MongoDB Web',
}

BANNER_TIMEOUT = 2


def _scan_port(ip, port, timeout=1):
    """Return True if the port is open."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()
        return result == 0
    except Exception:
        return False


def _grab_banner(ip, port):
    """Grab the service banner from an open port."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(BANNER_TIMEOUT)
        s.connect((ip, port))

        # Send HTTP request for web ports
        if port in (80, 8000, 8008, 8080, 8888, 9000, 9090):
            s.send(b'GET / HTTP/1.0\r\nHost: ' + ip.encode() + b'\r\n\r\n')
        elif port in (443, 8443):
            s.close()
            return _grab_https_banner(ip, port)

        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        s.close()
        return banner[:200] if banner else ''
    except Exception:
        return ''


def _grab_https_banner(ip, port):
    """Grab banner from HTTPS port."""
    try:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=BANNER_TIMEOUT) as sock:
            with ctx.wrap_socket(sock) as ssock:
                ssock.send(b'GET / HTTP/1.0\r\nHost: ' + ip.encode() + b'\r\n\r\n')
                return ssock.recv(1024).decode('utf-8', errors='ignore').strip()[:200]
    except Exception:
        return ''


class PortScanner:
    def __init__(self, ports=None, timeout=1, threads=150):
        self.ports   = ports or TOP_PORTS
        self.timeout = timeout
        self.threads = threads

    def scan_host(self, ip):
        """Scan all ports on a single host. Returns {port: {service, banner}}."""
        open_ports = {}
        queue = Queue()
        lock  = threading.Lock()

        for port in self.ports:
            queue.put(port)

        def worker():
            while True:
                try:
                    port = queue.get_nowait()
                except Empty:
                    break
                if _scan_port(ip, port, self.timeout):
                    banner  = _grab_banner(ip, port)
                    service = SERVICE_NAMES.get(port, 'unknown')
                    with lock:
                        open_ports[port] = {'service': service, 'banner': banner}
                queue.task_done()

        thread_list = [threading.Thread(target=worker, daemon=True) for _ in range(self.threads)]
        for t in thread_list:
            t.start()
        for t in thread_list:
            t.join()

        return dict(sorted(open_ports.items()))

    def scan_all(self, hosts):
        """Scan all discovered hosts. Returns {ip: {port: {service, banner}}}."""
        console.print('\n[bold cyan]=== MODULE 2: PORT SCANNER ===[/bold cyan]')
        console.print(f'\n[*] Scanning [bold]{len(hosts)}[/bold] host(s) — {len(self.ports)} ports each\n')

        results = {}

        with Progress(
            SpinnerColumn(),
            TextColumn('[progress.description]{task.description}'),
            BarColumn(),
            MofNCompleteColumn(),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task('[cyan]Scanning ports...', total=len(hosts))

            for ip in hosts:
                progress.update(task, description=f'[cyan]Scanning {ip}...')
                results[ip] = self.scan_host(ip)
                progress.advance(task)

        # Print summary per host
        for ip, ports in results.items():
            if ports:
                port_list = ', '.join(
                    f'[green]{p}[/green]({d["service"]})' for p, d in ports.items()
                )
                console.print(f'  [cyan]{ip:<18}[/cyan] {port_list}')
            else:
                console.print(f'  [cyan]{ip:<18}[/cyan] [dim]no open ports found[/dim]')

        return results

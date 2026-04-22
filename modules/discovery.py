import socket
import platform
import subprocess
import threading
import ipaddress
from queue import Queue, Empty
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn

console = Console()

PING_TIMEOUT_MS = 500   # milliseconds per ping


def get_local_ip():
    """Get the machine's local IP by connecting to an external address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return '127.0.0.1'


def get_network(local_ip, prefix=24):
    """Return the network object for the local subnet."""
    network = ipaddress.IPv4Network(f'{local_ip}/{prefix}', strict=False)
    return network


def _ping(ip_str):
    """Return True if the host responds to ping."""
    system = platform.system().lower()
    if system == 'windows':
        cmd = ['ping', '-n', '1', '-w', str(PING_TIMEOUT_MS), ip_str]
    else:
        cmd = ['ping', '-c', '1', '-W', '1', ip_str]
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except Exception:
        return False


def _arp_scan(network):
    """ARP scan — requires admin/root and scapy. Returns {ip: mac}."""
    try:
        from scapy.all import ARP, Ether, srp
        arp  = ARP(pdst=str(network))
        eth  = Ether(dst='ff:ff:ff:ff:ff:ff')
        ans, _ = srp(eth / arp, timeout=2, verbose=False)
        return {r[1].psrc: r[1].hwsrc.upper() for r in ans}
    except Exception:
        return {}


def ping_sweep(network, threads=100):
    """Ping every host in the network. Returns list of live IP strings."""
    hosts  = list(network.hosts())
    alive  = []
    queue  = Queue()
    lock   = threading.Lock()

    for h in hosts:
        queue.put(str(h))

    total = len(hosts)

    with Progress(
        SpinnerColumn(),
        TextColumn('[progress.description]{task.description}'),
        BarColumn(),
        MofNCompleteColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task('[cyan]Ping sweep...', total=total)

        def worker():
            while True:
                try:
                    ip = queue.get_nowait()
                except Empty:
                    break
                if _ping(ip):
                    with lock:
                        alive.append(ip)
                with lock:
                    progress.advance(task)
                queue.task_done()

        thread_list = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
        for t in thread_list:
            t.start()
        for t in thread_list:
            t.join()

    return sorted(alive, key=lambda x: ipaddress.IPv4Address(x))


class Discovery:
    def __init__(self, target_network=None, threads=100):
        self.threads        = threads
        self.target_network = target_network
        self.local_ip       = get_local_ip()

    def run(self):
        console.print('\n[bold cyan]=== MODULE 1: HOST DISCOVERY ===[/bold cyan]')

        if self.target_network:
            try:
                network = ipaddress.IPv4Network(self.target_network, strict=False)
            except ValueError:
                console.print(f'[red][-] Invalid network: {self.target_network}[/red]')
                return [], {}
        else:
            network = get_network(self.local_ip)

        console.print(f'\n[*] Local IP:  [bold]{self.local_ip}[/bold]')
        console.print(f'[*] Network:   [bold]{network}[/bold]  ({network.num_addresses - 2} hosts)\n')

        # Try ARP scan first (requires admin + scapy)
        console.print('[*] Attempting ARP scan (requires admin + scapy)...')
        mac_table = _arp_scan(network)

        if mac_table:
            console.print(f'[green][+] ARP scan successful — MAC addresses available[/green]')
            alive = list(mac_table.keys())
        else:
            console.print('[yellow][!] ARP scan unavailable — running ping sweep instead[/yellow]')
            alive = ping_sweep(network, threads=self.threads)

        # Always add self if not present
        if self.local_ip not in alive:
            alive.append(self.local_ip)
            alive = sorted(alive, key=lambda x: ipaddress.IPv4Address(x))

        console.print(f'\n[green][+] {len(alive)} host(s) discovered:[/green]')
        for ip in alive:
            mac  = mac_table.get(ip, 'N/A')
            tag  = ' [dim](this machine)[/dim]' if ip == self.local_ip else ''
            console.print(f'    [cyan]{ip:<18}[/cyan] MAC: {mac}{tag}')

        return alive, mac_table

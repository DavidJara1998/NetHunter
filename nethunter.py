#!/usr/bin/env python3
"""
NetHunter -- Network Vulnerability Scanner
For authorized testing only.
"""

import sys
import argparse

from rich.console import Console
from rich.panel import Panel

from modules.discovery   import Discovery
from modules.portscanner import PortScanner
from modules.vulncheck   import VulnChecker
from modules.reporter    import Reporter

console = Console()

BANNER = r"""
  _   _      _   _   _             _
 | \ | |    | | | | | |           | |
 |  \| | ___| |_| |_| |_   _ _ __ | |_ ___ _ __
 | . ` |/ _ \ __|  _  | | | | '_ \| __/ _ \ '__|
 | |\  |  __/ |_| | | | |_| | | | | ||  __/ |
 |_| \_|\___|\__\_| |_/\__,_|_| |_|\__\___|_|
"""


def parse_args():
    parser = argparse.ArgumentParser(
        prog='nethunter',
        description='NetHunter -- Network Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python nethunter.py                          (auto-detect network)
  python nethunter.py --network 192.168.1.0/24
  python nethunter.py --network 10.0.0.0/24 --output html
  python nethunter.py --target 192.168.1.1   (single host)
  python nethunter.py --fast                  (top 20 ports only)
        ''',
    )
    parser.add_argument('--network',  '-n', help='Target network CIDR (e.g. 192.168.1.0/24). Auto-detected if omitted.')
    parser.add_argument('--target',   '-t', help='Scan a single host IP instead of full network.')
    parser.add_argument('--output',   '-o', choices=['html', 'json', 'both'], help='Export report')
    parser.add_argument('--fast',     action='store_true', help='Scan top 20 ports only (faster)')
    parser.add_argument('--threads',  type=int, default=150, help='Threads for port scanning (default: 150)')
    parser.add_argument('--timeout',  type=int, default=1,   help='Port scan timeout in seconds (default: 1)')
    return parser.parse_args()


FAST_PORTS = [21, 22, 23, 80, 443, 445, 3306, 3389, 5432, 5900,
              6379, 8080, 8443, 8888, 9200, 27017, 2375, 4444, 161, 5985]


def main():
    args = parse_args()

    console.print(f'[bold cyan]{BANNER}[/bold cyan]')
    console.print(Panel(
        '[bold white]Network Vulnerability Scanner[/bold white]  [dim]v1.0[/dim]\n'
        '[dim]For use on authorized networks only.[/dim]',
        border_style='cyan',
        expand=False,
    ))

    # Step 1 -- Host discovery
    if args.target:
        # Single host mode
        from modules.discovery import get_local_ip
        hosts     = [args.target]
        mac_table = {}
        local_ip  = get_local_ip()
        console.print(f'\n[bold cyan][*] Single host mode:[/bold cyan] {args.target}\n')
    else:
        disc      = Discovery(target_network=args.network, threads=200)
        hosts, mac_table = disc.run()
        local_ip  = disc.local_ip

    if not hosts:
        console.print('[red][-] No hosts discovered.[/red]')
        sys.exit(0)

    # Step 2 -- Port scanning
    ports = FAST_PORTS if args.fast else None
    scanner = PortScanner(ports=ports, timeout=args.timeout, threads=args.threads)
    scan_results = scanner.scan_all(hosts)

    # Step 3 -- Vulnerability assessment
    checker  = VulnChecker()
    findings = checker.run(scan_results)

    # Step 4 -- Report
    reporter = Reporter(hosts, mac_table, scan_results, findings, local_ip)
    reporter.print_summary()

    if args.output:
        reporter.export(args.output)


if __name__ == '__main__':
    main()

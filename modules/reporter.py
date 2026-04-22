import json
import time
from rich.console import Console
from rich.table import Table
from rich.rule import Rule

console = Console()

SEV_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
SEV_COLOR = {'CRITICAL': 'bold red', 'HIGH': 'red', 'MEDIUM': 'yellow', 'LOW': 'blue', 'INFO': 'dim'}
SEV_HTML  = {
    'CRITICAL': ('#f85149', '#3d1f1f'),
    'HIGH':     ('#f0883e', '#3a2210'),
    'MEDIUM':   ('#d29922', '#2d2516'),
    'LOW':      ('#58a6ff', '#1c2d3b'),
    'INFO':     ('#8b949e', '#161b22'),
}


class Reporter:
    def __init__(self, hosts, mac_table, scan_results, findings, local_ip):
        self.hosts        = hosts
        self.mac_table    = mac_table
        self.scan_results = scan_results
        self.findings     = findings
        self.local_ip     = local_ip
        self.timestamp    = time.strftime('%Y-%m-%d %H:%M:%S')

    def print_summary(self):
        console.print('\n')
        console.print(Rule('[bold cyan]SCAN SUMMARY[/bold cyan]', style='cyan'))

        total_findings = sum(len(v) for v in self.findings.values())
        critical = sum(1 for v in self.findings.values() for f in v if f['severity'] == 'CRITICAL')
        high     = sum(1 for v in self.findings.values() for f in v if f['severity'] == 'HIGH')
        medium   = sum(1 for v in self.findings.values() for f in v if f['severity'] == 'MEDIUM')
        total_ports = sum(len(p) for p in self.scan_results.values())

        console.print(f'\n[bold]Date:[/bold]         {self.timestamp}')
        console.print(f'[bold]Hosts found:[/bold]  {len(self.hosts)}')
        console.print(f'[bold]Ports open:[/bold]   {total_ports}')
        console.print(f'[bold]Findings:[/bold]     {total_findings}')

        if not total_findings:
            console.print('\n[green][+] No vulnerabilities found.[/green]')
            return

        console.print()

        table = Table(show_header=True, header_style='bold magenta', border_style='dim', show_lines=True)
        table.add_column('Host IP',   style='cyan', width=18)
        table.add_column('Open Ports', width=30)
        table.add_column('Critical',  width=10, justify='center')
        table.add_column('High',      width=8,  justify='center')
        table.add_column('Medium',    width=10, justify='center')
        table.add_column('Risk Level')

        for ip in self.hosts:
            ports    = self.scan_results.get(ip, {})
            vulns    = self.findings.get(ip, [])
            crit     = sum(1 for f in vulns if f['severity'] == 'CRITICAL')
            hi       = sum(1 for f in vulns if f['severity'] == 'HIGH')
            med      = sum(1 for f in vulns if f['severity'] == 'MEDIUM')

            port_str = ', '.join(str(p) for p in list(ports.keys())[:8])
            if len(ports) > 8:
                port_str += f' (+{len(ports)-8})'

            if crit:
                risk = '[bold red]CRITICAL[/bold red]'
            elif hi:
                risk = '[red]HIGH[/red]'
            elif med:
                risk = '[yellow]MEDIUM[/yellow]'
            elif vulns:
                risk = '[blue]LOW[/blue]'
            else:
                risk = '[green]CLEAN[/green]'

            tag = ' (you)' if ip == self.local_ip else ''

            table.add_row(
                f'{ip}{tag}',
                port_str or 'none',
                f'[bold red]{crit}[/bold red]' if crit else '[dim]0[/dim]',
                f'[red]{hi}[/red]'   if hi   else '[dim]0[/dim]',
                f'[yellow]{med}[/yellow]' if med else '[dim]0[/dim]',
                risk,
            )

        console.print(table)
        console.print()
        if critical: console.print(f'  [bold red][!] CRITICAL: {critical}[/bold red]')
        if high:     console.print(f'  [red][!] HIGH:     {high}[/red]')
        if medium:   console.print(f'  [yellow][!] MEDIUM:   {medium}[/yellow]')
        console.print()

    def export(self, format_type):
        stamp = time.strftime('%Y%m%d_%H%M%S')

        if format_type in ('json', 'both'):
            fname = f'nethunter_{stamp}.json'
            data  = {
                'timestamp': self.timestamp,
                'hosts':     self.hosts,
                'scan':      {ip: {str(p): d for p, d in ports.items()}
                              for ip, ports in self.scan_results.items()},
                'findings':  self.findings,
            }
            with open(fname, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            console.print(f'[green][+] JSON report:[/green] {fname}')

        if format_type in ('html', 'both'):
            fname = f'nethunter_{stamp}.html'
            with open(fname, 'w', encoding='utf-8') as f:
                f.write(self._build_html())
            console.print(f'[green][+] HTML report:[/green] {fname}')

    def _build_html(self):
        total_findings = sum(len(v) for v in self.findings.values())
        critical = sum(1 for v in self.findings.values() for f in v if f['severity'] == 'CRITICAL')
        high     = sum(1 for v in self.findings.values() for f in v if f['severity'] == 'HIGH')
        medium   = sum(1 for v in self.findings.values() for f in v if f['severity'] == 'MEDIUM')
        total_ports = sum(len(p) for p in self.scan_results.values())

        # Host rows for summary table
        host_rows = ''
        for ip in self.hosts:
            ports = self.scan_results.get(ip, {})
            vulns = self.findings.get(ip, [])
            crit  = sum(1 for f in vulns if f['severity'] == 'CRITICAL')
            hi    = sum(1 for f in vulns if f['severity'] == 'HIGH')
            med   = sum(1 for f in vulns if f['severity'] == 'MEDIUM')
            mac   = self.mac_table.get(ip, 'N/A')
            port_str = ', '.join(str(p) for p in list(ports.keys())[:10])

            if crit:       risk, risk_color = 'CRITICAL', '#f85149'
            elif hi:       risk, risk_color = 'HIGH',     '#f0883e'
            elif med:      risk, risk_color = 'MEDIUM',   '#d29922'
            elif vulns:    risk, risk_color = 'LOW',      '#58a6ff'
            else:          risk, risk_color = 'CLEAN',    '#3fb950'

            you = ' <span style="color:#58a6ff">(you)</span>' if ip == self.local_ip else ''
            host_rows += (
                f'<tr>'
                f'<td><code>{ip}</code>{you}</td>'
                f'<td style="color:#8b949e">{mac}</td>'
                f'<td style="color:#79c0ff">{port_str or "none"}</td>'
                f'<td style="color:#f85149;text-align:center">{crit}</td>'
                f'<td style="color:#f0883e;text-align:center">{hi}</td>'
                f'<td style="color:#d29922;text-align:center">{med}</td>'
                f'<td><span style="color:{risk_color};font-weight:bold">{risk}</span></td>'
                f'</tr>\n'
            )

        # Finding cards per host
        host_cards = ''
        for ip in self.hosts:
            vulns = self.findings.get(ip, [])
            ports = self.scan_results.get(ip, {})
            if not vulns:
                continue

            finding_html = ''
            for f in vulns:
                fg, bg = SEV_HTML.get(f['severity'], ('#c9d1d9', '#161b22'))
                finding_html += (
                    f'<div class="finding" style="border-left-color:{fg};background:{bg}33">'
                    f'<span class="badge" style="background:{bg};color:{fg};border:1px solid {fg}">{f["severity"]}</span>'
                    f'<span class="fname">{f["title"]}</span>'
                    f'<div class="fdesc">{f["description"]}</div>'
                    f'<div class="fdetail">{f["detail"]}</div>'
                    f'</div>\n'
                )

            open_ports = ', '.join(f'{p} ({d["service"]})' for p, d in ports.items())
            host_cards += (
                f'<div class="host-card">'
                f'<div class="host-header"><code>{ip}</code>'
                f'<span class="port-list">{open_ports}</span></div>'
                f'{finding_html}'
                f'</div>\n'
            )

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetHunter Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#0d1117;color:#c9d1d9;font-family:"Courier New",monospace;line-height:1.6}}
.header{{background:linear-gradient(135deg,#161b22,#21262d);padding:40px;border-bottom:2px solid #58a6ff}}
.header h1{{color:#58a6ff;font-size:2em;letter-spacing:3px}}
.header .meta{{color:#8b949e;margin-top:8px;font-size:.9em}}
.container{{max-width:1200px;margin:0 auto;padding:30px}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;margin:20px 0}}
.card h2{{color:#58a6ff;margin-bottom:16px;font-size:1.1em;border-bottom:1px solid #30363d;padding-bottom:8px}}
.stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:16px;margin-bottom:8px}}
.stat{{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:16px;text-align:center}}
.stat .num{{font-size:2.5em;font-weight:bold}}
.stat .lbl{{color:#8b949e;font-size:.8em;margin-top:4px}}
table{{width:100%;border-collapse:collapse}}
th{{background:#21262d;color:#8b949e;padding:10px;text-align:left;border-bottom:1px solid #30363d;font-size:.85em}}
td{{padding:10px;border-bottom:1px solid #1c2128;font-size:.85em}}
tr:hover{{background:#1c2128}}
code{{background:#0d1117;padding:2px 6px;border-radius:3px;color:#79c0ff;font-size:.9em}}
.host-card{{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:20px;margin:12px 0}}
.host-header{{margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid #21262d}}
.host-header code{{font-size:1.1em}}
.port-list{{color:#8b949e;font-size:.8em;margin-left:12px}}
.badge{{display:inline-block;padding:2px 8px;border-radius:4px;font-size:.75em;font-weight:bold;margin-right:8px;vertical-align:middle}}
.finding{{border-left:3px solid;border-radius:0 4px 4px 0;padding:10px 14px;margin:6px 0}}
.fname{{font-weight:bold;color:#e6edf3;font-size:.95em;vertical-align:middle}}
.fdesc{{color:#8b949e;font-size:.85em;margin-top:4px;margin-left:4px}}
.fdetail{{color:#58a6ff;font-size:.8em;margin-top:2px;margin-left:4px}}
.footer{{text-align:center;padding:24px;color:#8b949e;font-size:.8em;border-top:1px solid #21262d;margin-top:40px}}
</style>
</head>
<body>
<div class="header">
    <h1>NetHunter</h1>
    <div class="meta">Network Vulnerability Report &nbsp;|&nbsp; {self.timestamp}</div>
</div>
<div class="container">

<div class="card">
    <h2>Executive Summary</h2>
    <div class="stat-grid">
        <div class="stat"><div class="num" style="color:#58a6ff">{len(self.hosts)}</div><div class="lbl">Hosts Found</div></div>
        <div class="stat"><div class="num" style="color:#8b949e">{total_ports}</div><div class="lbl">Open Ports</div></div>
        <div class="stat"><div class="num" style="color:#f85149">{critical}</div><div class="lbl">CRITICAL</div></div>
        <div class="stat"><div class="num" style="color:#f0883e">{high}</div><div class="lbl">HIGH</div></div>
        <div class="stat"><div class="num" style="color:#d29922">{medium}</div><div class="lbl">MEDIUM</div></div>
        <div class="stat"><div class="num" style="color:#c9d1d9">{total_findings}</div><div class="lbl">Total Findings</div></div>
    </div>
</div>

<div class="card">
    <h2>Network Map</h2>
    <table>
        <tr>
            <th>IP Address</th><th>MAC Address</th><th>Open Ports</th>
            <th>Critical</th><th>High</th><th>Medium</th><th>Risk</th>
        </tr>
        {host_rows}
    </table>
</div>

<div class="card">
    <h2>Findings by Host</h2>
    {host_cards if host_cards else '<p style="color:#3fb950">[+] No vulnerabilities detected.</p>'}
</div>

</div>
<div class="footer">Generated by NetHunter &mdash; For authorized testing only</div>
</body>
</html>'''

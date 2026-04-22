import json
import time
from rich.console import Console
from rich.rule import Rule
from rich.table import Table

console = Console()

SEV_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
SEV_COLOR = {'CRITICAL': 'bold red', 'HIGH': 'red', 'MEDIUM': 'yellow', 'LOW': 'blue'}
SEV_HTML  = {
    'CRITICAL': ('#f85149', '#3d1f1f'),
    'HIGH':     ('#f0883e', '#3a2210'),
    'MEDIUM':   ('#d29922', '#2d2516'),
    'LOW':      ('#58a6ff', '#1c2d3b'),
}


class Reporter:
    def __init__(self, target, findings, crawl_data):
        self.target     = target
        self.findings   = sorted(findings, key=lambda x: SEV_ORDER.get(x['severity'], 9))
        self.crawl_data = crawl_data
        self.timestamp  = time.strftime('%Y-%m-%d %H:%M:%S')

    def print_summary(self):
        console.print('\n')
        console.print(Rule('[bold cyan]SCAN SUMMARY[/bold cyan]', style='cyan'))

        urls  = self.crawl_data.get('urls', [])
        forms = self.crawl_data.get('forms', [])

        critical = sum(1 for f in self.findings if f['severity'] == 'CRITICAL')
        high     = sum(1 for f in self.findings if f['severity'] == 'HIGH')
        medium   = sum(1 for f in self.findings if f['severity'] == 'MEDIUM')

        console.print(f'\n[bold]Target:[/bold]    {self.target}')
        console.print(f'[bold]Date:[/bold]      {self.timestamp}')
        console.print(f'[bold]Crawled:[/bold]   {len(urls)} URLs with params + {len(forms)} forms\n')

        if not self.findings:
            console.print('[green][+] No vulnerabilities found.[/green]')
            return

        table = Table(show_header=True, header_style='bold magenta', border_style='dim', show_lines=True)
        table.add_column('Severity',  width=10)
        table.add_column('Type',      style='cyan')
        table.add_column('Parameter', width=14)
        table.add_column('Method',    width=8)
        table.add_column('URL')

        for f in self.findings:
            color = SEV_COLOR.get(f['severity'], 'white')
            table.add_row(
                f'[{color}]{f["severity"]}[/{color}]',
                f['type'],
                f['param'],
                f['method'],
                f['url'],
            )

        console.print(table)
        console.print()

        if critical:
            console.print(f'  [bold red][!] CRITICAL: {critical}[/bold red]')
        if high:
            console.print(f'  [red][!] HIGH:     {high}[/red]')
        if medium:
            console.print(f'  [yellow][!] MEDIUM:   {medium}[/yellow]')

        console.print()

    def export(self, format_type):
        safe = (self.target
                .replace('http://', '').replace('https://', '')
                .replace('/', '_').replace(':', '_'))
        stamp = time.strftime('%Y%m%d_%H%M%S')

        if format_type in ('json', 'both'):
            fname = f'vulnhunter_{safe}_{stamp}.json'
            data  = {
                'target':    self.target,
                'timestamp': self.timestamp,
                'crawled':   len(self.crawl_data.get('urls', [])) + len(self.crawl_data.get('forms', [])),
                'findings':  self.findings,
            }
            with open(fname, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            console.print(f'[green][+] JSON report:[/green] {fname}')

        if format_type in ('html', 'both'):
            fname = f'vulnhunter_{safe}_{stamp}.html'
            with open(fname, 'w', encoding='utf-8') as f:
                f.write(self._build_html())
            console.print(f'[green][+] HTML report:[/green] {fname}')

    def _build_html(self):
        urls  = self.crawl_data.get('urls', [])
        forms = self.crawl_data.get('forms', [])

        critical = sum(1 for f in self.findings if f['severity'] == 'CRITICAL')
        high     = sum(1 for f in self.findings if f['severity'] == 'HIGH')
        medium   = sum(1 for f in self.findings if f['severity'] == 'MEDIUM')
        low      = sum(1 for f in self.findings if f['severity'] == 'LOW')

        finding_cards = ''
        for f in self.findings:
            fg, bg = SEV_HTML.get(f['severity'], ('#c9d1d9', '#161b22'))
            finding_cards += f'''
<div class="finding" style="border-left-color:{fg};background:{bg}22">
    <div class="finding-header">
        <span class="badge" style="background:{bg};color:{fg};border:1px solid {fg}">{f["severity"]}</span>
        <span class="finding-type">{f["type"]}</span>
    </div>
    <table class="finding-table">
        <tr><td class="label">URL</td><td><code>{f["url"]}</code></td></tr>
        <tr><td class="label">Parameter</td><td><code>{f["param"]}</code></td></tr>
        <tr><td class="label">Method</td><td><code>{f["method"]}</code></td></tr>
        <tr><td class="label">Payload</td><td><code>{f["payload"]}</code></td></tr>
        <tr><td class="label">Evidence</td><td>{f["evidence"]}</td></tr>
    </table>
</div>'''

        no_vuln_msg = '<p style="color:#3fb950;font-size:1.1em">[+] No vulnerabilities detected.</p>' if not self.findings else ''

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulnHunter Report - {self.target}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#0d1117;color:#c9d1d9;font-family:"Courier New",monospace;line-height:1.6}}
.header{{background:linear-gradient(135deg,#161b22,#21262d);padding:40px;border-bottom:2px solid #f85149}}
.header h1{{color:#f85149;font-size:2em;letter-spacing:3px}}
.header .meta{{color:#8b949e;margin-top:8px;font-size:.9em}}
.container{{max-width:1100px;margin:0 auto;padding:30px}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;margin:20px 0}}
.card h2{{color:#58a6ff;margin-bottom:16px;font-size:1.1em;border-bottom:1px solid #30363d;padding-bottom:8px}}
.stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:16px}}
.stat{{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:16px;text-align:center}}
.stat .num{{font-size:2.8em;font-weight:bold}}
.stat .lbl{{color:#8b949e;font-size:.8em;margin-top:4px}}
.badge{{display:inline-block;padding:3px 10px;border-radius:4px;font-size:.8em;font-weight:bold;margin-right:8px}}
.finding{{border-left:4px solid;border-radius:0 6px 6px 0;padding:16px 20px;margin:12px 0}}
.finding-header{{display:flex;align-items:center;margin-bottom:10px}}
.finding-type{{font-size:1.05em;font-weight:bold;color:#e6edf3}}
.finding-table{{width:100%;border-collapse:collapse;margin-top:8px}}
.finding-table td{{padding:5px 8px;border-bottom:1px solid #21262d;font-size:.9em}}
.finding-table .label{{color:#8b949e;width:100px;white-space:nowrap}}
code{{background:#0d1117;padding:2px 6px;border-radius:3px;font-size:.85em;color:#79c0ff;word-break:break-all}}
.footer{{text-align:center;padding:24px;color:#8b949e;font-size:.8em;border-top:1px solid #21262d;margin-top:40px}}
</style>
</head>
<body>
<div class="header">
    <h1>VulnHunter</h1>
    <div class="meta">
        Target: {self.target} &nbsp;|&nbsp; {self.timestamp}<br>
        Crawled: {len(urls)} URLs with params + {len(forms)} forms &nbsp;|&nbsp; {len(self.findings)} finding(s)
    </div>
</div>
<div class="container">

<div class="card">
    <h2>Executive Summary</h2>
    <div class="stat-grid">
        <div class="stat"><div class="num" style="color:#f85149">{critical}</div><div class="lbl">CRITICAL</div></div>
        <div class="stat"><div class="num" style="color:#f0883e">{high}</div><div class="lbl">HIGH</div></div>
        <div class="stat"><div class="num" style="color:#d29922">{medium}</div><div class="lbl">MEDIUM</div></div>
        <div class="stat"><div class="num" style="color:#58a6ff">{low}</div><div class="lbl">LOW</div></div>
        <div class="stat"><div class="num" style="color:#8b949e">{len(urls) + len(forms)}</div><div class="lbl">Targets Tested</div></div>
    </div>
</div>

<div class="card">
    <h2>Findings</h2>
    {no_vuln_msg}
    {finding_cards}
</div>

</div>
<div class="footer">Generated by VulnHunter &mdash; For authorized testing only</div>
</body>
</html>'''

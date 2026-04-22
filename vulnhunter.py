#!/usr/bin/env python3
"""
VulnHunter -- Deep Web Vulnerability Scanner
For authorized testing only.
"""

import sys
import argparse
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel

from modules.crawler  import Crawler
from modules.scanner  import Scanner
from modules.reporter import Reporter

console = Console()

BANNER = r"""
 __   __      _       _   _             _
 \ \ / /     | |     | | | |           | |
  \ V /  ___ | |_ __ | |_| |_   _ _ __ | |_ ___ _ __
   > <  / _ \| | '_ \|  _  | | | | '_ \| __/ _ \ '__|
  / . \| (_) | | | | | | | | |_| | | | | ||  __/ |
 /_/ \_\\___/|_|_| |_\_| |_/\__,_|_| |_|\__\___|_|
"""


def parse_args():
    parser = argparse.ArgumentParser(
        prog='vulnhunter',
        description='VulnHunter -- Deep Web Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python vulnhunter.py http://target.com
  python vulnhunter.py http://target.com --output html
  python vulnhunter.py http://target.com --no-crawl --url "http://target.com/page.php?id=1"
  python vulnhunter.py http://target.com --timeout 15 --output both
        ''',
    )
    parser.add_argument('url',            help='Target base URL')
    parser.add_argument('--no-crawl',     action='store_true', help='Skip crawler (use --url to supply targets)')
    parser.add_argument('--extra-url',    metavar='URL', help='Extra URL with params to test (can combine with crawler)')
    parser.add_argument('--output', '-o', choices=['html', 'json', 'both'], help='Export report')
    parser.add_argument('--timeout',      type=int, default=10, help='Request timeout in seconds (default: 10)')
    return parser.parse_args()


def normalize(url):
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    if not urlparse(url).netloc:
        console.print('[red][-] Invalid URL.[/red]')
        sys.exit(1)
    return url.rstrip('/')


def main():
    args = parse_args()

    console.print(f'[bold red]{BANNER}[/bold red]')
    console.print(Panel(
        '[bold white]Deep Web Vulnerability Scanner[/bold white]  [dim]v1.0[/dim]\n'
        '[dim]For use on authorized targets only.[/dim]',
        border_style='red',
        expand=False,
    ))

    target = normalize(args.url)
    console.print(f'\n[bold green][*] Target:[/bold green] {target}\n')

    # Step 1 -- Crawl
    if args.no_crawl:
        crawl_data = {'urls': [], 'forms': []}
    else:
        crawl_data = Crawler(target, timeout=args.timeout).run()

    # Inject extra URL if provided
    if args.extra_url:
        from urllib.parse import parse_qs
        extra = normalize(args.extra_url)
        parsed = urlparse(extra)
        params = parse_qs(parsed.query)
        if params:
            crawl_data['urls'].append({'url': extra, 'params': params})
            console.print(f'[cyan][+] Extra URL added:[/cyan] {extra}')

    # Step 2 -- Scan
    findings = Scanner(timeout=args.timeout).run(crawl_data)

    # Step 3 -- Report
    reporter = Reporter(target, findings, crawl_data)
    reporter.print_summary()

    if args.output:
        reporter.export(args.output)


if __name__ == '__main__':
    main()

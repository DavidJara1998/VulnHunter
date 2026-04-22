import requests
import urllib3
from urllib.parse import urlparse, urljoin, parse_qs, urlunparse
from bs4 import BeautifulSoup
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
console = Console()

MAX_PAGES = 60
MAX_DEPTH = 3


class Crawler:
    def __init__(self, base_url, timeout=10):
        self.base_url  = base_url
        self.timeout   = timeout
        self.base_host = urlparse(base_url).netloc

        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

        self.visited  = set()
        self.urls     = []   # list of dicts: {url, params}
        self.forms    = []   # list of dicts: {action, method, inputs}

    def run(self):
        console.print('\n[bold cyan]=== MODULE 1: CRAWLER ===[/bold cyan]')
        console.print(f'[*] Crawling: [bold]{self.base_url}[/bold]  (max {MAX_PAGES} pages, depth {MAX_DEPTH})')

        with Progress(
            SpinnerColumn(),
            TextColumn('[progress.description]{task.description}'),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task('[cyan]Crawling...', total=None)
            self._crawl(self.base_url, depth=0, progress=progress, task=task)

        console.print(f'\n[green][+] Crawl complete:[/green] {len(self.visited)} pages visited')
        console.print(f'    [cyan]{len(self.urls)}[/cyan] URLs with parameters found')
        console.print(f'    [cyan]{len(self.forms)}[/cyan] forms found')

        return {'urls': self.urls, 'forms': self.forms}

    def _crawl(self, url, depth, progress, task):
        if depth > MAX_DEPTH or len(self.visited) >= MAX_PAGES:
            return
        if url in self.visited:
            return

        self.visited.add(url)
        progress.update(task, description=f'[cyan]Crawling... ({len(self.visited)} pages)')

        try:
            resp = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
        except requests.exceptions.RequestException:
            return

        if 'text/html' not in resp.headers.get('Content-Type', ''):
            return

        soup = BeautifulSoup(resp.text, 'html.parser')

        # Collect URL if it has GET params
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if params:
            entry = {'url': url, 'params': params}
            if entry not in self.urls:
                self.urls.append(entry)

        # Extract forms
        for form in soup.find_all('form'):
            form_data = self._parse_form(form, url)
            if form_data and form_data not in self.forms:
                self.forms.append(form_data)

        # Follow links on same domain
        for tag in soup.find_all('a', href=True):
            next_url = self._normalize(tag['href'], url)
            if next_url and urlparse(next_url).netloc == self.base_host:
                self._crawl(next_url, depth + 1, progress, task)

    def _parse_form(self, form, page_url):
        action = form.get('action', '')
        action = self._normalize(action, page_url) or page_url
        method = form.get('method', 'get').lower()

        inputs = {}
        for inp in form.find_all(['input', 'textarea', 'select']):
            name  = inp.get('name')
            value = inp.get('value', 'test')
            if name:
                inputs[name] = value

        if not inputs:
            return None

        return {'action': action, 'method': method, 'inputs': inputs}

    def _normalize(self, href, current_url):
        if not href or href.startswith(('#', 'mailto:', 'javascript:', 'tel:')):
            return None
        full = urljoin(current_url, href)
        # Strip fragment
        parsed = urlparse(full)
        return urlunparse(parsed._replace(fragment=''))

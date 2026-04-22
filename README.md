# VulnHunter — Deep Web Vulnerability Scanner

> Automated web vulnerability scanner with built-in crawler. Finds SQLi, XSS, LFI, Command Injection and Open Redirects across an entire web application automatically.

```
 __   __      _       _   _             _
 \ \ / /     | |     | | | |           | |
  \ V /  ___ | |_ __ | |_| |_   _ _ __ | |_ ___ _ __
   > <  / _ \| | '_ \|  _  | | | | '_ \| __/ _ \ '__|
  / . \| (_) | | | | | | | | |_| | | | | ||  __/ |
 /_/ \_\\___/|_|_| |_\_| |_/\__,_|_| |_|\__\___|_|

  Deep Web Vulnerability Scanner v1.0
```

---

## What makes it different

Most scanners require you to manually supply the parameters to test. VulnHunter **crawls the target first**, discovers all pages and forms automatically, then tests every parameter it finds.

You give it a domain. It does the rest.

---

## Vulnerabilities detected

| Type | Technique | Severity |
|------|-----------|----------|
| SQL Injection (Error-based) | Error signatures in response | CRITICAL |
| SQL Injection (Time-based Blind) | SLEEP() delay detection | CRITICAL |
| XSS (Reflected) | Payload reflection in response | HIGH |
| Local File Inclusion (LFI) | Path traversal + file signatures | CRITICAL |
| Command Injection (CMDi) | OS command output in response | CRITICAL |
| Open Redirect | Location header hijack | MEDIUM |

Tested on both **GET parameters** and **POST forms**.

---

## Installation

```bash
git clone https://github.com/DavidJara1998/VulnHunter.git
cd VulnHunter
pip install -r requirements.txt
```

**Requirements:** Python 3.8+

---

## Usage

```bash
# Full scan — crawl + test everything
python vulnhunter.py http://target.com

# Export HTML report
python vulnhunter.py http://target.com --output html

# Test a specific URL directly (skip crawler)
python vulnhunter.py http://target.com --no-crawl --extra-url "http://target.com/page.php?id=1"

# Export both HTML and JSON
python vulnhunter.py http://target.com --output both

# Custom timeout (useful for time-based SQLi)
python vulnhunter.py http://target.com --timeout 15
```

### Flags

```
  url                   Target base URL
  --no-crawl            Skip crawler
  --extra-url URL       Add a specific URL with params to test
  --output {html,json,both}
                        Export report
  --timeout             Request timeout in seconds (default: 10)
```

---

## Example output

```
[*] Target: http://testphp.vulnweb.com

=== MODULE 1: CRAWLER ===

[*] Crawling: http://testphp.vulnweb.com  (max 60 pages, depth 3)
[+] Crawl complete: 34 pages visited
    12 URLs with parameters found
    5 forms found

=== MODULE 2: VULNERABILITY SCANNER ===

[*] Testing 12 URLs and 5 forms...

[!] 6 vulnerability/ies found:

  [CRITICAL] SQL Injection (Error-based)
    URL:      http://testphp.vulnweb.com/artists.php?artist=1'
    Param:    artist  (GET)
    Payload:  '
    Evidence: you have an error in your sql syntax

  [CRITICAL] SQL Injection (Time-based Blind)
    URL:      http://testphp.vulnweb.com/listproducts.php?cat=1'+AND+SLEEP(5)--
    Param:    cat  (GET)
    Payload:  ' AND SLEEP(5)--
    Evidence: Response delayed 5.3s (expected ~5s sleep)

  [CRITICAL] Local File Inclusion (LFI)
    URL:      http://testphp.vulnweb.com/showimage.php?file=../../etc/passwd
    Param:    file  (GET)
    Payload:  ../../../../../../etc/passwd
    Evidence: Signature found: root:x:

  [HIGH] XSS (Reflected)
    URL:      http://testphp.vulnweb.com/search.php?test=<script>alert(1)</script>
    Param:    test  (GET)
    Payload:  <script>alert(1)</script>
    Evidence: Payload reflected unencoded in response

  [HIGH] XSS (Reflected) — POST form
    URL:      http://testphp.vulnweb.com/login.php
    Param:    uname  (POST)
    Payload:  "><script>alert(1)</script>
    Evidence: Payload reflected unencoded in response

  [MEDIUM] Open Redirect
    URL:      http://testphp.vulnweb.com/redirect.php?url=http://evil.com
    Param:    url  (GET)
    Payload:  http://evil.com
    Evidence: Redirect to: http://evil.com


------------------------------ SCAN SUMMARY -----------------------------------

  Severity    Type                              Parameter  Method
  CRITICAL    SQL Injection (Error-based)       artist     GET
  CRITICAL    SQL Injection (Time-based Blind)  cat        GET
  CRITICAL    Local File Inclusion (LFI)        file       GET
  HIGH        XSS (Reflected)                   test       GET
  HIGH        XSS (Reflected)                   uname      POST
  MEDIUM      Open Redirect                     url        GET

  [!] CRITICAL: 3
  [!] HIGH:     2
  [!] MEDIUM:   1
```

---

## How it works

### Crawler
- Visits the base URL and follows all links on the same domain
- Discovers GET parameters from URLs and POST forms from HTML
- Depth limit: 3 levels | Page limit: 60 pages
- Extracts form inputs, actions and methods automatically

### SQL Injection
- **Error-based:** injects 6 payloads per parameter and checks response for DB error signatures (MySQL, PostgreSQL, MSSQL, Oracle, SQLite, DB2)
- **Time-based blind:** injects `' AND SLEEP(5)--` and measures response time — catches SQLi that doesn't show errors

### XSS (Reflected)
- Tests 6 payloads including `<script>`, `<img onerror>`, `<svg onload>`
- Checks if payload appears **unencoded** in the HTML response
- Tests both GET params and POST form fields

### LFI
- Tests path traversal payloads targeting `/etc/passwd`, `/windows/win.ini`
- Includes URL-encoded variants to bypass basic filters
- Checks response for file content signatures

### Command Injection
- Injects OS commands: `whoami`, `id`, `ping`
- Checks response for output signatures (`root`, `uid=`, `www-data`, `bytes from`)

### Open Redirect
- Detects common redirect parameter names: `url`, `redirect`, `next`, `goto`, `return`, `dest`
- Tests redirect to `evil.com` and checks the `Location` response header

---

## Report export

`--output html` generates a dark-themed report with:
- Executive summary (finding counts by severity)
- Full detail for each finding: URL, parameter, method, payload, evidence

---

## Project structure

```
VulnHunter/
├── vulnhunter.py      # CLI entry point
├── requirements.txt
└── modules/
    ├── crawler.py     # Web crawler — discovers URLs and forms
    ├── scanner.py     # Vulnerability tests (SQLi, XSS, LFI, CMDi, Redirect)
    └── reporter.py    # Terminal summary + HTML/JSON export
```

---

## Test environments

Use against intentionally vulnerable applications:

- [DVWA](https://github.com/digininja/DVWA) — Damn Vulnerable Web Application
- [WebGoat](https://github.com/WebGoat/WebGoat) — OWASP WebGoat
- [testphp.vulnweb.com](http://testphp.vulnweb.com) — Acunetix demo (authorized)
- [HackTheBox](https://www.hackthebox.com) machines
- [TryHackMe](https://tryhackme.com) rooms

---

## Legal disclaimer

This tool is for **authorized security testing only**. Do not use it against systems you do not own or have explicit written permission to test. The author assumes no liability for misuse.

---

## Author

[DavidJara1998](https://github.com/DavidJara1998)

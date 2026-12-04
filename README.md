# domain-recon

A lightweight Python command-line tool for domain reconnaissance. It gathers DNS records, WHOIS data, email security posture, and subdomains in a single run, with **no API keys or paid services required**.

Built for security learners, students, and professionals who need a quick first look at a domain they are authorized to assess.

## Features

- **DNS enumeration:** A, AAAA, MX, NS, TXT, CNAME, and SOA records
- **Email security check:** detects missing or weak SPF and DMARC configuration
- **WHOIS lookup:** registrar, creation and expiry dates, name servers, status (native socket query, no extra library)
- **Passive subdomain discovery:** uses public Certificate Transparency logs via crt.sh
- **Active subdomain discovery (optional):** wordlist-based DNS brute force with wildcard DNS detection
- **Live host detection:** keeps only subdomains that actually resolve
- **HTTP probe:** status code, server header, and page title for each live host
- **JSON report:** the full result saved to a file for later analysis

## How it works

| Stage | Method | Touches the target? |
|---|---|---|
| DNS records | Standard DNS queries | Minimal (public DNS) |
| Email security | TXT lookups for SPF and `_dmarc` | Minimal (public DNS) |
| WHOIS | Query to IANA and the registry's WHOIS server | No |
| Subdomains (default) | crt.sh certificate logs | No |
| Subdomains (`--brute`) | DNS queries for guessed names | **Yes (active)** |
| HTTP probe | GET request to discovered hosts | **Yes (active)** |

## Requirements

- Python 3.8+
- `requests`
- `dnspython`

## Installation

```bash
git clone https://github.com/asamullahesafzai/domain-recon.git
cd domain-recon
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

Basic scan:

```bash
python3 recon.py example.com
```

With active subdomain brute force:

```bash
python3 recon.py example.com --brute --confirm-authorized
```

With a custom wordlist and custom report name:

```bash
python3 recon.py example.com --brute -w words.txt -o report.json --confirm-authorized
```

Skip the HTTP probe:

```bash
python3 recon.py example.com --no-http
```

### Options

| Option | Description |
|---|---|
| `domain` | Target domain, e.g. `example.com` (URLs are cleaned automatically) |
| `--brute` | Enable active subdomain guessing (requires `--confirm-authorized`) |
| `-w`, `--wordlist` | Custom wordlist file, one name per line (default: built-in list of common names) |
| `--no-http` | Skip the HTTP probe stage |
| `--max-hosts` | Maximum hosts to probe over HTTP (default: 100) |
| `-o`, `--out` | JSON report file name (default: `recon_<domain>_<timestamp>.json`) |
| `--confirm-authorized` | Confirms you have permission to test the target. Required for `--brute` |

## Example output

The values below are illustrative.

```
[1/5] DNS records: example.com
  A      192.0.2.10
  MX     10 mail.example.com.
  NS     ns1.example.com.

[2/5] Email security (SPF/DMARC)
  - DMARC policy 'p=none' hai: sirf monitoring, block nahi

[3/5] WHOIS
  Registrar: Example Registrar, Inc.
  Creation Date: 2015-04-12T09:30:00Z

[4/5] Subdomains (crt.sh certificate logs)
  crt.sh se mile: 12
  Live (resolve hone wale): 9

[5/5] HTTP probe (9 hosts)
  200  https://www.example.com    nginx    Example Domain

Report saved: recon_example.com_20260101_120000.json
```

## Report format

The JSON report contains these top-level keys: `domain`, `scanned_at`, `dns`, `email_security`, `whois`, `subdomains`, and `http`.

## Limitations

- crt.sh can be slow or temporarily unavailable. The tool retries three times.
- Certificate logs only show names that have had a certificate issued, so the list is not exhaustive.
- WHOIS output varies by registry, and some registrars redact data.
- The built-in wordlist is small. Use `-w` for deeper discovery.
- The HTTP probe reports only the first page response and does not crawl.

## Responsible use

Use this tool only on domains you own or have explicit written permission to assess. Passive stages are low-impact, but `--brute` and the HTTP probe send traffic to the target and its DNS servers. Unauthorized scanning may violate laws or terms of service in your jurisdiction. The author takes no responsibility for misuse.

## Roadmap

- [ ] Output to CSV and Markdown
- [ ] Optional port check for common web ports
- [ ] TLS certificate details (issuer, expiry)
- [ ] Larger default wordlist

## Author

Asamullah ([@asamullahesafzai](https://github.com/asamullahesafzai))

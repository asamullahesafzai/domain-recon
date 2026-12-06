#!/usr/bin/env python3
"""
Domain Recon Tool (no API key needed)
-------------------------------------
Passive by default: DNS records, WHOIS, subdomains from certificate
transparency logs (crt.sh), SPF/DMARC check, and HTTP probe.
Optional active mode: --brute (wordlist subdomain guessing).

Use only on domains you own or are authorized to test.

Examples:
  python3 recon.py example.com
  python3 recon.py example.com --brute --confirm-authorized
"""

import argparse
import json
import random
import re
import socket
import string
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import dns.resolver
import requests

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
UA = {"User-Agent": "Mozilla/5.0 (compatible; DomainRecon/1.0)"}

COMMON_SUBS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "admin", "portal",
    "dev", "test", "staging", "api", "app", "blog", "shop", "vpn", "remote",
    "ns1", "ns2", "cdn", "static", "assets", "img", "m", "mobile", "secure",
    "login", "support", "docs", "git", "jenkins", "intranet", "db", "beta",
    "cpanel", "autodiscover", "status",
]

resolver = dns.resolver.Resolver()
resolver.timeout = 3
resolver.lifetime = 5


def log(msg):
    print(msg, flush=True)


def clean_domain(raw):
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0].rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d if DOMAIN_RE.match(d) else None


# ------------------------------------------------------------------ DNS
def dns_lookup(name, rtype):
    try:
        return [r.to_text() for r in resolver.resolve(name, rtype)]
    except Exception:
        return []


def get_dns_records(domain):
    return {rt: dns_lookup(domain, rt) for rt in RECORD_TYPES}


def email_security(domain, records):
    txt = " ".join(records.get("TXT", []))
    spf = [t for t in records.get("TXT", []) if "v=spf1" in t]
    dmarc = [t for t in dns_lookup(f"_dmarc.{domain}", "TXT") if "v=DMARC1" in t]
    notes = []
    if not spf:
        notes.append("SPF record not found (email spoofing risk)")
    elif "+all" in txt:
        notes.append("SPF uses '+all' (very weak setting)")
    if not dmarc:
        notes.append("DMARC record not found")
    elif "p=none" in dmarc[0]:
        notes.append("DMARC policy 'p=none' (monitoring only, not enforced)")
    return {"spf": spf, "dmarc": dmarc, "notes": notes}


# ---------------------------------------------------------------- WHOIS
def whois_query(server, query):
    with socket.create_connection((server, 43), timeout=10) as s:
        s.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="ignore")


def get_whois(domain):
    try:
        text = whois_query("whois.iana.org", domain)
        m = re.search(r"^refer:\s*(\S+)", text, re.M | re.I)
        server = m.group(1) if m else "whois.iana.org"
        if m:
            text = whois_query(server, domain)
        wanted = ("registrar:", "creation date:", "updated date:", "registry expiry date:",
                  "expiration date:", "name server:", "status:", "registrant organization:")
        lines, seen = [], set()
        for line in text.splitlines():
            if line.strip().lower().startswith(wanted) and line.strip() not in seen:
                seen.add(line.strip())
                lines.append(line.strip())
        return {"server": server, "summary": lines[:20]}
    except Exception as exc:
        return {"error": str(exc)}


# ----------------------------------------------------------- subdomains
def crtsh_subdomains(domain):
    for attempt in range(3):
        try:
            r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                             headers=UA, timeout=40)
            r.raise_for_status()
            found = set()
            for entry in r.json():
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(domain) and DOMAIN_RE.match(name):
                        found.add(name)
            return sorted(found)
        except Exception as exc:
            log(f"  crt.sh attempt {attempt + 1}/3 failed: {exc}")
    return []


def resolves(host):
    # Per-call resolver: dns.resolver.Resolver() is not guaranteed thread-safe when shared.
    r = dns.resolver.Resolver()
    r.timeout = 3
    r.lifetime = 5
    ips = []
    for rtype in ("A", "AAAA"):
        try:
            ips.extend([ans.to_text() for ans in r.resolve(host, rtype)])
        except Exception:
            pass
    return host, ips


def has_wildcard(domain):
    rnd = "".join(random.choices(string.ascii_lowercase, k=14))
    return bool(dns_lookup(f"{rnd}.{domain}", "A"))


def brute_force(domain, wordlist):
    if has_wildcard(domain):
        log("  Wildcard DNS detected: skipping brute force (all names resolve).")
        return []
    hosts = [f"{w}.{domain}" for w in wordlist]
    with ThreadPoolExecutor(max_workers=30) as ex:
        return [h for h, ips in ex.map(resolves, hosts) if ips]


def resolve_all(hosts):
    with ThreadPoolExecutor(max_workers=30) as ex:
        return {h: ips for h, ips in ex.map(resolves, hosts) if ips}


# ------------------------------------------------------------ http probe
def probe(host):
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}", headers=UA, timeout=6,
                             allow_redirects=True, stream=True)
            body = r.raw.read(30000, decode_content=True).decode("utf-8", errors="ignore")
            r.close()
            m = TITLE_RE.search(body)
            return {"host": host, "url": f"{scheme}://{host}", "status": r.status_code,
                    "server": r.headers.get("Server", ""),
                    "title": re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else ""}
        except Exception:
            continue
    return {"host": host, "url": None, "status": None, "server": "", "title": ""}


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="Domain recon (no API key)")
    ap.add_argument("domain", help="e.g. example.com")
    ap.add_argument("--brute", action="store_true", help="active subdomain guessing")
    ap.add_argument("-w", "--wordlist", help="custom wordlist file (one name per line)")
    ap.add_argument("--no-http", action="store_true", help="skip HTTP probe")
    ap.add_argument("--max-hosts", type=int, default=100, help="max hosts to probe over HTTP")
    ap.add_argument("-o", "--out", help="JSON report file name")
    ap.add_argument("--confirm-authorized", action="store_true",
                    help="required for --brute: confirm you are authorized to test the target")
    args = ap.parse_args()

    domain = clean_domain(args.domain)
    if not domain:
        sys.exit("Invalid domain. Example: example.com")
    if args.brute and not args.confirm_authorized:
        sys.exit("--brute is an active scan. Re-run with --confirm-authorized "
                 "(only for domains you own or have explicit permission to test).")

    report = {"domain": domain, "scanned_at": datetime.now().isoformat(timespec="seconds")}

    log(f"\n[1/5] DNS records: {domain}")
    report["dns"] = get_dns_records(domain)
    for rt, vals in report["dns"].items():
        for v in vals:
            log(f"  {rt:<6} {v[:100]}")

    log("\n[2/5] Email security (SPF/DMARC)")
    report["email_security"] = email_security(domain, report["dns"])
    for n in report["email_security"]["notes"] or ["SPF and DMARC records are present"]:
        log(f"  - {n}")

    log("\n[3/5] WHOIS")
    report["whois"] = get_whois(domain)
    for line in report["whois"].get("summary", []) or [report["whois"].get("error", "no data")]:
        log(f"  {line}")

    log("\n[4/5] Subdomains (crt.sh certificate logs)")
    subs = set(crtsh_subdomains(domain))
    log(f"  From crt.sh: {len(subs)}")
    if args.brute:
        words = COMMON_SUBS
        if args.wordlist:
            with open(args.wordlist, encoding="utf-8") as f:
                words = [w.strip().lower() for w in f if w.strip()]
        log(f"  Brute force: trying {len(words)} names...")
        b = brute_force(domain, words)
        log(f"  From brute force: {len(b)}")
        subs.update(b)
    subs.add(domain)
    live = resolve_all(sorted(subs))
    report["subdomains"] = {h: ips for h, ips in sorted(live.items())}
    log(f"  Live (resolved): {len(live)}")
    for h, ips in sorted(live.items()):
        log(f"  {h:<45} {', '.join(ips[:3])}")

    if not args.no_http:
        hosts = sorted(live)[: args.max_hosts]
        log(f"\n[5/5] HTTP probe ({len(hosts)} hosts)")
        with ThreadPoolExecutor(max_workers=15) as ex:
            results = list(ex.map(probe, hosts))
        report["http"] = results
        for r in results:
            if r["status"]:
                log(f"  {r['status']}  {r['url']:<45} {r['server'][:20]:<20} {r['title']}")

    out = args.out or f"recon_{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    log(f"\nReport saved: {out}")


if __name__ == "__main__":
    main()




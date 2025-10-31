#!/usr/bin/env python3
"""
subfinder_grouped.py

Subdomain enumerator that saves results grouped per domain in a single text file.

Format of output file (example):
# domain1.com
sub1.domain1.com
sub2.domain1.com

# domain2.com
www.domain2.com
api.domain2.com

Behavior:
 - If the output file already exists, the script loads existing domain sections and updates only the section
   for the domain you are currently scanning (merges new subdomains, removes duplicates).
 - Other domain sections remain unchanged.
 - Writes file atomically (temp -> replace).
 - Output is UTF-8 plain text and easy to open in any editor.

Usage:
    python3 subfinder_grouped.py example.com --output subs.txt --crtsh --wordlist wordlist.txt

Requirements:
    pip install dnspython requests
"""

from __future__ import annotations
import argparse
import concurrent.futures
import dns.resolver
import dns.exception
import requests
import sys
from pathlib import Path
import tempfile
import os
import random
import string
from urllib.parse import quote_plus

CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
DEFAULT_WORDS = [
    "www","mail","ftp","webmail","imap","smtp","ns1","ns2","blog","dev","test","stage",
    "api","admin","portal","secure","store","shop","docs","cpanel","autodiscover","m",
    "mail2","backend","beta","support","demo","staging","gateway","git","status","assets"
]

def parse_args():
    p = argparse.ArgumentParser(description="Subdomain enumerator with grouped output per domain")
    p.add_argument("domain", help="Target domain (example.com)")
    p.add_argument("--wordlist", "-w", help="Wordlist file (one word per line). If omitted uses builtin list.")
    p.add_argument("--output", "-o", default="subdomains_grouped.txt", help="Output file (default: subdomains_grouped.txt)")
    p.add_argument("--crtsh", action="store_true", help="Include crt.sh enumeration")
    p.add_argument("--threads", "-t", type=int, default=40, help="Threads for DNS resolution (default: 40)")
    p.add_argument("--timeout", type=float, default=3.0, help="DNS query timeout seconds (default: 3.0)")
    p.add_argument("--include-unresolved", dest="include_unresolved", action="store_true", help="Include discovered names even if they don't currently resolve")
    p.set_defaults(include_unresolved=True)
    return p.parse_args()

def load_wordlist(path):
    if not path:
        return DEFAULT_WORDS[:]
    p = Path(path)
    if not p.exists():
        print(f"[!] Wordlist {path} not found.", file=sys.stderr)
        sys.exit(1)
    words = []
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        for ln in fh:
            w = ln.strip()
            if w and not w.startswith("#"):
                words.append(w)
    return words

def crtsh_lookup(domain: str, timeout=8.0) -> set:
    found = set()
    try:
        url = CRT_SH_URL.format(domain=domain)
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "subfinder-grouped/1.0"})
        if resp.status_code != 200 or not resp.text:
            return found
        data = resp.json()
        for entry in data:
            val = entry.get("name_value")
            if not val:
                continue
            for n in val.splitlines():
                n = n.strip().lower().rstrip(".")
                if n and n.endswith(domain):
                    found.add(n)
    except Exception:
        pass
    return found

def resolves(name: str, resolver: dns.resolver.Resolver, timeout: float) -> bool:
    try:
        try:
            ans = resolver.resolve(name, "A", lifetime=timeout)
            if ans.rrset and len(ans) > 0:
                return True
        except Exception:
            pass
        try:
            ans = resolver.resolve(name, "AAAA", lifetime=timeout)
            if ans.rrset and len(ans) > 0:
                return True
        except Exception:
            pass
        try:
            ans = resolver.resolve(name, "CNAME", lifetime=timeout)
            if ans.rrset and len(ans) > 0:
                return True
        except Exception:
            pass
    except Exception:
        return False
    return False

def brute_force(domain: str, words: list, threads: int, timeout: float, include_unresolved: bool) -> set:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    found = set()
    total = len(words)
    print(f"[+] Brute-forcing {total} names with {threads} threads")
    def worker(word):
        sub = f"{word}.{domain}"
        ok = resolves(sub, resolver, timeout)
        if ok:
            return sub.lower()
        if include_unresolved:
            return sub.lower()
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as exc:
        futures = {exc.submit(worker, w): w for w in words}
        for fut in concurrent.futures.as_completed(futures):
            try:
                r = fut.result()
                if r:
                    found.add(r)
                    print(f"  [+] {r}")
            except Exception:
                pass
    print(f"[i] Brute-force discovered {len(found)} candidates")
    return found

def parse_grouped_file(path: Path) -> dict:
    """
    Parse an existing grouped file into a dict:
    { "domain.com": set([sub1, sub2, ...]), ... }
    File format expects domain headers starting with "# " on their own line.
    Lines that don't start with "#" are subdomain lines.
    """
    sections = {}
    if not path.exists():
        return sections
    current = None
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                line = ln.strip()
                if not line:
                    continue
                if line.startswith("#"):
                    # header
                    header = line.lstrip("#").strip().lower()
                    current = header
                    if current not in sections:
                        sections[current] = set()
                else:
                    if current is None:
                        # orphan line: skip or assign to a special key; we skip here
                        continue
                    sections[current].add(line.lower())
    except Exception:
        pass
    return sections

def write_grouped_file(path: Path, sections: dict):
    # atomic write
    outdir = path.parent if path.parent.exists() else Path(".")
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=path.name, dir=str(outdir))
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            for domain in sorted(sections.keys()):
                fh.write(f"# {domain}\n")
                for s in sorted(sections[domain]):
                    fh.write(f"{s}\n")
                fh.write("\n")
        os.replace(tmp_path, str(path))
    except Exception:
        try:
            os.remove(tmp_path)
        except Exception:
            pass
        raise

def main():
    args = parse_args()
    domain = args.domain.strip().lower().rstrip(".")
    if not domain or "." not in domain:
        print("[!] Invalid domain", file=sys.stderr)
        sys.exit(1)

    words = load_wordlist(args.wordlist)
    outpath = Path(args.output)

    # load existing grouped results
    sections = parse_grouped_file(outpath)
    print(f"[i] Loaded {len(sections)} domain sections from {outpath}")

    # prepare discovered set for this run
    discovered = set()

    # crt.sh
    if args.crtsh:
        print("[*] Querying crt.sh...")
        discovered.update(crtsh_lookup(domain))

    # brute force
    discovered.update(brute_force(domain, words, args.threads, args.timeout, args.include_unresolved))

    # merge into sections: create/update this domain's set
    current_set = sections.get(domain, set())
    before_count = len(current_set)
    current_set.update(discovered)
    sections[domain] = current_set
    after_count = len(current_set)

    # write back grouped file
    try:
        write_grouped_file(outpath, sections)
    except Exception as e:
        print(f"[!] Failed to save grouped file: {e}", file=sys.stderr)
        sys.exit(1)

    print("\nSummary:")
    print(f"  Domain: {domain}")
    print(f"  Previously stored: {before_count}")
    print(f"  New total stored: {after_count}")
    print(f"  Wrote grouped file: {outpath}")

if __name__ == "__main__":
    main()


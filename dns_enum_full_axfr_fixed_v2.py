#!/usr/bin/env python3
"""
dns_enum_full_axfr_fixed_v2.py

Fixed DNS enumeration + AXFR:
 - Handles TransferError correctly
 - Shows prompt if AXFR succeeds
 - Clear messages when AXFR is not allowed
"""

import argparse
import sys
import socket
import subprocess
import shutil
import time

import dns.resolver
import dns.query
import dns.zone
import dns.rdatatype
import dns.xfr

RESOLVE_TIMEOUT = 5
AXFR_TIMEOUT = 8
AXFR_RETRIES = 2
MAX_AXFR_LINES_PRINT = 1000
COMMON_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "SOA", "TXT", "CNAME", "SRV", "PTR", "SPF"]


def query_records(domain, rtype):
    try:
        answers = dns.resolver.resolve(domain, rtype, lifetime=RESOLVE_TIMEOUT)
        return [r.to_text() for r in answers]
    except Exception:
        return []


def get_nameservers(domain):
    try:
        answers = dns.resolver.resolve(domain, "NS", lifetime=RESOLVE_TIMEOUT)
        return [r.to_text().rstrip('.') for r in answers]
    except dns.resolver.NXDOMAIN:
        print(f"[!] Domain {domain} does not exist (NXDOMAIN).")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Could not fetch NS records: {e}")
        return []


def resolve_ips(hostname):
    ips = []
    try:
        a = dns.resolver.resolve(hostname, "A", lifetime=RESOLVE_TIMEOUT)
        ips.extend([r.to_text() for r in a])
    except Exception:
        pass
    try:
        aaaa = dns.resolver.resolve(hostname, "AAAA", lifetime=RESOLVE_TIMEOUT)
        ips.extend([r.to_text() for r in aaaa])
    except Exception:
        pass
    # unique
    return list(dict.fromkeys(ips))


def attempt_axfr_dnspython(target, domain):
    last_err = None
    for _ in range(AXFR_RETRIES):
        try:
            xfr = dns.query.xfr(where=target, zone=domain, timeout=AXFR_TIMEOUT)
            zone = dns.zone.from_xfr(xfr)
            if zone is None:
                last_err = "AXFR returned no zone (None)"
                continue

            zone_lines = []
            for name, node in zone.nodes.items():
                for rdataset in node.rdatasets:
                    for rdata in rdataset:
                        fullname = name.to_text()
                        if fullname == "@":
                            fullname = domain
                        else:
                            fullname = f"{fullname}.{domain}".rstrip('.')
                        zone_lines.append(
                            f"{fullname}\t{rdataset.ttl}\tIN\t{dns.rdatatype.to_text(rdataset.rdtype)}\t{rdata.to_text()}"
                        )
                        if len(zone_lines) >= MAX_AXFR_LINES_PRINT:
                            zone_lines.append(f"... (truncated after {MAX_AXFR_LINES_PRINT} lines)")
                            return True, zone_lines
            if not zone_lines:
                return True, ["(AXFR succeeded but yielded no printable records)"]
            return True, zone_lines

        except dns.xfr.TransferError as e:
            return False, f"TransferError: {e}"
        except dns.exception.FormError:
            return False, "FormError (bad response / refused)"
        except dns.exception.Timeout:
            last_err = f"Timeout after {AXFR_TIMEOUT}s"
        except socket.gaierror as e:
            last_err = f"Socket/GAI error: {e}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.4)
    return False, last_err or "AXFR failed (unknown reason)"


def attempt_axfr_with_fallback(ns_host, domain):
    ips = resolve_ips(ns_host)
    tried_targets = []

    for ip in ips:
        tried_targets.append(ip)
        ok, info = attempt_axfr_dnspython(ip, domain)
        if ok:
            return True, {"method": "dnspython", "target": ip, "zone": info}

    tried_targets.append(ns_host)
    ok, info = attempt_axfr_dnspython(ns_host, domain)
    if ok:
        return True, {"method": "dnspython", "target": ns_host, "zone": info}

    # dig fallback
    dig_path = shutil.which("dig")
    if dig_path:
        try:
            cmd = [dig_path, f"@{ns_host}", domain, "AXFR", "+tcp", "+noall", "+answer"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=AXFR_TIMEOUT + 4)
            out = proc.stdout.strip()
            err = proc.stderr.strip()
            if out:
                lower = out.lower()
                if any(sub in lower for sub in ("transfer failed", "connection timed out", "xfr failed", "connection refused")):
                    return False, f"dig: transfer failed ({out.splitlines()[0][:200]})"
                zone_lines = [line for line in out.splitlines() if line.strip()]
                if zone_lines:
                    return True, {"method": "dig", "target": ns_host, "zone": zone_lines}
            if err:
                return False, f"dig error: {err}"
            return False, "dig present but returned no AXFR output"
        except subprocess.TimeoutExpired:
            return False, "dig invocation timed out"
        except Exception as e:
            return False, f"dig fallback failed: {e}"

    return False, f"AXFR not allowed or unreachable on tried targets: {tried_targets}"


def pretty_print_enum(domain):
    print(f"\nDNS enumeration for: {domain}\n{'=' * (18 + len(domain))}\n")
    for rtype in COMMON_RECORD_TYPES:
        recs = query_records(domain, rtype)
        print(f"[{rtype}] ({len(recs)}):")
        if recs:
            for r in recs:
                print(f"  - {r}")
        else:
            print("  - (none)")
    print()
    ns_list = get_nameservers(domain)
    print(f"NS servers ({len(ns_list)}):")
    for n in ns_list:
        print(f"  - {n}")
    print()
    return ns_list


def prompt_yes_no(prompt_text):
    try:
        while True:
            ans = input(prompt_text + " (y/n): ").strip().lower()
            if ans in ("y", "n"):
                return ans == "y"
            print("Please enter 'y' or 'n'.")
    except (KeyboardInterrupt, EOFError):
        print()
        return False


def main():
    parser = argparse.ArgumentParser(description="DNS enumeration + AXFR detection (v2)")
    parser.add_argument("domain", help="Target domain (example.com)")
    args = parser.parse_args()

    domain = args.domain.strip().rstrip(".")
    ns_list = pretty_print_enum(domain)

    if not ns_list:
        print("[!] No NS records found — cannot test AXFR.")
        return

    print("Zone transfer (AXFR) tests...")
    print("-" * 70)
    any_axfr_allowed = False
    for ns in ns_list:
        print(f"\n[*] Testing NS: {ns}")
        ok, info = attempt_axfr_with_fallback(ns, domain)
        if ok:
            any_axfr_allowed = True
            method = info.get("method")
            target = info.get("target")
            print(f"  => AXFR ALLOWED via {method} on {target} ✔")
            show = prompt_yes_no("  Show the transferred zone records now?")
            if show:
                zone = info.get("zone", [])
                print(f"  --- Zone dump (first {MAX_AXFR_LINES_PRINT} lines):")
                for i, line in enumerate(zone):
                    if i >= MAX_AXFR_LINES_PRINT:
                        print("    ... (truncated)")
                        break
                    print("    " + line)
            else:
                print("  (Skipped displaying zone records.)")
        else:
            print(f"  => AXFR NOT allowed (reason: {info})")

    if not any_axfr_allowed:
        print("\n[!] No authoritative server allowed AXFR from this host (or all attempts were refused / timed out).")
    else:
        print("\n[!] At least one server allowed AXFR — treat as critical.")

if __name__ == "__main__":
    main()

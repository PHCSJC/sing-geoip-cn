#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Build geoip-cn rule-set for sing-box (IPv4 only).

Aggregates the five public China-IP sources that
alecthw/mmdb_china_ip_list uses, plus official APNIC delegated CN IPv4
allocations and IPdeny CN zone, then compiles the result into
sing-box native binary rule-set format (.srs).

Sources (IPv4 only, IPv6 variants intentionally skipped):
  1. 17mon/china_ip_list            china_ip_list.txt          [trusted]
  2. metowolf/iplist (纯真 CN)       special/china.txt          [trusted]
  3. ispip.clang.cn (Clang.CN)      all_cn.txt                 [clang, trust-filtered]
  4. gaoyifan/china-operator-ip      ip-lists/china.txt         [trusted]
  5. blackmatrix7/ios_rule_script    Cloud/CloudCN/CloudCN.list [trusted]
  6. APNIC delegated-apnic-latest    CN|ipv4                    [optional_trusted]
  7. ipdeny.com                      countries/cn.zone          [optional_trusted]

Outputs:
  dist/geoip-cn.srs    sing-box binary rule-set
  dist/geoip-cn.txt    plain CIDR list, one per line
  dist/version         build timestamp (UTC, YYYYMMDDHHMM)
"""

import ipaddress
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

SOURCES = [
    ("china_ip_list.txt", "plain",
     "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt",
     "trusted"),
    ("chunzhen_cn.txt", "plain",
     "https://raw.githubusercontent.com/metowolf/iplist/master/data/special/china.txt",
     "trusted"),
    ("clang_cn.txt", "plain",
     "https://ispip.clang.cn/all_cn.txt",
     "clang"),
    ("china_operator.txt", "plain",
     "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
     "trusted"),
    ("cloud_cn.list", "clash",
     "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Cloud/CloudCN/CloudCN.list",
     "trusted"),
    ("apnic_cn.txt", "apnic",
     "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest",
     "optional_trusted"),
    ("ipdeny_cn.zone", "plain",
     "https://www.ipdeny.com/ipblocks/data/countries/cn.zone",
     "optional_trusted"),
]

# Safety guards: refuse to publish if coverage collapses/explodes or benchmark IPs regress.
MIN_TOTAL_IPS = 300_000_000
MAX_TOTAL_IPS = 450_000_000
MIN_CIDRS = 5_000
MUST_HIT_IPS = [
    "119.29.29.29",
    "223.5.5.5",
    "110.242.69.21",
]
MUST_MISS_IPS = [
    "8.8.8.8",
    "1.1.1.1",
    "9.9.9.9",
    "104.16.124.96",
    "104.21.70.10",
    "172.67.217.175",
    "142.251.34.78",
    "142.251.152.119",
    "140.82.112.22",
    "151.101.0.81",
    "20.205.243.166",
    # Clang.CN false positives regression guard
    "162.222.90.70",
    "5.255.61.1",
    "31.222.234.1",
    "77.216.50.1",
    "94.118.188.1",
]

UA = {"User-Agent": "sing-geoip-cn-builder/1.3 (+https://github.com/PHCSJC/sing-geoip-cn)"}
CACHE = "cache"
DIST = "dist"


def log(msg):
    print(msg, flush=True)


def fetch(url, dest, attempts=3):
    last = None
    for i in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=180) as r:
                data = r.read()
            if not data:
                raise ValueError("empty response")
            with open(dest, "wb") as f:
                f.write(data)
            log("  fetched %-22s %9d bytes" % (os.path.basename(dest), len(data)))
            return True
        except Exception as e:
            last = e
            log("  retry %d/%d %s: %s" % (i, attempts, os.path.basename(dest), e))
    log("  FAILED  %-22s %s" % (os.path.basename(dest), last))
    return False


def parse(path, kind):
    nets = []
    bad = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if kind == "apnic":
                parts = s.split("|")
                if len(parts) < 7 or parts[1] != "CN" or parts[2] != "ipv4":
                    continue
                try:
                    start = int(ipaddress.IPv4Address(parts[3]))
                    cnt = int(parts[4])
                    if cnt <= 0:
                        continue
                    end = min(start + cnt - 1, 0xFFFFFFFF)
                    nets.extend(ipaddress.summarize_address_range(
                        ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)))
                except ValueError:
                    bad += 1
                continue
            if kind == "clash":
                if s.startswith("IP-CIDR,"):
                    s = s[len("IP-CIDR,"):].split(",")[0].strip()
                else:
                    continue
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                bad += 1
                continue
            if net.version != 4:
                continue
            nets.append(net)
    if bad:
        log("  note: %d unparseable lines in %s" % (bad, os.path.basename(path)))
    return nets


def to_ranges(nets):
    """Collapse networks into a sorted list of inclusive integer ranges."""
    rs = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
    merged = []
    for s, e in rs:
        if merged and s <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def subtract(ranges_a, ranges_b):
    """Return the parts of ranges_a not covered by ranges_b (two-pointer O(N+M))."""
    out = []
    j = 0
    nb = len(ranges_b)
    for s, e in ranges_a:
        cur = s
        while j < nb and ranges_b[j][1] < cur:
            j += 1
        k = j
        while k < nb and ranges_b[k][0] <= e:
            bs, be = ranges_b[k]
            if bs > cur:
                out.append((cur, min(bs - 1, e)))
            cur = max(cur, be + 1)
            if cur > e:
                break
            k += 1
        if cur <= e:
            out.append((cur, e))
    return out


def ranges_to_networks(ranges):
    """Expand integer ranges back into minimal CIDR networks."""
    nets = []
    for s, e in ranges:
        nets.extend(ipaddress.summarize_address_range(
            ipaddress.IPv4Address(s), ipaddress.IPv4Address(e)))
    return list(ipaddress.collapse_addresses(nets))


def contains_ip(ranges, ip_str):
    v = int(ipaddress.IPv4Address(ip_str))
    lo, hi = 0, len(ranges) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = ranges[mid]
        if v < s:
            hi = mid - 1
        elif v > e:
            lo = mid + 1
        else:
            return True
    return False


def main():
    os.makedirs(CACHE, exist_ok=True)
    os.makedirs(DIST, exist_ok=True)

    trusted_nets = []
    clang_nets = []
    failed_trusted = []
    failed_other = []

    log("== downloading sources ==")
    for name, kind, url, trust in SOURCES:
        path = os.path.join(CACHE, name)
        ok = fetch(url, path)
        if not ok:
            if os.path.exists(path):
                log("  -> using previously cached copy")
            else:
                if trust == "trusted":
                    failed_trusted.append(name)
                else:
                    failed_other.append(name)
                continue
        nets = parse(path, kind)
        log("  parsed  %-22s %5d IPv4 networks [%s]" % (name, len(nets), trust))
        if not nets:
            if trust == "trusted":
                failed_trusted.append(name + " (empty)")
            else:
                failed_other.append(name + " (empty)")
            continue
        if trust == "clang":
            clang_nets.extend(nets)
        else:
            trusted_nets.extend(nets)

    if failed_trusted:
        log("ERROR: missing trusted source(s) with no cache: %s" % ", ".join(failed_trusted))
        log("Aborting to avoid committing a degraded geoip-cn rule-set.")
        return 1
    if not trusted_nets and not clang_nets:
        log("ERROR: no networks parsed at all")
        return 1
    if failed_other:
        log("WARN: optional source(s) unavailable: %s" % ", ".join(failed_other))

    log("")
    log("== applying Clang.CN trust filter ==")
    if clang_nets and trusted_nets:
        r_trusted = to_ranges(trusted_nets)
        r_clang = to_ranges(clang_nets)
        clang_only = subtract(r_clang, r_trusted)

        kept_clang = subtract(r_clang, clang_only)
        clang_kept = ranges_to_networks(kept_clang)
        clang_dropped = ranges_to_networks(clang_only)

        dropped_addrs = sum(n.num_addresses for n in clang_dropped)
        log("  clang.cn entries          : %d" % len(clang_nets))
        log("  clang.cn kept (corroborated): %d networks" % len(clang_kept))
        log("  clang.cn dropped (only src) : %d networks / %d addresses"
            % (len(clang_dropped), dropped_addrs))
        clang_nets = clang_kept
    else:
        log("  skipped (clang or trusted source unavailable)")

    log("")
    log("== merging ==")
    all_nets = trusted_nets + clang_nets
    merged = list(ipaddress.collapse_addresses(all_nets))
    merged.sort(key=lambda n: (int(n.network_address), n.prefixlen))
    merged_ranges = to_ranges(merged)

    total = sum(n.num_addresses for n in merged)
    log("  raw entries     : %d" % len(all_nets))
    log("  after collapse  : %d" % len(merged))
    log("  address coverage: %d (%.2f 亿)" % (total, total / 1e8))

    log("")
    log("== safety assertions ==")
    if total < MIN_TOTAL_IPS or total > MAX_TOTAL_IPS:
        log("ERROR: total IPv4 count %d outside safe range [%d, %d]" % (total, MIN_TOTAL_IPS, MAX_TOTAL_IPS))
        return 1
    if len(merged) < MIN_CIDRS:
        log("ERROR: CIDR count %d below minimum %d" % (len(merged), MIN_CIDRS))
        return 1
    for ip in MUST_HIT_IPS:
        if not contains_ip(merged_ranges, ip):
            log("ERROR: must-hit China IP missing: %s" % ip)
            return 1
    for ip in MUST_MISS_IPS:
        if contains_ip(merged_ranges, ip):
            log("ERROR: must-miss foreign/proxy IP included: %s" % ip)
            return 1
    log("  all safety assertions passed (%d hit, %d miss)" % (len(MUST_HIT_IPS), len(MUST_MISS_IPS)))

    cidrs = [str(n) for n in merged]

    txt_path = os.path.join(DIST, "geoip-cn.txt")
    with open(txt_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(cidrs) + "\n")
    log("  wrote %s" % txt_path)

    src = {"version": 3, "rules": [{"ip_cidr": cidrs}]}
    src_path = os.path.join(CACHE, "rule-set-src.json")
    with open(src_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(src, f, ensure_ascii=False, separators=(",", ":"))
    log("  wrote %s" % src_path)

    ver = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    with open(os.path.join(DIST, "version"), "w", encoding="utf-8", newline="\n") as f:
        f.write(ver + "\n")
    log("  version: %s" % ver)

    return 0


if __name__ == "__main__":
    sys.exit(main())

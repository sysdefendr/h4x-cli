#!/usr/bin/env python3
"""VirusTotal subdomain enumeration and CIDR-scoped DNS export."""
import argparse
import csv
import ipaddress
import json
import os
import re
import socket
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

BASE = 'https://www.virustotal.com/api/v3/domains/'

def parser():
    p = argparse.ArgumentParser(description='Export VirusTotal subdomains and current DNS IPs with CIDR scope flags.')
    p.add_argument('-d', '--domain', required=True, help='Root domain to enumerate')
    p.add_argument('-s', '--scope', action='append', default=[], help='CIDR, IPv4/IPv6 address, or comma-separated CIDRs; repeatable')
    p.add_argument('-f', '--scope-file', help='Text file containing CIDRs, one per line; # comments allowed')
    p.add_argument('-o', '--output', help='CSV output path (default: <domain>-vt-subs.csv)')
    p.add_argument('--api-key', help='VirusTotal API key; prefer VT_API_KEY environment variable')
    p.add_argument('--max-pages', type=int, default=100, help='Maximum VT result pages (default: 100)')
    p.add_argument('--delay', type=float, default=0, help='Seconds between VT requests (default: 0)')
    return p

def valid_domain(value):
    name = value.strip().rstrip('.').lower()
    if len(name) > 253 or not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', name):
        raise ValueError('Expected a DNS domain such as example.com')
    if any(len(label) > 63 or label.startswith('-') or label.endswith('-') for label in name.split('.')):
        raise ValueError('Invalid DNS label')
    return name

def load_scope(args):
    entries = []
    for entry in args.scope:
        entries.extend(entry.split(','))
    if args.scope_file:
        for line in Path(args.scope_file).read_text(encoding='utf-8').splitlines():
            entries.extend(line.split('#', 1)[0].split(','))
    values = [x.strip() for x in entries if x.strip()]
    if not values:
        raise ValueError('Supply --scope and/or --scope-file with at least one CIDR')
    return [ipaddress.ip_network(value, strict=False) for value in values]

def fetch_page(domain, key, cursor):
    params = {'limit': '40'}
    if cursor:
        params['cursor'] = cursor
    url = BASE + quote(domain, safe='') + '/subdomains?' + urlencode(params)
    req = Request(url, headers={'x-apikey': key, 'Accept': 'application/json', 'User-Agent': 'h4x-cli-vt-subs/1.0'})
    try:
        with urlopen(req, timeout=30) as response:
            return json.load(response)
    except HTTPError as exc:
        reason = {401: 'Invalid API key', 403: 'API plan or permissions do not allow this request', 429: 'VirusTotal rate limit exceeded'}.get(exc.code, f'HTTP {exc.code}')
        raise RuntimeError(f'VirusTotal request failed: {reason}') from exc
    except (URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f'VirusTotal request failed: {exc}') from exc

def discover(domain, key, max_pages, delay):
    found = set()
    cursor = None
    seen_cursors = set()
    for page in range(max_pages):
        result = fetch_page(domain, key, cursor)
        for item in result.get('data', []):
            value = str(item.get('id', '')).lower().rstrip('.')
            if value.endswith('.' + domain):
                try:
                    found.add(valid_domain(value))
                except ValueError:
                    continue
        new_cursor = result.get('meta', {}).get('cursor')
        if not new_cursor or new_cursor == cursor or new_cursor in seen_cursors:
            return sorted(found), False
        seen_cursors.add(new_cursor)
        cursor = new_cursor
        if delay:
            time.sleep(delay)
    return sorted(found), True

def resolve(domain):
    try:
        infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        return sorted({str(ipaddress.ip_address(info[4][0])) for info in infos}, key=lambda ip: (ipaddress.ip_address(ip).version, int(ipaddress.ip_address(ip))))
    except (socket.gaierror, OSError):
        return []

def csv_safe(value):
    # Prevent spreadsheet formula interpretation if a value is ever malformed.
    return "'" + value if value.startswith(('=', '+', '-', '@')) else value

def main():
    args = parser().parse_args()
    try:
        domain = valid_domain(args.domain)
        networks = load_scope(args)
        if args.max_pages < 1 or args.max_pages > 10000 or args.delay < 0 or args.delay > 3600:
            raise ValueError('--max-pages must be 1..10000 and --delay must be 0..3600')
        key = args.api_key or os.environ.get('VT_API_KEY')
        if not key:
            raise ValueError('Set VT_API_KEY or provide --api-key')
        domains, truncated = discover(domain, key, args.max_pages, args.delay)
        output = Path(args.output or f'{domain}-vt-subs.csv')
        rows = []
        unresolved = 0
        for subdomain in domains:
            ips = resolve(subdomain)
            if not ips:
                unresolved += 1
                rows.append((csv_safe(subdomain), '', 'false'))
            for ip in ips:
                inside = any(ipaddress.ip_address(ip) in network for network in networks)
                rows.append((csv_safe(subdomain), ip, str(inside).lower()))
        with output.open('w', newline='', encoding='utf-8') as handle:
            writer = csv.writer(handle)
            writer.writerow(('Domains', 'IPs', 'In-Scope'))
            writer.writerows(rows)
        print(f'Wrote {len(rows)} rows from {len(domains)} subdomains to {output}')
        if unresolved:
            print(f'Note: {unresolved} subdomains did not resolve; these have empty IPs and In-Scope=false.', file=sys.stderr)
        if truncated:
            print('Warning: pagination limit reached; results may be incomplete.', file=sys.stderr)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())

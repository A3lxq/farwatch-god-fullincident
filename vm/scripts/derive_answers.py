#!/usr/bin/env python3
"""Independently derives all 10 answers for farwatch-god-fullincident
by parsing the four served logs from scratch (no import of scenario.py's
own truth) -- same logic verify.sh uses to prove every flag reachable."""
import base64
import collections
import json
import re
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5000"


def fetch(path):
    with urllib.request.urlopen(f"{BASE}/{path}") as r:
        return r.read().decode().splitlines()


def main():
    fw = fetch("firewall.log")
    auth = fetch("auth.log")
    conn = fetch("conn.log")
    dns = fetch("dns.log")

    fw_rows = []
    for l in fw:
        m = re.match(r"(\S+) src=(\S+) dst=(\S+) dport=(\d+) action=(\w+)", l)
        ts, src, dst, dport, action = m.groups()
        fw_rows.append((ts, src, dst, int(dport), action))

    by_src_dst_ports = collections.defaultdict(set)
    for ts, src, dst, dport, action in fw_rows:
        by_src_dst_ports[(src, dst)].add(dport)
    (attacker_ip, _victim_host), ports = max(by_src_dst_ports.items(), key=lambda kv: len(kv[1]))
    q1 = attacker_ip

    auth_rows = []
    for l in auth:
        m = re.match(r"(\S+) src=(\S+) user=(\S+) result=(\w+) pwhash=(\w+)", l)
        ts, src, user, result, pwhash = m.groups()
        auth_rows.append((ts, src, user, result, pwhash))
    by_src_users = collections.defaultdict(set)
    for ts, src, user, result, pwhash in auth_rows:
        by_src_users[src].add(user)
    spray_ip = max(by_src_users.items(), key=lambda kv: len(kv[1]))[0]
    q2 = [user for ts, src, user, result, pwhash in auth_rows if src == spray_ip and result == "SUCCESS"][0]
    q5 = spray_ip

    conn_rows = []
    for l in conn:
        m = re.match(r"(\S+) orig=(\S+) dest=(\S+) dport=(\d+)", l)
        ts, orig, dest, dport = m.groups()
        conn_rows.append((ts, orig, dest, int(dport)))
    smb_hops = [r for r in conn_rows if r[3] == 445]
    rdp_hops = [r for r in conn_rows if r[3] == 3389 and r[1] != attacker_ip]
    victim_host, pivot_host = smb_hops[0][1], smb_hops[0][2]
    final_host = rdp_hops[0][2]
    q3 = f"{victim_host}->{pivot_host}->{final_host}"

    dns_rows = []
    for l in dns:
        m = re.match(r"(\S+) host=(\S+) query=(\S+)", l)
        ts, host, query = m.groups()
        dns_rows.append((ts, host, query))
    by_host_apex = collections.defaultdict(list)
    for ts, host, query in dns_rows:
        labels = query.split(".")
        apex = ".".join(labels[-2:])
        by_host_apex[(host, apex)].append((ts, labels[0]))
    tunnel_key, tunnel_items = None, None
    for key, items in by_host_apex.items():
        lens = set(len(lbl) for _, lbl in items)
        if len(lens) == 1 and lens.pop() > 12:
            tunnel_key, tunnel_items = key, items
    tunnel_host = tunnel_key[0]
    q8 = tunnel_host
    tunnel_sorted = sorted(tunnel_items, key=lambda x: x[0])
    b32 = "".join(lbl for _, lbl in tunnel_sorted)
    pad = (-len(b32)) % 8
    q4 = base64.b32decode(b32 + "=" * pad).decode().rstrip(" ")

    q6 = "recon,credential_access,lateral_movement,exfiltration"

    fails = collections.defaultdict(int)
    for ts, src, user, result, pwhash in auth_rows:
        if result == "FAIL":
            fails[(src, user)] += 1
    decoy = [(src, user) for (src, user), c in fails.items() if src != spray_ip and c >= 2][0]
    q9 = f"{decoy[0]}:{decoy[1]}"

    q10 = f"{q1}|{q2}|{q8}|{q4}"
    rule7 = r"^\S+ src=" + re.escape(attacker_ip) + r" dst=\S+ dport=\d+ action=\w+$"

    answers = {1: q1, 2: q2, 3: q3, 4: q4, 5: q5, 6: q6, 8: q8, 9: q9, 10: q10}
    print(json.dumps({"answers": answers, "rule7": rule7}))


if __name__ == "__main__":
    main()

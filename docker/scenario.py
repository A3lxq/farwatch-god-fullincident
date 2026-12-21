#!/usr/bin/env python3
"""
farwatch-god-fullincident -- the capstone.

One simulated breach, told across FOUR independently-served log
artifacts (firewall, auth, conn, dns) that all share the same
underlying entities. The player must correlate across logs to
reconstruct the kill chain, then (a) submit a structured finding
about it, and (b) submit a detection regex that would have caught
the earliest stage. No live exploitation; everything here is a
static, pre-generated synthetic log.

Shared entities (threaded through every log):
  ATTACKER_IP      -- external IP, does the recon + initial auth abuse
  VICTIM_ACCOUNT   -- the internal account the attacker actually compromises
  VICTIM_HOST      -- the internal workstation IP tied to VICTIM_ACCOUNT
  PIVOT_HOST       -- the internal host VICTIM_HOST pivots to over SMB
  FINAL_HOST       -- the final internal host reached over RDP, which is
                      also the host that performs the DNS-tunnel exfil
  EXFIL_MESSAGE    -- the secret the tunnel leaks, Base32-chunked

Stages, in true chronological order:
  1. recon             -- ATTACKER_IP port-scans the firewall
  2. credential_access  -- ATTACKER_IP password-sprays SSO, lands VICTIM_ACCOUNT
  3. lateral_movement   -- VICTIM_HOST -> PIVOT_HOST (SMB) -> FINAL_HOST (RDP)
  4. exfiltration       -- FINAL_HOST tunnels EXFIL_MESSAGE out over DNS
"""
import base64
import hashlib
import random
from datetime import datetime, timedelta

SEED = 20261221
random.seed(SEED)

BASE_DAY = datetime(2026, 11, 9, 0, 0, 0)

ATTACKER_IP = "203.0.113.66"
DECOY_SCAN_IP = "198.51.100.90"          # noisy but benign health-check poller
VICTIM_ACCOUNT = "staff.okoro"
VICTIM_HOST = "10.7.0.14"
PIVOT_HOST = "10.7.0.41"
FINAL_HOST = "10.7.0.52"
DECOY_AUTH_IP = "203.0.113.5"             # unrelated noisy typo-decoy, red herring

_RAW_MESSAGE = "payroll-export-nov.csv:88MB:uploaded-to-dropsite"
_PAD = (-len(_RAW_MESSAGE)) % 25
EXFIL_MESSAGE = _RAW_MESSAGE + " " * _PAD
TUNNEL_DOMAIN = "cdn-assets-sync.net"
DECOY_DNS_DOMAIN = "telemetry.io"

CHUNK_SIZE = 20


def _ts(offset_seconds: float) -> str:
    return (BASE_DAY + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Stage 1: recon -- firewall.log, reused port-scan signature from noob tier
# ---------------------------------------------------------------------------
def _build_firewall_log():
    lines = []
    common_ports = [80, 443, 53, 22, 25]
    internal_dests = [f"10.7.0.{i}" for i in (10, 11, 12, 13, 14, 15, 20, 30)]

    # background benign traffic, spread across hour 0
    for i in range(120):
        t = random.uniform(0, 3200)
        src = f"10.7.0.{random.randint(60, 90)}"
        dst = random.choice(internal_dests)
        port = random.choice(common_ports)
        lines.append((t, f"{_ts(t)} src={src} dst={dst} dport={port} action=ALLOW"))

    # decoy: noisy single-port health-check poller (not malicious)
    for i in range(60):
        t = 100 + i * 50 + random.uniform(-3, 3)
        lines.append((t, f"{_ts(t)} src={DECOY_SCAN_IP} dst=10.7.0.10 dport=443 action=ALLOW"))

    # real recon: ATTACKER_IP scans 40 distinct ports on VICTIM_HOST, starting
    # earliest of all logged events -- this IS the earliest stage.
    scan_start = 40.0
    scanned_ports = random.sample(range(1, 10000), 40)
    scanned_ports.sort()
    scan_rows = []
    for i, port in enumerate(scanned_ports):
        t = scan_start + i * 1.5 + random.uniform(0, 0.3)
        action = "ALLOW" if port == 3389 else "DENY"
        scan_rows.append((t, f"{_ts(t)} src={ATTACKER_IP} dst={VICTIM_HOST} dport={port} action={action}"))
    lines.extend(scan_rows)

    lines.sort(key=lambda r: r[0])
    first_scan_ts = _ts(scan_rows[0][0])
    return "\n".join(l for _, l in lines) + "\n", {
        "attacker_ip": ATTACKER_IP,
        "distinct_ports": len(scanned_ports),
        "open_port": 3389,
        "first_scan_ts": first_scan_ts,
    }


# ---------------------------------------------------------------------------
# Stage 2: credential_access -- auth.log, reused spray signature from
# intermediate tier, but this time the attacker's own source IP is the
# SAME one seen scanning in stage 1 (the cross-log correlation signal).
# ---------------------------------------------------------------------------
def _build_auth_log():
    lines = []
    normal_users = [f"user{i}" for i in range(1, 25) if f"user{i}" != VICTIM_ACCOUNT]

    def pwhash(pw):
        return hashlib.sha256(pw.encode()).hexdigest()[:8]

    for i in range(90):
        t = random.uniform(0, 3200)
        u = random.choice(normal_users)
        src = f"10.7.0.{random.randint(60, 90)}"
        lines.append((t, f"{_ts(t)} src={src} user={u} result=SUCCESS pwhash={pwhash('n/a-'+u)}"))

    # unrelated red-herring: a real employee mistyping their own password
    # twice then succeeding -- same IP throughout, nothing to do with the
    # breach. Exists purely so "any failed login from one IP" isn't itself
    # the signal.
    typo_t = 500.0
    typo_user = "user.mnelson"
    for i in range(2):
        t = typo_t + i * 4
        lines.append((t, f"{_ts(t)} src={DECOY_AUTH_IP} user={typo_user} result=FAIL pwhash={pwhash('oops'+str(i))}"))
    lines.append((typo_t + 9, f"{_ts(typo_t+9)} src={DECOY_AUTH_IP} user={typo_user} result=SUCCESS pwhash={pwhash('realpw')}"))

    # real spray: ATTACKER_IP (same IP as the port scan) tries 18 distinct
    # staff.* usernames against 3 reused passwords, starting AFTER the scan
    # finished recon, succeeding against VICTIM_ACCOUNT.
    spray_start = 900.0
    spray_targets = [VICTIM_ACCOUNT] + [f"staff.user{i}" for i in range(1, 18)]
    random.shuffle(spray_targets)
    passwords = ["Welcome01!", "Summer2026", "P@ssword1"]
    success_row = None
    for i, u in enumerate(spray_targets):
        t = spray_start + i * 11 + random.uniform(0, 2)
        pw = random.choice(passwords)
        if u == VICTIM_ACCOUNT:
            pw = "Welcome01!"
            lines.append((t, f"{_ts(t)} src={ATTACKER_IP} user={u} result=SUCCESS pwhash={pwhash(pw)}"))
            success_row = t
        else:
            lines.append((t, f"{_ts(t)} src={ATTACKER_IP} user={u} result=FAIL pwhash={pwhash(pw)}"))

    lines.sort(key=lambda r: r[0])
    return "\n".join(l for _, l in lines) + "\n", {
        "attacker_ip": ATTACKER_IP,
        "victim_account": VICTIM_ACCOUNT,
        "success_ts": _ts(success_row),
        "distinct_usernames_tried": len(spray_targets),
    }


# ---------------------------------------------------------------------------
# Stage 3: lateral_movement -- conn.log, reused chain signature from expert
# tier, except the chain now starts from VICTIM_HOST (not an external IP --
# the attacker already has a foothold from stage 2) rather than from the
# internet directly.
# ---------------------------------------------------------------------------
def _build_conn_log():
    lines = []
    internal_hosts = [f"10.7.0.{i}" for i in range(10, 40)]
    common_ports = [80, 443, 53, 25, 8080, 3306]

    for i in range(80):
        t = random.uniform(0, 3200)
        src = random.choice(internal_hosts)
        dst = random.choice([h for h in internal_hosts if h != src])
        port = random.choice(common_ports)
        lines.append((t, f"{_ts(t)} orig={src} dest={dst} dport={port}"))

    chain_start = 1400.0
    hop1 = (chain_start, f"{_ts(chain_start)} orig={VICTIM_HOST} dest={PIVOT_HOST} dport=445")
    hop2_t = chain_start + 260
    hop2 = (hop2_t, f"{_ts(hop2_t)} orig={PIVOT_HOST} dest={FINAL_HOST} dport=3389")
    lines.append(hop1)
    lines.append(hop2)

    lines.sort(key=lambda r: r[0])
    return "\n".join(l for _, l in lines) + "\n", {
        "victim_host": VICTIM_HOST,
        "pivot_host": PIVOT_HOST,
        "final_host": FINAL_HOST,
        "chain_first_ts": _ts(hop1[0]),
        "chain_last_ts": _ts(hop2[0]),
    }


# ---------------------------------------------------------------------------
# Stage 4: exfiltration -- dns.log, reused tunnel signature from veteran
# tier. Source of the tunnel is FINAL_HOST -- the same host the lateral
# chain ends at.
# ---------------------------------------------------------------------------
def _b32_chunks(msg):
    raw = msg.encode()
    b32 = base64.b32encode(raw).decode().rstrip("=")
    return [b32[i:i + CHUNK_SIZE] for i in range(0, len(b32), CHUNK_SIZE)]


def _build_dns_log():
    lines = []
    apex_domains = ["example.com", "updates.io", "status-check.net", "cloudmetrics.io"]

    for i in range(150):
        t = random.uniform(0, 3200)
        host = f"10.7.0.{random.randint(10, 90)}"
        dom = random.choice(apex_domains)
        label = random.choice(["www", "api", "static", "cdn"])
        lines.append((t, f"{_ts(t)} host={host} query={label}.{dom}"))

    # decoy: busy but benign telemetry domain, short fixed labels
    for i in range(45):
        t = 50 + i * 40 + random.uniform(-2, 2)
        label = random.choice(["ping", "beat", "sync", "v2"])
        lines.append((t, f"{_ts(t)} host=10.7.0.33 query={label}.{DECOY_DNS_DOMAIN}"))

    # real tunnel: FINAL_HOST queries TUNNEL_DOMAIN with Base32 labels,
    # starting after the lateral chain's last hop.
    chunks = _b32_chunks(EXFIL_MESSAGE)
    tunnel_start = 1700.0
    tunnel_rows = []
    for i, chunk in enumerate(chunks):
        t = tunnel_start + i * 6 + random.uniform(0, 1)
        tunnel_rows.append((t, f"{_ts(t)} host={FINAL_HOST} query={chunk}.{TUNNEL_DOMAIN}"))
    lines.extend(tunnel_rows)

    lines.sort(key=lambda r: r[0])
    return "\n".join(l for _, l in lines) + "\n", {
        "final_host": FINAL_HOST,
        "tunnel_domain": TUNNEL_DOMAIN,
        "decoded_message": EXFIL_MESSAGE.rstrip(" "),
        "tunnel_first_ts": _ts(tunnel_rows[0][0]),
        "tunnel_last_ts": _ts(tunnel_rows[-1][0]),
    }


FIREWALL_LOG, FW_TRUTH = _build_firewall_log()
AUTH_LOG, AUTH_TRUTH = _build_auth_log()
CONN_LOG, CONN_TRUTH = _build_conn_log()
DNS_LOG, DNS_TRUTH = _build_dns_log()

# Reference detection regex for stage 1 (recon) -- a rule matching the
# scan traffic's signature: ATTACKER_IP hitting high-numbered destination
# ports from this specific source address pattern (external, non-RFC1918
# looking in this synthetic world: 203.0.113.0/24 is the only "attacker"
# range ever used). Scored the same way master tier scores rules.
REFERENCE_REGEX_STAGE1 = r"^\S+ src=203\.0\.113\.\d+ dst=\S+ dport=\d+ action=\w+$"


def _build_stage1_hidden_test_set():
    """Hidden test set for the stage-1 detection-rule flag (question 7),
    scored the same way master tier scores rules: exact match required
    against malicious (attacker-sourced) vs benign lines, never shown to
    the player as a labeled set."""
    all_lines = FIREWALL_LOG.splitlines()
    pos = [l for l in all_lines if f"src={ATTACKER_IP}" in l]
    neg = [l for l in all_lines if f"src={ATTACKER_IP}" not in l]
    random.shuffle(pos)
    random.shuffle(neg)
    sample_pos = pos[:10]
    sample_neg = neg[:10]
    hidden_lines = sample_pos + sample_neg
    hidden_truth = [True] * len(sample_pos) + [False] * len(sample_neg)
    combined = list(zip(hidden_lines, hidden_truth))
    random.shuffle(combined)
    return [l for l, _ in combined], [t for _, t in combined]


STAGE1_HIDDEN_LINES, STAGE1_HIDDEN_TRUTH = _build_stage1_hidden_test_set()


# Ten Q&A-style flags. Numbers 1-4 are per-stage identification (one per
# log, each requiring reading that stage's artifact); 5 is cross-log
# correlation; 6 is the ordering/timeline synthesis; 7 is the detection
# rule for the earliest stage; 8 is the final-host/exfil correlation;
# 9 is decoy rejection; 10 is the full combined finding string.
QUESTIONS = {
    1: "Stage 1 (recon): which external IP port-scanned an internal host in firewall.log?",
    2: "Stage 2 (credential access): which internal account did the attacker's password spray compromise?",
    3: "Stage 3 (lateral movement): give the full pivot chain as '<victim_host>-><pivot_host>-><final_host>'.",
    4: "Stage 4 (exfiltration): decode the Base32 DNS-tunnel payload to its original message.",
    5: "Correlation: the IP that performed the password spray in auth.log is the SAME IP seen in firewall.log. State that IP.",
    6: "Timeline: submit the 4 stage names in true chronological order, comma-separated (use: recon,credential_access,lateral_movement,exfiltration in whatever order they really occurred).",
    7: "Detection: submit a regex (as used in master tier) that matches every recon line in firewall.log and no benign line.",
    8: "Correlation: the host that performed the DNS tunnel in dns.log is the SAME host that was the final hop of the lateral chain in conn.log. State that host.",
    9: "Decoy rejection: state the internal IP/account pair that LOOKS suspicious (failed logins) in auth.log but is unrelated to the breach -- format '<ip>:<user>'.",
    10: "Full finding: submit '<attacker_ip>|<victim_account>|<final_host>|<decoded_message>' tying the whole incident together.",
}

ANSWERS = {
    1: FW_TRUTH["attacker_ip"],
    2: AUTH_TRUTH["victim_account"],
    3: f"{CONN_TRUTH['victim_host']}->{CONN_TRUTH['pivot_host']}->{CONN_TRUTH['final_host']}",
    4: DNS_TRUTH["decoded_message"],
    5: AUTH_TRUTH["attacker_ip"],
    6: "recon,credential_access,lateral_movement,exfiltration",
    7: None,  # scored dynamically, not string-compared
    8: DNS_TRUTH["final_host"],
    9: f"{DECOY_AUTH_IP}:user.mnelson",
    10: f"{FW_TRUTH['attacker_ip']}|{AUTH_TRUTH['victim_account']}|{DNS_TRUTH['final_host']}|{DNS_TRUTH['decoded_message']}",
}

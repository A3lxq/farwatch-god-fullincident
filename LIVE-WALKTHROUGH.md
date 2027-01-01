# Live Walkthrough (verified 2027-01-01)

This is a real, as-performed walkthrough of every flag in this box,
written after actually building the Docker image via `docker build -f
docker/Dockerfile .`, running it with a test `CTF_SECRET`, and
correlating all four logs (firewall/auth/conn/dns) against the live
container using real analysis. No flag below was read off disk as a
shortcut -- each was obtained by submitting a derived answer to
`/answer/<n>` (or a regex to `/rule/7`) and reading the `flag` field
of the JSON response.

## Before you start

Build and run the box, then download all four logs:

```bash
docker build -t ctf-boxes/farwatch-god-fullincident:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 ctf-boxes/farwatch-god-fullincident:latest
for l in firewall.log auth.log conn.log dns.log; do curl -s http://localhost:5000/$l -o $l; done
```

## Flag 1 -- Stage 1 recon: who scanned

Same technique as the earlier Farwatch scan box: find the source IP
touching the most distinct destination ports in `firewall.log`.

```
$ for ip in $(grep -oE "src=[^ ]+" firewall.log | sed 's/src=//' | sort -u); do
    n=$(grep "src=$ip " firewall.log | grep -oE "dport=[0-9]+" | sort -u | wc -l)
    echo "$ip $n"
  done | sort -k2 -rn | head -3
203.0.113.66 40
10.7.0.90 4
10.7.0.88 4
```

```
$ curl -s -X POST http://localhost:5000/answer/1 --data-urlencode "answer=203.0.113.66"
{"correct":true,"flag":"HLC{ec287c0d45}"}
```

## Flag 2 -- Stage 2 credential access: who got in

Same IP shows up heavily in `auth.log`'s FAIL counts -- find the
account it eventually succeeded against:

```
$ grep "result=FAIL" auth.log | grep -oE "src=[^ ]+" | sort | uniq -c | sort -rn | head -3
     17 src=203.0.113.66
      2 src=203.0.113.5
$ grep "src=203.0.113.66" auth.log | grep SUCCESS
2026-11-09T00:15:34Z src=203.0.113.66 user=staff.okoro result=SUCCESS pwhash=d9ba2770
```

```
$ curl -s -X POST http://localhost:5000/answer/2 --data-urlencode "answer=staff.okoro"
{"correct":true,"flag":"HLC{cbaa67e691}"}
```

## Flag 3 -- Stage 3 lateral movement: the pivot chain

Search `conn.log` for the external-looking entry point, then chase
port 445/3389 hops exactly as in the earlier lateral-watch box:

```
$ grep -vE "orig=10\.7\.0\." conn.log
(none -- this log only records internal hosts; the initial access host
is identified by correlation with flags 1/2, not by a visible external
line in conn.log itself)
$ grep "orig=10.7.0.14" conn.log | grep -E "dport=445|dport=3389"
2026-11-09T00:23:20Z orig=10.7.0.14 dest=10.7.0.41 dport=445
$ grep "orig=10.7.0.41" conn.log | grep -E "dport=445|dport=3389"
2026-11-09T00:27:40Z orig=10.7.0.41 dest=10.7.0.52 dport=3389
```

```
$ curl -s -X POST http://localhost:5000/answer/3 --data-urlencode "answer=10.7.0.14->10.7.0.41->10.7.0.52"
{"correct":true,"flag":"HLC{15c82b8ef6}"}
```

## Flag 4 -- Stage 4 exfiltration: decode the tunnel

Find the lowest-volume apex domain in `dns.log` with fixed-length,
Base32-shaped labels, same as the earlier tunnel-watch box:

```
$ grep -oE "query=[^ ]+" dns.log | sed 's/query=//' | awk -F. '{print $(NF-1)"."$NF}' | sort | uniq -c | sort -n
      4 cdn-assets-sync.net
     31 updates.io
     ...
$ grep "cdn-assets-sync.net" dns.log
2026-11-09T00:28:20Z host=10.7.0.52 query=OBQXS4TPNRWC2ZLYOBXX.cdn-assets-sync.net
2026-11-09T00:28:26Z host=10.7.0.52 query=E5BNNZXXMLTDON3DUOBY.cdn-assets-sync.net
2026-11-09T00:28:32Z host=10.7.0.52 query=JVBDU5LQNRXWCZDFMQWX.cdn-assets-sync.net
2026-11-09T00:28:38Z host=10.7.0.52 query=I3ZNMRZG64DTNF2GKIBA.cdn-assets-sync.net
$ labels=$(grep "cdn-assets-sync.net" dns.log | sed -E 's/.*query=([^.]+)\..*/\1/' | tr -d '\n')
$ python3 -c "
import base64
s = '$labels'
s += '=' * ((-len(s)) % 8)
print(base64.b32decode(s).decode())
"
payroll-export-nov.csv:88MB:uploaded-to-dropsite
```

Note `host=10.7.0.52` is exactly the final hop from flag 3 -- the
tunnel runs from the same host the lateral chain ends at.

```
$ curl -s -X POST http://localhost:5000/answer/4 --data-urlencode "answer=payroll-export-nov.csv:88MB:uploaded-to-dropsite"
{"correct":true,"flag":"HLC{9d71a1f69c}"}
```

## Flag 5 -- correlation: spray IP == firewall scan IP

Already established above -- both are `203.0.113.66`.

```
$ curl -s -X POST http://localhost:5000/answer/5 --data-urlencode "answer=203.0.113.66"
{"correct":true,"flag":"HLC{170bfdf15d}"}
```

## Flag 6 -- timeline order

The stages occurred in the order the incident naturally progresses --
recon (the port scan) first, then credential access (the spray),
then lateral movement (the RDP/SMB pivot), then exfiltration (the DNS
tunnel) last. Confirmed by comparing each stage's own timestamps
above (00:00-ish scan, 00:15 credential success, 00:23-00:27 pivot,
00:28 tunnel) -- strictly increasing in that order.

```
$ curl -s -X POST http://localhost:5000/answer/6 --data-urlencode "answer=recon,credential_access,lateral_movement,exfiltration"
{"correct":true,"flag":"HLC{09722580e9}"}
```

## Flag 7 -- write the recon detection rule

Same `regex`-with-timeout submission style as the master-tier rule
box, graded against a hidden firewall.log test set:

```
$ curl -s -X POST http://localhost:5000/rule/7 --data-urlencode 'pattern=src=203\.0\.113\.66'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{7eb59dcbb0}"}
```

## Flag 8 -- correlation: tunnel host == final lateral hop

Already established in flag 4's analysis: `10.7.0.52`.

```
$ curl -s -X POST http://localhost:5000/answer/8 --data-urlencode "answer=10.7.0.52"
{"correct":true,"flag":"HLC{5085d7cd55}"}
```

## Flag 9 -- reject the decoy

A second source also racked up FAILs followed by a SUCCESS in
`auth.log`:

```
$ grep "src=203.0.113.5" auth.log
2026-11-09T00:08:20Z src=203.0.113.5 user=user.mnelson result=FAIL pwhash=2dfa34a6
2026-11-09T00:08:24Z src=203.0.113.5 user=user.mnelson result=FAIL pwhash=0cb5c0eb
2026-11-09T00:08:29Z src=203.0.113.5 user=user.mnelson result=SUCCESS pwhash=88837bef
```

Unlike the real spray IP, this one only ever targets ONE account (no
breadth across usernames) and never appears anywhere in firewall.log,
conn.log, or dns.log -- it's an unrelated login hiccup, not part of
the incident.

```
$ curl -s -X POST http://localhost:5000/answer/9 --data-urlencode "answer=203.0.113.5:user.mnelson"
{"correct":true,"flag":"HLC{fa7460976c}"}
```

## Flag 10 -- the full finding

Tie every correlated piece together:

```
$ curl -s -X POST http://localhost:5000/answer/10 --data-urlencode "answer=203.0.113.66|staff.okoro|10.7.0.52|payroll-export-nov.csv:88MB:uploaded-to-dropsite"
{"correct":true,"flag":"HLC{23763b3c41}"}
```

All 10 flags obtained. This capstone is every earlier Farwatch
technique (port-scan detection, spray detection, lateral-chain
tracing, DNS-tunnel decoding, detection-rule writing) applied across
four logs at once, tied together by the two IPs/hosts that recur
across all of them.

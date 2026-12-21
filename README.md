# farwatch-god-fullincident

Farwatch's capstone (God tier). One simulated breach, told across four
independently-served log artifacts that share entities across logs: a
port scan, a password spray, a lateral-movement chain, and a DNS
tunnel, all tied to the same attacker IP, compromised account, and
pivot hosts. No live exploitation -- everything served is a static,
pre-generated synthetic log, read-only.

The player must correlate across all four logs to reconstruct the
full kill chain, then submit:

- 6 identification/correlation answers (one per stage, plus two
  cross-log correlations and a decoy-rejection check),
- a chronological-ordering answer,
- a detection regex that would have caught the *earliest* stage
  (recon), scored against a hidden test set the same sandboxed way
  master tier scores rules (the `regex` package's native timeout --
  never `eval()`, never dynamic code execution on player input),
- a final synthesis finding tying attacker IP, compromised account,
  final host, and decoded exfil payload together in one string.

10 scoring flags total.

## Run

```
docker build -t farwatch-god-fullincident -f docker/Dockerfile .
docker run -p 5000:5000 -e CTF_SECRET=<your-secret> farwatch-god-fullincident
```

Then browse to `http://localhost:5000/`. The four logs are served at
`/firewall.log`, `/auth.log`, `/conn.log`, `/dns.log`.

## Flags

Flags are `HLC{...}`, derived per-deployment as
`HMAC-SHA256(secret, "farwatch-god-fullincident:<n>")[:10]` for
`n` in 1..10. See `flags/generate_flags.py`.

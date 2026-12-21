#!/usr/bin/env python3
"""Farwatch -- God tier: Full Incident. The capstone. Serves four
correlated log artifacts (firewall/auth/conn/dns) from one simulated
breach. Flags 1-6 and 8-10 are exact-string findings; flag 7 is a
detection-rule submission scored against a hidden test set (same
sandboxed, thread-safe `regex`-with-timeout approach as master tier --
never eval(), never dynamic code execution on player input)."""
import os
import sys

import regex
from flask import Flask, jsonify, render_template, request

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

import scenario  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


app = Flask(__name__)

MAX_PATTERN_LEN = 300
MATCH_TIMEOUT_SECONDS = 2.0

LOGS = {
    "firewall.log": scenario.FIREWALL_LOG,
    "auth.log": scenario.AUTH_LOG,
    "conn.log": scenario.CONN_LOG,
    "dns.log": scenario.DNS_LOG,
}


def _normalize(s: str) -> str:
    return " ".join(s.strip().lower().split())


def score_rule_stage1(pattern: str):
    if len(pattern) > MAX_PATTERN_LEN:
        return False, "pattern too long"
    try:
        compiled = regex.compile(pattern)
    except regex.error as e:
        return False, f"invalid regex: {e}"

    lines = scenario.STAGE1_HIDDEN_LINES
    truth = scenario.STAGE1_HIDDEN_TRUTH
    try:
        matched = [bool(compiled.search(line, timeout=MATCH_TIMEOUT_SECONDS)) for line in lines]
    except TimeoutError:
        return False, "pattern took too long to evaluate -- simplify it"

    if matched == truth:
        return True, "exact match against the hidden test set"
    false_pos = sum(1 for m, t in zip(matched, truth) if m and not t)
    false_neg = sum(1 for m, t in zip(matched, truth) if not m and t)
    return False, f"{false_pos} false positive(s), {false_neg} false negative(s) on the hidden test set"


@app.route("/")
def index():
    return render_template("index.html", questions=scenario.QUESTIONS, logs=list(LOGS.keys()))


@app.route("/<logname>")
def serve_log(logname):
    if logname not in LOGS:
        return jsonify({"error": "no such log"}), 404
    return LOGS[logname], 200, {"Content-Type": "text/plain"}


@app.route("/answer/<int:n>", methods=["POST"])
def submit_answer(n):
    if n == 7:
        return jsonify({"error": "question 7 is submitted via /rule/7"}), 400
    if n not in scenario.ANSWERS:
        return jsonify({"error": "no such question"}), 404
    submitted = request.form.get("answer", "")
    if _normalize(submitted) == _normalize(scenario.ANSWERS[n]):
        return jsonify({"correct": True, "flag": flag(n)})
    return jsonify({"correct": False})


@app.route("/rule/7", methods=["POST"])
def submit_rule7():
    pattern = request.form.get("pattern", "")
    ok, detail = score_rule_stage1(pattern)
    if ok:
        return jsonify({"correct": True, "flag": flag(7), "detail": detail})
    return jsonify({"correct": False, "detail": detail})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

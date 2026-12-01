#!/usr/bin/env python3
"""classify(): which error logs start an investigation. A real-quota 429 must not (probing it only
costs the account another 429); a fake 429 must, also when another attempt in the same log ran out of quota.
usage: classify_test.py   (exit code 0 = all checks passed)"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cpa_guard as cg  # noqa: E402

FAKE = '{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}'
REAL = ('{"error":{"code":429,"message":"Individual quota reached. Please upgrade your subscription to increase your '
        'limits. Resets in 56h46m27s.","status":"RESOURCE_EXHAUSTED","details":[{"reason":"QUOTA_EXHAUSTED"}]}}')
BODY = json.dumps({"model": "gemini-3.8-flash-high", "messages": [{"role": "system", "content": "You are X."},
                                                                  {"role": "user", "content": "hi"}]})


def kind(*responses):
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
        fh.write("=== REQUEST INFO ===\nURL: /v1/chat/completions\n=== HEADERS ===\nUser-Agent: test\n"
                 "=== REQUEST BODY ===\n" + BODY + "\n=== RESPONSE ===\nStatus: 429\n" + "\n".join(responses) + "\n")
    try:
        return cg.classify(fh.name)[0]
    finally:
        os.remove(fh.name)


failed = 0
for name, got, want in [
    ("fake 429 (prompt filter): investigate", kind(FAKE), "fake429"),
    ("real quota used up: skip", kind(REAL), None),
    ("one attempt out of quota, the other a fake 429: investigate", kind(REAL, FAKE), "fake429"),
]:
    ok = got == want
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" (got {got}, want {want})"))
print("ALL PASSED" if not failed else f"{failed} FAILED")
sys.exit(1 if failed else 0)

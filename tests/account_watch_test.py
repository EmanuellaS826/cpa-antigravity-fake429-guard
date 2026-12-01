#!/usr/bin/env python3
"""Account watch: ban / quota / all-accounts-out / recovery pushes, each sent once.
The management API is replaced by a dict, so no CPA and no network are needed.
usage: account_watch_test.py   (exit code 0 = all checks passed)"""
import argparse
import contextlib
import io
import os
import shutil
import sys
import tempfile
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import cpa_guard as cg  # noqa: E402
import find_trigger as ft  # noqa: E402

D = os.path.join(tempfile.gettempdir(), "cpa-guard-tests", "account-watch")
shutil.rmtree(D, ignore_errors=True)
for s in ("cpa", "logs", "state"):
    os.makedirs(os.path.join(D, s))
open(f"{D}/cpa/config.yaml", "w").write('api-keys:\n  - "k1"\n')
for k in ("BARK_URL", "SMTP_HOST"):
    os.environ.pop(k, None)
os.environ.update(CPA_API_KEY="k1", CPA_MGMT_KEY="m1")
ns = argparse.Namespace(cpa_dir=f"{D}/cpa", log_dir=f"{D}/logs", state_dir=f"{D}/state", base="http://127.0.0.1:1",
                        model_regex="^gemini-", hourly_budget=10, daily_budget=24, max_requests=30, candidates=3,
                        pause=0, cooldown_wait=0, reload_wait=0, rewrite_model="", poll=1, account_poll=300,
                        unban_check="00:00,06:00", unban_tz="Asia/Singapore",
                        notify_cmd="", no_apply=False, dry_run=False, once=None, status=False, resume=False)
g = cg.Guard(ns)

NOW = time.time()


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + ".123456789Z"


def cd(model, hours):
    return {"scope": "model", "model_key": model, "reason": "quota", "retry_at": iso(NOW + hours * 3600)}


ACC = {
    "a": {"id": "ag-a.json", "label": "a@x", "provider": "antigravity", "cooldowns": []},
    "b": {"id": "ag-b.json", "label": "b@x", "provider": "antigravity", "cooldowns": []},
    "c": {"id": "ag-c.json", "label": "c@x", "provider": "antigravity", "cooldowns": []},
    "ban": {"id": "ag-ban.json", "label": "ban@x", "provider": "antigravity", "disabled": True,
            "tos_appeal_url": "https://forms.gle/appeal", "cooldowns": []},
}
MODELS = {"ag-a.json": ["flash", "hydro"], "ag-b.json": ["flash"], "ag-c.json": ["hydro"]}
FAIL_MODELS = [False]


PROBE = {"status": 403, "body": '{"error": {"code": 403, "details": [{"reason": "TOS_VIOLATION"}]}}', "calls": []}


def fake_api(method, path, payload=None, timeout=30):
    if path == "/credentials":
        return {"files": [dict(f) for f in ACC.values()]}
    if path.startswith("/credentials/models?name="):
        if FAIL_MODELS[0]:
            raise ft.Abort("HTTP 500")
        raw = path.split("=", 1)[1]
        assert all(ch not in raw for ch in " @/·"), raw     # the id must be URL-quoted
        return {"models": [{"id": m} for m in MODELS.get(urllib.parse.unquote(raw), [])]}
    if path == "/requests/api-call" and method == "POST":
        assert "$TOKEN$" in payload["header"]["Authorization"] and payload["auth_index"], payload
        PROBE["calls"].append(payload["auth_index"])
        return {"status_code": PROBE["status"], "body": PROBE["body"]}
    raise AssertionError(f"{method} {path}")       # anything else (e.g. enabling a credential) is a bug


g.api = fake_api
events = []
real_event = g.event
g.event = lambda kind, title, detail="": (events.append((kind, title)), real_event(kind, title, detail))


def poll():
    events.clear()
    g.next_accounts = 0
    with contextlib.redirect_stdout(io.StringIO()):
        g.check_accounts()
    return sorted(events)


failed = 0


def check(name, got, want):
    global failed
    ok = got == sorted(want)
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     got  {got}\n     want {sorted(want)}"))


# a and b run out of flash (the only accounts serving it); a also runs out of hydro, c still serves hydro
ACC["a"]["cooldowns"] = [cd("flash", 5), cd("hydro", 5)]
ACC["b"]["cooldowns"] = [cd("flash", 30)]
check("first poll: ban, two quota pushes, flash all out", poll(), [
    ("BANNED", "账号被谷歌停用（违反服务条款）：ban@x"), ("QUOTA", "额度用完：a@x"), ("QUOTA", "额度用完：b@x"),
    ("ALL_OUT", "flash：所有账号的额度都用完了")])
check("same state again: nothing", poll(), [])

# CPA restarts and forgets every cooldown: still exhausted, no push either way
saved = {k: ACC[k]["cooldowns"] for k in ("a", "b")}
ACC["a"]["cooldowns"] = ACC["b"]["cooldowns"] = []
check("CPA forgot the cooldowns: no recovery push", poll(), [])
# CPA learns the same cooldowns again (seconds differ): not new
ACC["a"]["cooldowns"], ACC["b"]["cooldowns"] = saved["a"], saved["b"]
ACC["a"]["cooldowns"][0]["retry_at"] = iso(NOW + 5 * 3600 + 40)
check("same cooldowns learned again: nothing", poll(), [])

# management API cannot list models: no all-out decision, no crash
FAIL_MODELS[0] = True
ACC["c"]["cooldowns"] = [cd("hydro", 2)]
check("model lists unavailable: only the per-account push", poll(), [("QUOTA", "额度用完：c@x")])
FAIL_MODELS[0] = False
check("model lists back: hydro now all out", poll(), [("ALL_OUT", "hydro：所有账号的额度都用完了")])

# a's reset time passes: flash and hydro usable again through a
for k in [k for k in g.st.d["quota_seen"] if k.startswith("ag-a.json|")]:
    g.st.d["quota_seen"][k] = NOW - 1
ACC["a"]["cooldowns"] = []
check("a reset: both models recovered", poll(), [("RECOVERED", "flash 又能用了"), ("RECOVERED", "hydro 又能用了")])

# a runs out again later than before: a new exhaustion
ACC["a"]["cooldowns"] = [cd("flash", 160)]
check("a out again: quota push and flash all out again", poll(), [
    ("QUOTA", "额度用完：a@x"), ("ALL_OUT", "flash：所有账号的额度都用完了")])

# appeal accepted: CPA drops the appeal link
del ACC["ban"]["tos_appeal_url"]
check("appeal link gone: unbanned push", poll(), [("UNBANNED", "账号不再显示被停用：ban@x")])

# a and b get disabled: nobody serves flash any more (dropped silently); hydro is left with c, which is out
ACC["a"]["disabled"] = ACC["b"]["disabled"] = True
check("a, b disabled: flash dropped silently, hydro all out (only c left)", poll(),
      [("ALL_OUT", "hydro：所有账号的额度都用完了")])
check("state cleaned up", sorted(g.st.d["all_out"]), ["antigravity|hydro"])

# another provider: a whole-account quota cooldown (not per model) next to an impossible date; the id needs quoting
ACC["d"] = {"id": "kimi d·1@x/y.json", "label": "d@x", "provider": "kimi", "cooldowns": [
    {"scope": "auth", "reason": "quota", "retry_at": iso(NOW + 3 * 3600)},
    {"scope": "model", "model_key": "k1", "reason": "quota", "retry_at": "2026-02-30T01:00:00Z"}]}
MODELS["kimi d·1@x/y.json"] = ["k1", "k2"]
check("whole-account cooldown: quota push, every model it serves all out", poll(), [
    ("QUOTA", "额度用完：d@x"), ("ALL_OUT", "k1：所有账号的额度都用完了"), ("ALL_OUT", "k2：所有账号的额度都用完了")])

# the credential is deleted from CPA: its remembered cooldowns go, its models are no longer waited for
del ACC["d"]
check("credential deleted: silent", poll(), [])
check("its remembered cooldowns are gone", [k for k in g.st.d["quota_seen"] if k.startswith("kimi")], [])
check("only hydro still out", sorted(g.st.d["all_out"]), ["antigravity|hydro"])


# unban test at 00:00 / 06:00 Singapore time, straight to Google with the credential still disabled
SG = cg.zoneinfo.ZoneInfo("Asia/Singapore")


def sg(day, hh, mm):
    return cg.datetime.datetime(2026, 12, day, hh, mm, tzinfo=SG).timestamp()


def unban_at(ts):
    events.clear()
    files = [dict(f) for f in ACC.values()]
    with contextlib.redirect_stdout(io.StringIO()):
        g.check_unban(files, ts)
    return sorted(events)


ACC["e"] = {"id": "ag-e.json", "label": "e@x", "provider": "antigravity", "disabled": True, "auth_index": "idx-e",
            "project_id": "p-e", "tos_appeal_url": "https://forms.gle/appeal", "cooldowns": []}
ACC["k"] = {"id": "kimi-k.json", "label": "k@x", "provider": "kimi", "disabled": True, "auth_index": "idx-k",
            "project_id": "p-k", "tos_appeal_url": "https://x/appeal", "cooldowns": []}
g.st.d["unban_slot"] = ""
check("00:05 still 403: silent", unban_at(sg(2, 0, 5)), [])
check("only the suspended antigravity account was tested", PROBE["calls"], ["idx-e"])
check("same slot again: no second test", [(unban_at(sg(2, 1, 0)), len(PROBE["calls"]))], [([], 1)])
check("next slot missed by more than 3 hours: skipped", [(unban_at(sg(2, 9, 30)), len(PROBE["calls"]))], [([], 1)])
PROBE["status"], PROBE["body"] = 200, '{"response": {}}'
check("next day 00:10 passes: one push", unban_at(sg(3, 0, 10)), [("UNBAN_OK", "解封测试通过：e@x")])
check("06:00 passes again: no repeat", unban_at(sg(3, 6, 0)), [])
PROBE["status"], PROBE["body"] = 502, "bad gateway"
check("unclear answer: silent, pass still remembered", [(unban_at(sg(4, 0, 0)), list(g.st.d["unban_ok"]))],
      [([], ["ag-e.json"])])
check("tests sent so far", [len(PROBE["calls"])], [4])

print("ALL PASSED" if not failed else f"{failed} FAILED")
sys.exit(1 if failed else 0)

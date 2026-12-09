#!/usr/bin/env python3
"""viol_report：把 viol_watch 存下的"被标违规"记录打包，每天发一封邮件。

装在 newAPI 那台服务器上，每天由 cron 跑一次：
1. 读 --inbox（viol_watch 那边用 rsync 推过来的记录，按天分目录，*.json.gz）。
2. 没发过的记录逐个补上 newAPI 里的用户、令牌（按结束时间、耗时、模型对 newAPI 日志，可能对不上）。
3. 生成汇总和每条记录的可读版本，连同原始 JSON 打成 zip，用 SMTP 发出去。
   一封超过 --max-mb 就拆成几封。
4. 发成功的记下来，下次不重发；--inbox 里超过 --keep-days 天的记录删掉。
没有新记录就什么都不发。

邮件账号从 --smtp-env 文件读（SMTP_HOST、SMTP_PORT、SMTP_USER、SMTP_PASSWORD、SMTP_FROM）。
"""
import argparse
import gzip
import io
import json
import os
import re
import smtplib
import sqlite3
import ssl
import sys
import time
import zipfile
from collections import Counter
from email.message import EmailMessage

MODEL_IN_PATH = re.compile(r"/models/([^/:?]+)")


def read_env(path):
    env = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip("'\"")
    return env


def request_model(c):
    m = MODEL_IN_PATH.search(c.get("path") or "")
    if m:
        return m.group(1)
    body = c.get("body")
    return body.get("model", "") if isinstance(body, dict) else ""


def newapi_match(db, c):
    """按结束时间和耗时在 newAPI 日志里找这次请求；返回最像的一条（可能是 None）。"""
    if db is None or not c.get("end") or c.get("duration_s") is None:
        return None
    end = c.get("end_epoch") or time.mktime(time.strptime(c["end"][:19], "%Y-%m-%d %H:%M:%S"))
    rows = db.execute(
        "select username, token_name, model_name, use_time, created_at, request_id from logs"
        " where created_at between ? and ? and type in (2, 5)",
        (int(end) - 3, int(end) + 4)).fetchall()
    model = request_model(c)
    best, best_score = None, None
    for r in rows:
        score = abs(r[4] - end) + abs(r[3] - c["duration_s"])
        if model and r[2] != model:
            score += 5
        if abs(r[3] - c["duration_s"]) > 3:
            continue
        if best_score is None or score < best_score:
            best, best_score = r, score
    if not best:
        return None
    return {"username": best[0], "token_name": best[1], "model": best[2], "use_time_s": best[3],
            "newapi_request_id": best[5], "exact": False}


def text_of(part):
    if not isinstance(part, dict):
        return str(part)
    if "text" in part:
        return ("（思考）" if part.get("thought") else "") + str(part["text"])
    if "functionCall" in part:
        return "（调用工具）" + json.dumps(part["functionCall"], ensure_ascii=False)
    if "functionResponse" in part:
        return "（工具结果）" + json.dumps(part["functionResponse"], ensure_ascii=False)
    if "inlineData" in part or "fileData" in part:
        return "（图片或文件，略）"
    return json.dumps(part, ensure_ascii=False)


def turns(body):
    """把 Gemini 或 OpenAI 格式的请求转成 [(角色, 文本)]，系统提示放第一个。"""
    out = []
    if not isinstance(body, dict):
        return out
    si = body.get("systemInstruction") or body.get("system_instruction")
    if isinstance(si, dict):
        out.append(("system", "\n".join(text_of(p) for p in si.get("parts", []))))
    for c in body.get("contents") or []:
        out.append((c.get("role", "?"), "\n".join(text_of(p) for p in c.get("parts", []))))
    for m in body.get("messages") or []:
        content = m.get("content")
        if isinstance(content, list):
            content = "\n".join(p.get("text", "（非文字内容，略）") if isinstance(p, dict) else str(p) for p in content)
        if m.get("tool_calls"):
            content = (content or "") + "\n（调用工具）" + json.dumps(m["tool_calls"], ensure_ascii=False)
        out.append((m.get("role", "?"), content or ""))
    return out


def clip(s, n):
    return s if len(s) <= n else s[:n] + f"\n……（后面还有 {len(s) - n} 字，完整内容见 JSON）"


def readable(rec):
    f = rec["flag"]
    lines = [f"# {f['time']} {f['signal']}", "", f"- 被标的号：{f['auth']}",
             f"- 当时这个号上的候选请求：{rec['candidates_total']} 个，这里存了 {len(rec['candidates'])} 个；第 1 个最可能。", ""]
    for c in rec["candidates"]:
        who = c.get("newapi")
        lines += [f"## 候选 {c['rank']}：{c.get('path', '')}",
                  f"- 开始 {c.get('start')}，结束 {c.get('end')}，耗时 {c.get('duration_s')} 秒，状态 {c.get('status')}",
                  f"- 结束时间比被标时间晚 {c.get('end_minus_flag_s')} 秒",
                  "- newAPI：" + (f"用户 {who['username']}，令牌 {who['token_name']}，模型 {who['model']}（按时间推测）" if who else "没对上")]
        if c.get("body_missing"):
            lines += [f"- 没有原文：{c['body_missing']}", ""]
            continue
        ua = (c.get("headers") or {}).get("User-Agent", "")
        if ua:
            lines.append(f"- 客户端：{ua}")
        t = turns(c.get("body"))
        if not t and c.get("body_text"):
            t = [("原文", c["body_text"])]
        lines.append("")
        shown = t[:1] + t[-6:] if len(t) > 7 else t
        if len(t) > 7:
            lines.append(f"（共 {len(t)} 段，这里只列系统提示和最后 6 段）")
        for role, text in shown:
            lines += [f"### {role}", "", "```", clip(text, 6000 if role == "system" else 12000), "```", ""]
    return "\n".join(lines)


def summary(recs, day):
    by_who, by_model, by_auth = Counter(), Counter(), Counter()
    for _, rec in recs:
        by_auth[rec["flag"]["auth"]] += 1
        top = rec["candidates"][0] if rec["candidates"] else {}
        who = top.get("newapi")
        by_who[f"{who['username']} / {who['token_name']}" if who else "没对上"] += 1
        by_model[request_model(top) or "?"] += 1
    def table(title, cnt):
        return [f"{title}："] + [f"  {n:>4}  {k}" for k, n in cnt.most_common()] + [""]
    head = [f"CPA 违规标记记录（{day}），共 {len(recs)} 条。", "",
            "每条只记被谷歌标了的那几个请求；按最可能的那个请求（候选 1）统计。", "newAPI 用户是按时间推测的，可能不准。", ""]
    return "\n".join(head + table("按 newAPI 用户 / 令牌", by_who) + table("按模型", by_model) + table("按反重力账号", by_auth))


def load_new(inbox, sent):
    out = []
    for day in sorted(os.listdir(inbox)) if os.path.isdir(inbox) else []:
        d = os.path.join(inbox, day)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            key = f"{day}/{name}"
            if name.endswith(".json.gz") and key not in sent:
                try:
                    with gzip.open(os.path.join(d, name), "rt", encoding="utf-8") as fh:
                        out.append((key, json.load(fh)))
                except (OSError, ValueError) as e:
                    print(f"跳过读不了的记录 {key}：{e}", file=sys.stderr)
    return out


def split_and_zip(recs, text, max_bytes):
    groups, cur, size = [], [], 0
    for key, rec in recs:
        n = len(json.dumps(rec, ensure_ascii=False)) // 4 + 4096  # 粗估压缩后大小
        if cur and size + n > max_bytes:
            groups.append(cur)
            cur, size = [], 0
        cur.append((key, rec))
        size += n
    if cur:
        groups.append(cur)
    out = []
    for g in groups:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("汇总.txt", text)
            for key, rec in g:
                base = key.removesuffix(".json.gz").replace("/", "_")
                zf.writestr(f"{base}.md", readable(rec))
                zf.writestr(f"{base}.json", json.dumps(rec, ensure_ascii=False, indent=1))
        out.append((g, buf.getvalue()))
    return out


def send(env, to, subject, text, attachment=None, filename=None):
    msg = EmailMessage()
    msg["From"] = env.get("SMTP_FROM") or env["SMTP_USER"]
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text)
    if attachment is not None:
        msg.add_attachment(attachment, maintype="application", subtype="zip", filename=filename)
    host, port = env["SMTP_HOST"], int(env.get("SMTP_PORT") or 465)
    ctx = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=60) as s:
            s.login(env["SMTP_USER"], env["SMTP_PASSWORD"])
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=60) as s:
            s.starttls(context=ctx)
            s.login(env["SMTP_USER"], env["SMTP_PASSWORD"])
            s.send_message(msg)


def prune(inbox, keep, sent):
    now = time.time()
    if not os.path.isdir(inbox):
        return
    for day in os.listdir(inbox):
        d = os.path.join(inbox, day)
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            p = os.path.join(d, name)
            if now - os.path.getmtime(p) > keep:
                os.remove(p)
                sent.discard(f"{day}/{name}")
        if not os.listdir(d):
            os.rmdir(d)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inbox", default="/root/viol-report/inbox")
    ap.add_argument("--state", default="/root/viol-report/sent.json")
    ap.add_argument("--newapi-db", default="/root/newapi/data/one-api.db")
    ap.add_argument("--smtp-env", required=True)
    ap.add_argument("--to", required=True)
    ap.add_argument("--keep-days", type=float, default=3)
    ap.add_argument("--max-mb", type=float, default=15, help="一封邮件附件的大概上限")
    ap.add_argument("--dry-run", metavar="ZIP", help="不发邮件、不记已发，把第一个包写到这个文件")
    a = ap.parse_args()

    sent = set()
    if os.path.exists(a.state):
        with open(a.state, encoding="utf-8") as f:
            sent = set(json.load(f))
    recs = load_new(a.inbox, sent)
    if recs:
        db = None
        if os.path.exists(a.newapi_db):
            db = sqlite3.connect(f"file:{a.newapi_db}?mode=ro", uri=True, timeout=30)
        for _, rec in recs:
            for c in rec["candidates"]:
                c["newapi"] = newapi_match(db, c)
        if db:
            db.close()
        day = time.strftime("%Y-%m-%d")
        text = summary(recs, day)
        packs = split_and_zip(recs, text, int(a.max_mb * (1 << 20)))
        if a.dry_run:
            with open(a.dry_run, "wb") as f:
                f.write(packs[0][1])
            print(text)
            print(f"共 {len(packs)} 个包，第一个 {len(packs[0][1])} 字节，已写到 {a.dry_run}")
            return 0
        env = read_env(a.smtp_env)
        for i, (group, blob) in enumerate(packs, 1):
            part = f"（第 {i}/{len(packs)} 封）" if len(packs) > 1 else ""
            send(env, a.to, f"CPA 违规标记 {day}：{len(recs)} 条{part}", text,
                 blob, f"viol-{day}-{i}.zip" if len(packs) > 1 else f"viol-{day}.zip")
            sent.update(key for key, _ in group)
            os.makedirs(os.path.dirname(a.state), exist_ok=True)
            with open(a.state, "w", encoding="utf-8") as f:
                json.dump(sorted(sent), f)
        print(f"已发送 {len(recs)} 条，{len(packs)} 封")
    prune(a.inbox, a.keep_days * 86400, sent)
    os.makedirs(os.path.dirname(a.state), exist_ok=True)
    with open(a.state, "w", encoding="utf-8") as f:
        json.dump(sorted(sent), f)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 EmanuellaS826 (https://github.com/EmanuellaS826/cpa-antigravity-fake429-guard)
# SPDX-License-Identifier: MIT
"""viol_watch：反重力请求被谷歌标"违规"时，把那次请求的原文存下来，每天发一封汇总邮件。

谷歌在回复里附带 safetySignals；CPA 发现其中某项是 VIOLATIVE 时只在日志里记一行
（哪个号、哪种信号），不记是哪个请求，也不记内容。这个程序补上这一块，装在 CPA 那台服务器上：

1. nginx 用 mirror 把每个发给 CPA 的请求复制一份给本程序（127.0.0.1:8319）。
   请求只放在内存里，压缩存放，最多保留 --ring-minutes 分钟、--ring-mb MB，过期就丢。
2. 同时读 CPA 的 main.log 和 nginx 的专用访问日志，知道每个请求用了哪个号、什么时候结束。
3. CPA 日志里一出现 "safetySignals xxxVerdicts=VIOLATIVE auth=某个号"，就找出当时
   这个号上正在跑的请求（最多 3 个，最可能的排第一），把原文写到 --out 下。
   没被标的请求不落盘。
4. 每天 --report-at（--report-tz 时区）把还没发过的记录打成一个 zip 发一封邮件：汇总 + 每条的可读版
   （系统提示 + 最后 6 段对话）+ 原始 JSON（加起来超过 --max-mb 的只附可读版，原始的留在服务器）。没有新记录就不发。
   邮件设置和 cpa_guard 一样从环境变量读：SMTP_HOST、SMTP_PORT、SMTP_USER、SMTP_PASS、MAIL_TO、MAIL_FROM。
   没填 SMTP_HOST 就不发，记录只留在 --out 里。
5. 可选：填了 NEWAPI_URL 和 NEWAPI_TOKEN（newAPI 的访问令牌，nap_ 开头，权限"日志读取" log:read），
   报告里会按结束时间、耗时、模型在 newAPI 日志里推测是哪个用户 / 令牌。newAPI 可以在另一台服务器上。
6. --out 下的记录超过 --keep-days 天自动删除。

用法：
  viol_watch.py                                    常驻：抓原文，到点发报告
  viol_watch.py --report-now                       现在把没发过的记录发一次，然后退出
  viol_watch.py --report-now --dry-run 文件.zip    不发邮件、不记已发，只把第一个包写到文件

只用标准库；不向 CPA 或谷歌发任何请求。
"""
import argparse
import datetime
import email.message
import email.utils
import fcntl
import gzip
import http.server
import io
import json
import os
import re
import signal
import smtplib
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
import zoneinfo
from collections import Counter, OrderedDict
from dataclasses import dataclass, field

CPA_LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\] \[([0-9a-f]{8}|-{8})\] \[\w+\s*\] \[[^\]]+\] (.*)$")
VIOLATIVE = re.compile(r"safetySignals (\w+)=VIOLATIVE auth=(\S+)")
AUTH = re.compile(r"\bauth(?:_file)?=([^\s,\"]+\.json)")
GIN = re.compile(r'^(\d{3}) \|\s+(\S+) \|\s+(\S+) \| (\w+)\s+"([^"]*)"')
DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(h|ms|m|s|µs|us|ns)")
DURATION_UNIT = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "µs": 1e-6, "us": 1e-6, "ns": 1e-9}
NGINX_LINE = re.compile(r'^(\d+\.\d+) (\d+\.\d+) (\d{3}) ([0-9a-f]{32}) "([^"]*)"$')
MODEL_IN_PATH = re.compile(r"/models/([^/:?]+)")
SECRET_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "x-goog-api-key", "cookie"}
MAX_CANDIDATES = 3
SETTLE_SECONDS = 5        # 请求结束后再等几秒，让两边日志都写完
GIVE_UP_SECONDS = 900     # 候选请求一直没结束，最多等这么久
REPORT_RETRY = 3600       # 发报告失败后多久再试
NEWAPI_GAP = 1.0          # 两次 newAPI 查询之间至少隔几秒（newAPI 按 IP 限流）
NEWAPI_TYPES = (2, 5)     # newAPI 日志类型：2 = 消费（成功），5 = 错误


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def parse_duration(s):
    parts = DURATION_PART.findall(s)
    if not parts or "".join(n + u for n, u in parts) != s:
        return None
    return sum(float(n) * DURATION_UNIT[u] for n, u in parts)


def path_only(uri):
    return uri.split("?", 1)[0]


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(ts))


# ===================== 抓原文 =====================

@dataclass
class CpaRequest:
    rid: str
    first: float
    auths: set = field(default_factory=set)
    end: float = None
    duration: float = None
    status: int = None
    method: str = ""
    path: str = ""


@dataclass
class Flag:
    ts: float
    signal: str
    auth: str
    seen: float


class Ring:
    """nginx 复制过来的请求原文，压缩后放内存，按时间和总大小淘汰。"""

    def __init__(self, max_bytes, max_age):
        self.max_bytes = max_bytes
        self.max_age = max_age
        self.items = OrderedDict()
        self.size = 0
        self.lock = threading.Lock()

    def put(self, rid, received, method, path, headers, body):
        blob = zlib.compress(body, 1)
        with self.lock:
            old = self.items.pop(rid, None)
            if old:
                self.size -= len(old["blob"])
            self.items[rid] = {"received": received, "method": method, "path": path,
                               "headers": headers, "blob": blob, "raw_size": len(body)}
            self.size += len(blob)
            self._evict(received)

    def _evict(self, now):
        while self.items:
            rid, it = next(iter(self.items.items()))
            if self.size <= self.max_bytes and now - it["received"] <= self.max_age:
                break
            self.items.popitem(last=False)
            self.size -= len(it["blob"])

    def get(self, rid):
        with self.lock:
            it = self.items.get(rid)
            if not it:
                return None
            return dict(it, body=zlib.decompress(it["blob"]))

    def expire(self, now):
        with self.lock:
            self._evict(now)


class Tail:
    """跟着读一个会被轮转的日志文件；启动时从文件末尾开始。"""

    def __init__(self, path):
        self.path = path
        self.ino = None
        self.pos = 0
        self.buf = b""
        try:
            st = os.stat(path)
            self.ino, self.pos = st.st_ino, st.st_size
        except FileNotFoundError:
            pass

    def lines(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if st.st_ino != self.ino or st.st_size < self.pos:
            self.ino, self.pos, self.buf = st.st_ino, 0, b""
        if st.st_size == self.pos:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            data = f.read(8 << 20)
        self.pos += len(data)
        data = self.buf + data
        *done, self.buf = data.split(b"\n")
        return [l.decode("utf-8", "replace") for l in done]


class Watcher:
    def __init__(self, ring, out_dir, keep_days, window):
        self.ring = ring
        self.out = out_dir
        self.keep = keep_days * 86400
        self.window = window
        self.reqs = {}          # CPA 短请求号 -> CpaRequest
        self.nginx = []         # (结束时间, 耗时, 状态, nginx 请求号, uri)
        self.flags = []
        self.last_prune = 0

    # ---- CPA 日志 ----
    def cpa_line(self, line, now=None):
        m = CPA_LINE.match(line)
        if not m:
            return
        ts = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
        rid, msg = m.group(2), m.group(3)
        v = VIOLATIVE.search(msg)
        if v:
            self.flags.append(Flag(ts, v.group(1), v.group(2), now or time.time()))
            log(f"被标 {v.group(1)} 号={v.group(2)}")
            return
        if rid == "--------":
            return
        r = self.reqs.get(rid)
        if r is None:
            r = self.reqs[rid] = CpaRequest(rid, ts)
        a = AUTH.search(msg)
        if a:
            r.auths.add(a.group(1))
        g = GIN.match(msg)
        if g:
            r.end, r.status, r.method, r.path = ts, int(g.group(1)), g.group(4), g.group(5)
            r.duration = parse_duration(g.group(2))

    def nginx_line(self, line):
        m = NGINX_LINE.match(line.strip())
        if m:
            self.nginx.append((float(m.group(1)), float(m.group(2)), int(m.group(3)), m.group(4), m.group(5)))

    # ---- 处理被标事件 ----
    def candidates(self, f):
        def active(r):
            return r.first <= f.ts + 1 and (r.end is None or r.end >= f.ts - 2)
        out = [r for r in self.reqs.values() if f.auth in r.auths and active(r)]
        if not out:  # CPA 没打出这个请求用的号时，退而求其次：当时所有在跑的模型请求
            out = [r for r in self.reqs.values() if active(r) and (r.end is None or r.path.startswith("/v1"))]
        # CPA 的时间只到秒；同一秒结束的排最前，其次是之后结束的（流式请求被标时可能还没结束）
        out.sort(key=lambda r: (r.end is None, abs(r.end - f.ts) if r.end is not None else 0, -r.first))
        return out

    def match_nginx(self, r, used):
        if r.end is None or r.duration is None:
            return None
        best, best_score = None, None
        for end, rt, status, nrid, uri in self.nginx:
            if nrid in used or path_only(uri) != path_only(r.path):
                continue
            # nginx 的结束时间精确到毫秒，CPA 只到秒（截断），所以 nginx 应落在 [end, end+1] 附近
            de = end - (r.end + 0.5)
            dd = rt - r.duration
            if abs(de) > 2 or dd < -0.5 or dd > 2:
                continue
            score = abs(de) + abs(dd)
            if best_score is None or score < best_score:
                best, best_score = nrid, score
        return best

    def ready(self, f, cands, now):
        if now - f.seen > GIVE_UP_SECONDS:
            return True
        if now - f.seen < SETTLE_SECONDS:
            return False
        top = cands[:MAX_CANDIDATES]
        if any(r.end is None for r in top):
            return False
        return all(now >= r.end + SETTLE_SECONDS for r in top)

    def process(self, now=None):
        now = now or time.time()
        keep = []
        for f in self.flags:
            cands = self.candidates(f)
            if not self.ready(f, cands, now):
                keep.append(f)
                continue
            self.write(f, cands[:MAX_CANDIDATES], len(cands))
        self.flags = keep

    def write(self, f, cands, total):
        used = set()
        items = []
        for rank, r in enumerate(cands, 1):
            c = {"rank": rank, "cpa_request_id": r.rid, "auths": sorted(r.auths), "method": r.method,
                 "path": r.path, "status": r.status, "duration_s": r.duration,
                 "start": stamp(r.first), "end": stamp(r.end) if r.end else None,
                 "end_minus_flag_s": (r.end - f.ts) if r.end is not None else None, "end_epoch": r.end}
            nrid = self.match_nginx(r, used)
            if not nrid:
                c["body_missing"] = "请求没结束或在 nginx 日志里没对上" if r.end else "等了 15 分钟请求还没结束"
            else:
                used.add(nrid)
                c["nginx_request_id"] = nrid
                it = self.ring.get(nrid)
                if not it:
                    c["body_missing"] = "原文已从内存里过期（请求太早开始或内存上限太小）"
                else:
                    c["headers"] = it["headers"]
                    c["received"] = stamp(it["received"])
                    try:
                        c["body"] = json.loads(it["body"])
                    except ValueError:
                        c["body_text"] = it["body"].decode("utf-8", "replace")
            items.append(c)
        rec = {"flag": {"time": stamp(f.ts), "epoch": f.ts, "signal": f.signal, "auth": f.auth},
               "candidates_total": total, "candidates": items,
               "note": "rank 1 最可能是被标的那个请求（按结束时间和被标时间的接近程度排）；CPA 日志时间只精确到秒。"}
        day = time.strftime("%Y-%m-%d", time.localtime(f.ts))
        d = os.path.join(self.out, day)
        os.makedirs(d, mode=0o700, exist_ok=True)
        short = re.sub(r"[^A-Za-z0-9@._-]", "_", f.auth.removesuffix(".json"))[:60]
        base = time.strftime("%H%M%S", time.localtime(f.ts)) + f"-{f.signal}-{short}"
        path = os.path.join(d, base + ".json.gz")
        n = 1
        while os.path.exists(path):
            n += 1
            path = os.path.join(d, f"{base}-{n}.json.gz")
        tmp = path + ".tmp"
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            json.dump(rec, fh, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        got = sum(1 for c in items if "body" in c or "body_text" in c)
        log(f"已记录 {path}（候选 {total} 个，存了 {len(items)} 个，有原文 {got} 个）")

    # ---- 清理 ----
    def prune(self, now):
        horizon = now - self.window
        self.reqs = {k: r for k, r in self.reqs.items()
                     if (r.end or r.first) >= horizon or (r.end is None and r.first >= now - 2 * GIVE_UP_SECONDS)}
        self.nginx = [n for n in self.nginx if n[0] >= horizon]
        self.ring.expire(now)
        if now - self.last_prune < 3600:
            return
        self.last_prune = now
        if not os.path.isdir(self.out):
            return
        for day in os.listdir(self.out):
            d = os.path.join(self.out, day)
            if not os.path.isdir(d):
                continue
            for name in os.listdir(d):
                p = os.path.join(d, name)
                if now - os.path.getmtime(p) > self.keep:
                    os.remove(p)
            if not os.listdir(d):
                os.rmdir(d)


def make_handler(ring):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _take(self):
            received = time.time()
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n > 0 else b""
            rid = self.headers.get("X-Viol-Rid", "")
            if rid and self.path.startswith("/v1"):
                headers = {k: v for k, v in self.headers.items()
                           if k.lower() not in SECRET_HEADERS and k.lower() != "x-viol-rid"}
                ring.put(rid, received, self.command, self.path, headers, body)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_GET = do_DELETE = do_PATCH = _take

        def log_message(self, *a):
            pass

    return Handler


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


# ===================== 每天的报告 =====================

def request_model(c):
    m = MODEL_IN_PATH.search(c.get("path") or "")
    if m:
        return m.group(1)
    body = c.get("body")
    return body.get("model", "") if isinstance(body, dict) else ""


class NewApi:
    """按时间段读 newAPI 的使用日志（GET /api/log/，访问令牌要有 log:read 权限），对上用户 / 令牌。"""

    def __init__(self, url, token):
        self.url = url.rstrip("/")
        self.token = token
        self.rows = []            # (created_at, username, token_name, model_name, use_time)
        self.error = None
        self.last_call = 0.0

    def _get(self, query):
        wait = self.last_call + NEWAPI_GAP - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(f"{self.url}/api/log/?{urllib.parse.urlencode(query)}",
                                     headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"})
        for attempt in (1, 2):
            self.last_call = time.monotonic()
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    d = json.load(r)
                break
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt == 1:
                    time.sleep(60)
                    continue
                detail = e.read()[:200].decode("utf-8", "replace")
                raise RuntimeError(f"HTTP {e.code} {detail}") from None
        if not isinstance(d, dict) or not d.get("success"):
            raise RuntimeError(f"newAPI 返回失败：{str(d.get('message') if isinstance(d, dict) else d)[:200]}")
        data = d.get("data") or {}
        return data.get("items") or [], int(data.get("total") or 0)

    def load(self, ends):
        """把每个候选结束时间前后几秒合成少数几段，一段一段读（每页 100 条）。"""
        spans = []
        for e in sorted(ends):
            lo, hi = int(e) - 3, int(e) + 4
            if spans and lo <= spans[-1][1] + 30:
                spans[-1][1] = max(spans[-1][1], hi)
            else:
                spans.append([lo, hi])
        try:
            for lo, hi in spans:
                page = 1
                while True:
                    items, total = self._get({"p": page, "page_size": 100, "start_timestamp": lo, "end_timestamp": hi})
                    for it in items:
                        if it.get("type") in NEWAPI_TYPES and it.get("created_at") is not None:
                            self.rows.append((it["created_at"], it.get("username", ""), it.get("token_name", ""),
                                              it.get("model_name", ""), it.get("use_time") or 0))
                    if not items or page * 100 >= total:
                        break
                    page += 1
        except (OSError, ValueError, RuntimeError) as exc:
            self.error = f"{exc.__class__.__name__}: {str(exc)[:200]}"
            log(f"读 newAPI 日志失败（{self.error}），这次报告里不写用户")

    def match(self, c):
        """结束时间前后几秒、耗时差 3 秒以内的那条；模型名不同的扣分。"""
        if self.error or c.get("end_epoch") is None or c.get("duration_s") is None:
            return None
        end, dur, model = c["end_epoch"], c["duration_s"], request_model(c)
        best, best_score = None, None
        for created, user, token, m, use in self.rows:
            if not end - 3 <= created <= end + 4 or abs(use - dur) > 3:
                continue
            score = abs(created - end) + abs(use - dur) + (5 if model and m != model else 0)
            if best_score is None or score < best_score:
                best, best_score = (user, token, m, use), score
        if not best:
            return None
        return {"username": best[0], "token_name": best[1], "model": best[2], "use_time_s": best[3]}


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


def who_text(c, newapi_on):
    who = c.get("newapi")
    if who:
        return f"用户 {who['username']}，令牌 {who['token_name']}，模型 {who['model']}（按时间推测）"
    return "没对上" if newapi_on else "没配置 newAPI，不查"


def readable(rec, newapi_on):
    f = rec["flag"]
    lines = [f"# {f['time']} {f['signal']}", "", f"- 被标的号：{f['auth']}",
             f"- 当时这个号上的候选请求：{rec['candidates_total']} 个，这里存了 {len(rec['candidates'])} 个；第 1 个最可能。", ""]
    for c in rec["candidates"]:
        lines += [f"## 候选 {c['rank']}：{c.get('path', '')}",
                  f"- 开始 {c.get('start')}，结束 {c.get('end')}，耗时 {c.get('duration_s')} 秒，状态 {c.get('status')}",
                  f"- 结束时间比被标时间晚 {c.get('end_minus_flag_s')} 秒",
                  "- newAPI：" + who_text(c, newapi_on)]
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


def summary(day, total, by_who, by_model, by_auth, newapi_on, newapi_error, skipped, out_dir, keep_days):
    def table(title, cnt):
        return [f"{title}："] + [f"  {n:>4}  {k}" for k, n in cnt.most_common()] + [""]

    head = [f"CPA 违规标记记录（{day}），共 {total} 条。", "",
            "每条只记被谷歌标了的那几个请求；按最可能的那个请求（候选 1）统计。"]
    if newapi_on:
        head.append("newAPI 用户是按时间推测的，可能不准。")
        if newapi_error:
            head.append(f"这次读 newAPI 日志失败：{newapi_error}")
    else:
        head.append("没配置 newAPI（NEWAPI_URL、NEWAPI_TOKEN），不查是哪个用户。")
    if skipped:
        head.append(f"附件太大：有 {len(skipped)} 条只附了可读版（.md），原始 JSON 留在服务器 {out_dir} 里，"
                    f"保留 {keep_days:g} 天：")
        head += [f"  {k}" for k in skipped]
    head.append("")
    tables = (table("按 newAPI 用户 / 令牌", by_who) if newapi_on else []) + table("按模型", by_model) \
        + table("按反重力账号", by_auth)
    return "\n".join(head + tables)


def send_mail(subject, text, blob, filename):
    """和 cpa_guard 用同一组环境变量；465 = SSL，其他端口 = STARTTLS。失败抛异常。"""
    host = os.environ.get("SMTP_HOST", "").strip()
    user = os.environ.get("SMTP_USER", "").strip()
    sender = os.environ.get("MAIL_FROM", "").strip() or user
    to = [x.strip() for x in (os.environ.get("MAIL_TO", "").strip() or user).split(",") if x.strip()]
    if not sender or not to:
        raise ValueError("SMTP_USER（或 MAIL_FROM / MAIL_TO）没填")
    msg = email.message.EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg["Message-ID"] = email.utils.make_msgid(domain=sender.rpartition("@")[2] or None)
    msg.set_content(f"{text}\n\n--\nviol_watch @ {socket.gethostname()}\n")
    msg.add_attachment(blob, maintype="application", subtype="zip", filename=filename)
    port = int(os.environ.get("SMTP_PORT", "").strip() or 465)
    ctx = ssl.create_default_context()
    server = smtplib.SMTP_SSL(host, port, timeout=60, context=ctx) if port == 465 else smtplib.SMTP(host, port, timeout=60)
    with server:
        if port != 465:
            server.starttls(context=ctx)
        if user:
            server.login(user, os.environ.get("SMTP_PASS", ""))
        server.send_message(msg)


class Reporter:
    """记哪些记录发过（--out/report-state.json），每天到点把没发过的打成一个 zip 发邮件。
    一次只读一条记录进内存（一条大的解析后能到一百多 MB）。"""

    def __init__(self, out_dir, report_at, zone, max_bytes, keep_days):
        self.out = out_dir
        self.state_path = os.path.join(out_dir, "report-state.json")
        self.lock_path = os.path.join(out_dir, "report-state.lock")
        self.at = report_at
        self.zone = zone
        self.max_bytes = max_bytes          # 附件里原始 JSON 加起来的上限
        self.keep_days = keep_days
        self.retry_after = 0.0
        self.done_day = None      # 最近一次处理完的日子（缓存，免得每秒读状态文件）
        self.thread = None

    def _load_state(self):
        try:
            with open(self.state_path, encoding="utf-8") as f:
                d = json.load(f)
            return {"sent": set(d.get("sent", [])), "last_day": d.get("last_day", "")}
        except FileNotFoundError:
            return {"sent": set(), "last_day": ""}

    def _save_state(self, st):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"sent": sorted(st["sent"]), "last_day": st["last_day"]}, f)
        os.replace(tmp, self.state_path)

    def _keys(self):
        out = []
        for day in sorted(os.listdir(self.out)) if os.path.isdir(self.out) else []:
            d = os.path.join(self.out, day)
            if os.path.isdir(d):
                out += [f"{day}/{name}" for name in sorted(os.listdir(d)) if name.endswith(".json.gz")]
        return out

    def _read(self, key):
        """返回 (压缩的原文件, 解析后的记录)；读不了返回 (None, None)。"""
        try:
            with open(os.path.join(self.out, key), "rb") as f:
                blob = f.read()
            return blob, json.loads(gzip.decompress(blob))
        except (OSError, ValueError, EOFError) as e:
            log(f"跳过读不了的记录 {key}：{e}")
            return None, None

    def today(self, now):
        return datetime.datetime.fromtimestamp(now, self.zone).strftime("%Y-%m-%d")

    def due(self, now):
        local = datetime.datetime.fromtimestamp(now, self.zone)
        today = local.strftime("%Y-%m-%d")
        if now < self.retry_after or (local.hour, local.minute) < self.at or self.done_day == today:
            return False
        self.done_day = self._load_state()["last_day"]
        return self.done_day != today

    def maybe_start(self, now):
        if self.thread and self.thread.is_alive():
            return
        if not self.due(now):
            return
        self.thread = threading.Thread(target=self._run_safe, args=(now,), daemon=True)
        self.thread.start()

    def _run_safe(self, now):
        try:
            self.run(now)
        except Exception as exc:          # 报告出错不能拖垮抓原文，也不能每秒重试
            self.retry_after = time.time() + REPORT_RETRY
            log(f"报告出错（{exc.__class__.__name__}: {str(exc)[:200]}），1 小时后再试")

    def build(self, keys, day):
        """把这些记录打成一个 zip：汇总、每条的可读版（.md），原始 JSON（.json.gz）放到 max_bytes 为止。"""
        url, token = os.environ.get("NEWAPI_URL", "").strip(), os.environ.get("NEWAPI_TOKEN", "").strip()
        newapi = NewApi(url, token) if url and token else None
        if newapi:
            ends = []
            for key in keys:
                _, rec = self._read(key)
                if rec:
                    ends += [c["end_epoch"] for c in rec["candidates"] if c.get("end_epoch") is not None]
            newapi.load(ends)
        by_who, by_model, by_auth = Counter(), Counter(), Counter()
        skipped, raw_total, total = [], 0, 0
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for key in keys:
                blob, rec = self._read(key)
                if rec is None:
                    continue
                total += 1
                for c in rec["candidates"]:
                    c["newapi"] = newapi.match(c) if newapi else None
                top = rec["candidates"][0] if rec["candidates"] else {}
                who = top.get("newapi")
                by_who[f"{who['username']} / {who['token_name']}" if who else "没对上"] += 1
                by_model[request_model(top) or "?"] += 1
                by_auth[rec["flag"]["auth"]] += 1
                base = key.removesuffix(".json.gz").replace("/", "_")
                zf.writestr(f"{base}.md", readable(rec, bool(newapi)))
                if raw_total + len(blob) <= self.max_bytes:
                    zf.writestr(f"{base}.json.gz", blob, compress_type=zipfile.ZIP_STORED)
                    raw_total += len(blob)
                else:
                    skipped.append(key)
                del blob, rec
            text = summary(day, total, by_who, by_model, by_auth, bool(newapi), newapi.error if newapi else None,
                           skipped, self.out, self.keep_days)
            zf.writestr("汇总.txt", text)
        return total, text, buf.getvalue()

    def run(self, now=None, dry_run=None):
        """返回 True = 处理完（发了或没东西可发）；False = 出错，稍后再试。"""
        now = now or time.time()
        os.makedirs(self.out, mode=0o700, exist_ok=True)
        with open(self.lock_path, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)     # --report-now 和常驻进程不会同时发
            st = self._load_state()
            present = self._keys()
            st["sent"] &= set(present)           # 已删掉的记录不用再记
            keys = [k for k in present if k not in st["sent"]]
            day = self.today(now)
            if not keys:
                log("报告：没有新记录，不发邮件")
                if not dry_run:
                    st["last_day"] = day
                    self._save_state(st)
                return True
            if not dry_run and not os.environ.get("SMTP_HOST", "").strip():
                log(f"报告：有 {len(keys)} 条新记录，但没配置邮件（SMTP_HOST），记录留在 {self.out}")
                st["last_day"] = day
                self._save_state(st)
                return True
            total, text, blob = self.build(keys, day)
            if dry_run:
                with open(dry_run, "wb") as f:
                    f.write(blob)
                print(text)
                print(f"zip {len(blob)} 字节，已写到 {dry_run}（没发邮件，没记已发）")
                return True
            if total:
                try:
                    send_mail(f"CPA 违规标记 {day}：{total} 条", text, blob, f"viol-{day}.zip")
                except (OSError, ValueError, smtplib.SMTPException) as exc:
                    self._save_state(st)
                    self.retry_after = time.time() + REPORT_RETRY
                    log(f"报告邮件发送失败（{exc.__class__.__name__}: {str(exc)[:200]}），1 小时后再试")
                    return False
            st["sent"].update(keys)              # 读不了的记录也算处理过，不每天重试
            st["last_day"] = day
            self._save_state(st)
            log(f"报告：已发送 {total} 条，附件 {len(blob) >> 10} KB")
            return True


def parse_report_at(s):
    m = re.fullmatch(r"(\d{1,2}):(\d\d)", s.strip())
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise SystemExit(f"--report-at 要写成 时:分，例如 08:00；现在是 {s!r}")
    return int(m.group(1)), int(m.group(2))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="127.0.0.1:8319")
    ap.add_argument("--cpa-log", default="/root/.cli-proxy-api/logs/main.log")
    ap.add_argument("--nginx-log", default="/var/log/nginx/cpa-violwatch.log")
    ap.add_argument("--out", default="/root/cpa-guard/viol-records")
    ap.add_argument("--keep-days", type=float, default=3)
    ap.add_argument("--ring-mb", type=int, default=64, help="内存里最多放多少 MB 压缩后的请求原文")
    ap.add_argument("--ring-minutes", type=int, default=30, help="请求原文在内存里最多放多久")
    ap.add_argument("--report-at", default="08:00", help="每天几点发报告（--report-tz 时区），默认 08:00")
    ap.add_argument("--report-tz", default="Asia/Shanghai", help="--report-at 用的时区，默认 Asia/Shanghai")
    ap.add_argument("--max-mb", type=float, default=12,
                    help="附件里原始 JSON 加起来最多多少 MB，默认 12（超出的只附可读版）")
    ap.add_argument("--report-now", action="store_true", help="现在把没发过的记录发一次，然后退出")
    ap.add_argument("--dry-run", metavar="ZIP", help="和 --report-now 一起用：不发邮件、不记已发，把 zip 写到这个文件")
    a = ap.parse_args()

    try:
        zone = zoneinfo.ZoneInfo(a.report_tz)
    except (ValueError, zoneinfo.ZoneInfoNotFoundError):
        raise SystemExit(f"--report-tz 写错了：{a.report_tz!r}（例如 Asia/Shanghai）")
    reporter = Reporter(a.out, parse_report_at(a.report_at), zone, int(a.max_mb * (1 << 20)), a.keep_days)
    if a.dry_run and not a.report_now:
        raise SystemExit("--dry-run 要和 --report-now 一起用")
    if a.report_now:
        return 0 if reporter.run(dry_run=a.dry_run) else 1

    window = a.ring_minutes * 60
    ring = Ring(a.ring_mb << 20, window)
    host, port = a.listen.rsplit(":", 1)
    srv = Server((host, int(port)), make_handler(ring))
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def status(*_):  # kill -USR1 <pid>：在日志里打印内存里最近几条请求，用来确认 nginx 复制正常
        with ring.lock:
            last = list(ring.items.items())[-5:]
            log(f"内存里 {len(ring.items)} 个请求，压缩后 {ring.size >> 10} KB；最近："
                + "；".join(f"{rid} {it['method']} {it['path'].split('?')[0]}" for rid, it in last))
    signal.signal(signal.SIGUSR1, status)
    w = Watcher(ring, a.out, a.keep_days, window)
    cpa, ngx = Tail(a.cpa_log), Tail(a.nginx_log)
    mail = "邮件已配置" if os.environ.get("SMTP_HOST", "").strip() else "没配置邮件，不发报告"
    newapi = "查 newAPI 用户" if os.environ.get("NEWAPI_URL", "").strip() and os.environ.get("NEWAPI_TOKEN", "").strip() \
        else "不查 newAPI 用户"
    log(f"启动：监听 {a.listen}，记录写到 {a.out}，保留 {a.keep_days:g} 天；"
        f"每天 {a.report_tz} {a.report_at} 发报告（{mail}，{newapi}）")
    while True:
        for line in ngx.lines():
            w.nginx_line(line)
        for line in cpa.lines():
            w.cpa_line(line)
        now = time.time()
        w.process(now)
        w.prune(now)
        reporter.maybe_start(now)
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())

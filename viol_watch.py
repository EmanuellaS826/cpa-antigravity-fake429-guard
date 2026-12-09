#!/usr/bin/env python3
"""viol_watch：反重力请求被谷歌标"违规"时，把那次请求的原文存下来。

谷歌在回复里附带 safetySignals；CPA 发现其中某项是 VIOLATIVE 时只在日志里记一行
（哪个号、哪种信号），不记是哪个请求，也不记内容。这个程序补上这一块：

1. nginx 用 mirror 把每个发给 CPA 的请求复制一份给本程序（127.0.0.1:8319）。
   请求只放在内存里，压缩存放，最多保留 --ring-minutes 分钟、--ring-mb MB，过期就丢。
2. 同时读 CPA 的 main.log 和 nginx 的专用访问日志，知道每个请求用了哪个号、什么时候结束。
3. CPA 日志里一出现 "safetySignals xxxVerdicts=VIOLATIVE auth=某个号"，就找出当时
   这个号上正在跑的请求（最多 3 个，最可能的排第一），把原文写到 --out 下。
   没被标的请求不落盘。
4. --out 下的记录超过 --keep-days 天自动删除。

只用标准库；不向 CPA 或谷歌发任何请求。
"""
import argparse
import gzip
import http.server
import json
import os
import re
import signal
import socketserver
import sys
import threading
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field

CPA_LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\] \[([0-9a-f]{8}|-{8})\] \[\w+\s*\] \[[^\]]+\] (.*)$")
VIOLATIVE = re.compile(r"safetySignals (\w+)=VIOLATIVE auth=(\S+)")
AUTH = re.compile(r"\bauth(?:_file)?=([^\s,\"]+\.json)")
GIN = re.compile(r'^(\d{3}) \|\s+(\S+) \|\s+(\S+) \| (\w+)\s+"([^"]*)"')
DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(h|ms|m|s|µs|us|ns)")
DURATION_UNIT = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "µs": 1e-6, "us": 1e-6, "ns": 1e-9}
NGINX_LINE = re.compile(r'^(\d+\.\d+) (\d+\.\d+) (\d{3}) ([0-9a-f]{32}) "([^"]*)"$')
SECRET_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "x-goog-api-key", "cookie"}
MAX_CANDIDATES = 3
SETTLE_SECONDS = 5        # 请求结束后再等几秒，让两边日志都写完
GIVE_UP_SECONDS = 900     # 候选请求一直没结束，最多等这么久


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def parse_duration(s):
    parts = DURATION_PART.findall(s)
    if not parts or "".join(n + u for n, u in parts) != s:
        return None
    return sum(float(n) * DURATION_UNIT[u] for n, u in parts)


def path_only(uri):
    return uri.split("?", 1)[0]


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


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(ts))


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


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="127.0.0.1:8319")
    ap.add_argument("--cpa-log", default="/root/.cli-proxy-api/logs/main.log")
    ap.add_argument("--nginx-log", default="/var/log/nginx/cpa-violwatch.log")
    ap.add_argument("--out", default="/root/cpa-guard/viol-records")
    ap.add_argument("--keep-days", type=float, default=3)
    ap.add_argument("--ring-mb", type=int, default=64, help="内存里最多放多少 MB 压缩后的请求原文")
    ap.add_argument("--ring-minutes", type=int, default=30, help="请求原文在内存里最多放多久")
    a = ap.parse_args()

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
    log(f"启动：监听 {a.listen}，记录写到 {a.out}，保留 {a.keep_days:g} 天")
    while True:
        for line in ngx.lines():
            w.nginx_line(line)
        for line in cpa.lines():
            w.cpa_line(line)
        now = time.time()
        w.process(now)
        w.prune(now)
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())

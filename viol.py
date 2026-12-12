# Copyright (c) 2026 EmanuellaS826 (https://github.com/EmanuellaS826/cpa-antigravity-fake429-guard)
# SPDX-License-Identifier: MIT
"""cpa_guard --viol：记录谷歌标为 VIOLATIVE 的请求，每天发汇总邮件。

nginx 镜像只在内存中压缩暂存。按账号和时间关联 CPA、nginx 日志，
只把被标事件的候选请求写到 --viol-dir。可选用 newAPI 日志推测用户。
"""
import datetime
import fcntl
import gzip
import http.server
import io
import json
import math
import os
import re
import signal
import stat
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
from contextlib import suppress
from functools import partial
from itertools import islice
from pathlib import Path

CPA_LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\] \[([0-9a-f]{8}|-{8})\] \[\w+\s*\] \[[^\]]+\] (.*)$")
VIOLATIVE = re.compile(r"safetySignals (\w+)=VIOLATIVE auth=(\S+)")
AUTH = re.compile(r"\bauth(?:_file)?=([^\s,\"]+\.json)")
GIN = re.compile(r'^(\d{3}) \|\s+(\S+) \|\s+(\S+) \| (\w+)\s+"([^"]*)"')
DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(h|ms|m|s|µs|us|ns)")
DURATION_UNIT = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "µs": 1e-6, "us": 1e-6, "ns": 1e-9}
NGINX_LINE = re.compile(r'^(\d+\.\d+) (\d+\.\d+) \d{3} ([0-9a-f]{32}) "([^"]*)"$')
MODEL_IN_PATH = re.compile(r"/models/([^/:?]+)")
BLOB = re.compile(r"(data:[^,;]{1,100};base64,)?[A-Za-z0-9+/=\r\n_-]+")   # 图片、文件的 base64
BLOB_MIN = 4096                # 这么长的 base64 字符串才算图片或文件
SKIP_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "x-goog-api-key", "cookie", "x-viol-rid"}
MAX_CANDIDATES = 3
SETTLE_SECONDS = 5        # 请求结束后再等几秒，让两边日志都写完
GIVE_UP_SECONDS = 900     # 候选请求一直没结束，最多等这么久
RING_MB, RING_MINUTES = 64, 30
RING_ENTRIES = 4096
MAX_BODY = 32 << 20
MAX_HANDLERS = 4
PRUNE_EVERY = 600         # 多久检查一次存储（保留时间、总大小）
REPORT_RETRY = 3600       # 发报告失败后多久再试
NEWAPI_GAP = 1.0          # 两次 newAPI 查询之间至少隔几秒（newAPI 按 IP 限流）
NEWAPI_TYPES = (2, 5)     # newAPI 日志类型：2 = 消费（成功），5 = 错误


def env(name):
    return os.environ.get(name, "").strip()


def log_line(msg, prefix=""):
    print(time.strftime("%Y-%m-%d %H:%M:%S ") + prefix + msg, flush=True)


log = partial(log_line, prefix="[viol] ")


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

    def put(self, rid, received, method, path, headers, stream, length):
        item = {"received": received, "method": method, "path": path, "headers": headers}
        buf = io.BytesIO()
        if length > MAX_BODY:
            item["body_missing"] = "太大没存"
        else:
            compressor = zlib.compressobj(1)
            while length > 0:
                chunk = stream.read(min(length, 64 << 10))
                if not chunk:
                    return  # 连接提前断开
                buf.write(compressor.compress(chunk))
                length -= len(chunk)
            buf.write(compressor.flush())
        item["blob"] = buf.getvalue()
        with self.lock:
            old = self.items.pop(rid, None)
            if old:
                self.size -= len(old["blob"])
            self.items[rid] = item
            self.size += len(item["blob"])
            self._evict(received)

    def _evict(self, now):
        while self.items:
            it = next(iter(self.items.values()))
            if len(self.items) <= RING_ENTRIES and self.size <= self.max_bytes and now - it["received"] <= self.max_age:
                break
            self.items.popitem(last=False)
            self.size -= len(it["blob"])

    def get(self, rid):
        with self.lock:
            return self.items.get(rid)

    def dump(self):
        with self.lock:
            count, size = len(self.items), self.size
            last = list(islice(reversed(self.items.items()), 5))
        log(f"内存里 {count} 个请求，压缩后 {size >> 10} KB；最近："
            + "；".join(f"{rid} {it['method']} {path_only(it['path'])}" for rid, it in reversed(last)))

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
            self.pos = f.tell()
        *done, self.buf = (self.buf + data).split(b"\n")
        return [line.decode("utf-8", "replace") for line in done]


def strip_blobs(obj):
    """就地替换大段 base64（图片、文件）。"""
    if not isinstance(obj, (dict, list)):
        return
    for k, v in obj.items() if isinstance(obj, dict) else enumerate(obj):
        if isinstance(v, str) and len(v) >= BLOB_MIN and BLOB.fullmatch(v):
            obj[k] = f"（这里原来是 {len(v) >> 10} KB 的图片或文件，为了控制大小没存）"
        elif isinstance(v, (dict, list)):
            strip_blobs(v)


def trim_turns(body, keep):
    """对话只留第一段和最后 keep 段（Gemini 的 contents 或 OpenAI 的 messages）。"""
    if not isinstance(body, dict):
        return
    for key in ("contents", "messages"):
        lst = body.get(key)
        if isinstance(lst, list) and len(lst) > keep + 2:
            text = f"中间省略了 {len(lst) - 1 - keep} 段"
            filler = {"parts": [{"text": text}]} if key == "contents" else {"content": text}
            body[key] = lst[:1] + [{"role": "（省略）", **filler}] + lst[-keep:]


@dataclass
class PackedBody:
    """多候选时只保留压缩数据，编码时逐个展开。"""
    blob: bytes
    text: bool = False
    strip: bool = False

    def unpack(self):
        raw = zlib.decompress(self.blob)
        if not self.text:
            try:
                body = json.loads(raw)
            except ValueError:
                self.text = True
        if self.text:
            return raw.decode("utf-8", "replace")
        if self.strip:
            strip_blobs(body)
        return body


def encode(rec, cap=None):
    """流式压缩，坏字符换成 ?；超过 cap 提前返回 None。"""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=6, mtime=0) as gz:
        for chunk in json.JSONEncoder(ensure_ascii=False, default=PackedBody.unpack).iterencode(rec):
            gz.write(chunk.encode("utf-8", "replace"))
            if cap is not None and buf.tell() > cap:
                return None
    if cap is not None and buf.tell() > cap:  # close 才写完压缩缓冲和尾部
        return None
    return buf.getvalue()


def trim_steps(cands):
    """每次只裁一项，让 shrink 试压后决定是否继续。"""
    def drop_body(c, why):
        c.pop("body", None)
        c.pop("body_text", None)
        c.setdefault("body_missing", why)

    def remove_images(c):
        body = c.get("body")
        if isinstance(body, PackedBody):
            body.strip = True
        else:
            strip_blobs(body)

    first = cands[0] if cands else {}
    others = [c for c in cands if c["rank"] > 1]
    for c in others:
        remove_images(c)
    yield "候选 2、3 的图片"
    for c in cands:
        if c["rank"] <= 1:
            remove_images(c)
    yield "所有图片"
    for c in others:
        drop_body(c, "为了控制大小没存")
    yield "候选 2、3 的原文"
    for keep in (20, 6):
        body = first.get("body")
        if isinstance(body, PackedBody):
            body = first["body"] = body.unpack()  # 此时其他候选的原文已丢弃
        trim_turns(body, keep)
        yield f"候选 1 中间的对话（只留开头和最后 {keep} 段）"
    drop_body(first, "太大，为了控制大小没存")
    yield "候选 1 的原文"


def shrink(rec, cap):
    for c in rec["candidates"]:
        model = request_model(c)
        if model:
            c["model"] = model
    steps = trim_steps(rec["candidates"])
    while True:
        blob = encode(rec, cap)
        if blob is not None:
            return blob
        what = next(steps, None)
        if what is None:
            return encode(rec)  # 只剩说明文字时即使超限也存
        rec.setdefault("trimmed", []).append(what)


class Watcher:
    def __init__(self, ring, out_dir, keep_hours, store_bytes, record_bytes):
        self.ring = ring
        self.out = out_dir
        self.keep = keep_hours * 3600
        self.store_bytes = store_bytes
        self.record_bytes = record_bytes
        self.reqs = {}          # CPA 短请求号 -> CpaRequest
        self.nginx = []         # (结束时间, 耗时, nginx 请求号, uri)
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
            self.nginx.append((float(m[1]), float(m[2]), m[3], m[4]))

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
        path = path_only(r.path)
        for end, rt, nrid, uri in self.nginx:
            if nrid in used or path_only(uri) != path:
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
        return all(r.end is not None and now >= r.end + SETTLE_SECONDS for r in cands[:MAX_CANDIDATES])

    def process(self, now):
        keep = []
        for f in self.flags:
            cands = self.candidates(f)
            if not self.ready(f, cands, now):
                keep.append(f)
                continue
            try:                                 # 一条写不出来不能拖住别的，也不能每秒重试
                self.write(f, cands)
            except Exception as exc:  # noqa: BLE001
                log(f"这条记录写不了，跳过：{exc.__class__.__name__}: {exc}")
        self.flags = keep

    def write(self, f, cands):
        total = len(cands)
        used = set()
        items = []
        for rank, r in enumerate(cands[:MAX_CANDIDATES], 1):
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
                    if "body_missing" in it:
                        c["body_missing"] = it["body_missing"]
                    else:
                        packed = PackedBody(it["blob"])
                        body = packed.unpack()
                        key = "body_text" if packed.text else "body"
                        c[key] = body
                        if total > 1:
                            model = request_model(c)
                            if model:
                                c["model"] = model
                            c[key] = packed
                        del body
            items.append(c)
        rec = {"flag": {"time": stamp(f.ts), "epoch": f.ts, "signal": f.signal, "auth": f.auth},
               "candidates_total": total, "candidates": items,
               "note": "rank 1 最可能是被标的那个请求（按结束时间和被标时间的接近程度排）；CPA 日志时间只精确到秒。"}
        blob = shrink(rec, self.record_bytes)
        local = time.localtime(f.ts)
        d = os.path.join(self.out, time.strftime("%Y-%m-%d", local))
        os.makedirs(d, mode=0o700, exist_ok=True)
        short = re.sub(r"[^A-Za-z0-9@._-]", "_", f.auth.removesuffix(".json"))[:60]
        base = time.strftime("%H%M%S", local) + f"-{f.signal}-{short}"
        path = os.path.join(d, base + ".json.gz")
        n = 1
        while os.path.exists(path):
            n += 1
            path = os.path.join(d, f"{base}-{n}.json.gz")
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(blob)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        got = sum(1 for c in items if "body" in c or "body_text" in c)
        trimmed = f"，为了控制大小去掉了：{'、'.join(rec['trimmed'])}" if rec.get("trimmed") else ""
        log(f"已记录 {path}（{len(blob) >> 10} KB；候选 {total} 个，存了 {len(items)} 个，有原文 {got} 个{trimmed}）")
        self.last_prune = 0                      # 写完马上检查总大小

    # ---- 清理 ----
    def prune(self, now):
        horizon = now - self.ring.max_age
        self.reqs = {k: r for k, r in self.reqs.items()
                     if (r.end or r.first) >= horizon or (r.end is None and r.first >= now - 2 * GIVE_UP_SECONDS)}
        self.nginx = [n for n in self.nginx if n[0] >= horizon]
        self.ring.expire(now)
        if now - self.last_prune < PRUNE_EVERY:
            return
        self.last_prune = now
        prune_store(self.out, now, self.keep, self.store_bytes)


def day_dirs(out):
    root = Path(out)
    if not root.is_dir():
        return []
    dirs = []
    for d in root.iterdir():
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", d.name) or d.is_symlink() or not d.is_dir():
            continue
        with suppress(ValueError):
            datetime.date.fromisoformat(d.name)
            dirs.append(d)
    return dirs


def prune_store(out, now, keep_seconds, store_bytes):
    """删掉超过保留时间的记录，再从最旧的删起，直到总大小不超过上限。"""
    files = []
    dirs = day_dirs(out)
    for d in dirs:
        try:
            paths = list(d.iterdir())
        except FileNotFoundError:
            continue
        for p in paths:
            if not p.name.endswith((".json.gz", ".json.gz.tmp")):
                continue
            try:
                st = p.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            age = now - st.st_mtime
            if age > keep_seconds or (p.name.endswith(".tmp") and age > 3600):
                p.unlink(missing_ok=True)
            elif p.name.endswith(".json.gz"):
                files.append((st.st_mtime, st.st_size, p))
    total = sum(s for _, s, _ in files)
    for _, size, p in sorted(files):
        if total <= store_bytes:
            break
        p.unlink(missing_ok=True)
        total -= size
        log(f"记录总大小超过上限，删掉最旧的 {os.path.relpath(p, out)}")
    for d in dirs:
        with suppress(FileNotFoundError):
            if not any(d.iterdir()):
                d.rmdir()


def make_handler(ring):
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 30

        def _take(self):
            received = time.time()
            self.close_connection = True
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            rid = self.headers.get("X-Viol-Rid", "")
            if n >= 0 and rid and self.path.startswith("/v1"):
                headers = {k: v for k, v in self.headers.items() if k.lower() not in SKIP_HEADERS}
                ring.put(rid, received, self.command, self.path, headers, self.rfile, n)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_GET = do_DELETE = do_PATCH = _take

        def log_message(self, *a):
            pass

    return Handler


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_HANDLERS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        # 在线程创建前限流，满了直接回 204，不等请求体。
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 204 No Content\r\nConnection: close\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


# ===================== 每天的报告 =====================

def request_model(c):
    if not isinstance(c, dict):
        return ""
    model = c.get("model")
    if isinstance(model, str) and 0 < len(model) <= 256:
        return model
    path = c.get("path")
    m = MODEL_IN_PATH.search(path) if isinstance(path, str) else None
    body = c.get("body")
    model = m.group(1) if m else body.get("model") if isinstance(body, dict) else None
    return model if isinstance(model, str) and len(model) <= 256 else ""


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
        # User-Agent 要自己写：Cloudflare 默认拦 Python-urllib（错误 1010）
        req = urllib.request.Request(f"{self.url}/api/log/?{urllib.parse.urlencode(query)}",
                                     headers={"Authorization": "Bearer " + self.token, "Accept": "application/json",
                                              "User-Agent": "viol-watch/1.0"})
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

    def parts(obj, key):
        value = obj.get(key)
        return value if isinstance(value, list) else []

    si = body.get("systemInstruction") or body.get("system_instruction")
    if isinstance(si, dict):
        out.append(("system", "\n".join(text_of(p) for p in parts(si, "parts"))))
    for c in parts(body, "contents"):
        if isinstance(c, dict):
            out.append((str(c.get("role", "?")), "\n".join(text_of(p) for p in parts(c, "parts"))))
    for m in parts(body, "messages"):
        if not isinstance(m, dict):
            continue
        content = m.get("content")
        if isinstance(content, list):
            content = "\n".join(str(p.get("text", "（非文字内容，略）")) if isinstance(p, dict) else str(p) for p in content)
        elif not isinstance(content, str):
            content = str(content or "")
        if m.get("tool_calls"):
            content += "\n（调用工具）" + json.dumps(m["tool_calls"], ensure_ascii=False)
        out.append((str(m.get("role", "?")), content))
    return out


def clip(s, n):
    return s if len(s) <= n else s[:n] + f"\n……（后面还有 {len(s) - n} 字，完整内容见原始记录）"


def who_text(c, newapi_on):
    who = c.get("newapi")
    if who:
        return f"用户 {who['username']}，令牌 {who['token_name']}，模型 {who['model']}（按时间推测）"
    return "没对上" if newapi_on else "没配置 newAPI，不查"


def readable(rec, newapi_on):
    f = rec["flag"]
    lines = [f"# {f['time']} {f['signal']}", "", f"- 被标的号：{f['auth']}",
             f"- 当时这个号上的候选请求：{rec['candidates_total']} 个，这里存了 {len(rec['candidates'])} 个；第 1 个最可能。"]
    if rec.get("trimmed"):
        lines.append(f"- 为了控制大小去掉了：{'、'.join(rec['trimmed'])}")
    lines.append("")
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


def summary(day, total, by_who, by_model, by_auth, newapi, skipped, out_dir, keep_hours):
    def table(title, cnt):
        return [f"{title}："] + [f"  {n:>4}  {k}" for k, n in cnt.most_common()] + [""]

    head = [f"CPA 违规标记记录（{day}），共 {total} 条。", "",
            "每条只记被谷歌标了的那几个请求；按最可能的那个请求（候选 1）统计。"]
    if newapi:
        head.append("newAPI 用户是按时间推测的，可能不准。")
        if newapi.error:
            head.append(f"这次读 newAPI 日志失败：{newapi.error}")
    else:
        head.append("没配置 newAPI（NEWAPI_URL、NEWAPI_TOKEN），不查是哪个用户。")
    if skipped:
        head.append(f"附件太大：有 {len(skipped)} 条只附了可读版（.md），原始记录留在服务器 {out_dir} 里，"
                    f"最多保留 {keep_hours:g} 小时：")
        head += [f"  {k}" for k in skipped]
    head.append("")
    if newapi:
        head += table("按 newAPI 用户 / 令牌", by_who)
    return "\n".join(head + table("按模型", by_model) + table("按反重力账号", by_auth))


class Reporter:
    """每天发一次未发送的记录；逐条读取，避免把所有原文同时放进内存。"""

    def __init__(self, out_dir, report_at, zone, mail_bytes, keep_hours, mailer, event):
        self.out = out_dir
        self.state_path = os.path.join(out_dir, "report-state.json")
        self.lock_path = os.path.join(out_dir, "report-state.lock")
        self.at = report_at
        self.zone = zone
        self.mail_bytes = mail_bytes          # 附件里原始记录加起来的上限
        self.keep_hours = keep_hours
        self.mailer = mailer
        self.event = event
        self.retry_after = 0.0
        self.done_day = None      # 最近一次处理完的日子（缓存，免得每秒读状态文件）
        self.fail_day = None      # 这一天已经推过"发不出去"了
        self.thread = None

    def _load_state(self):
        try:
            with open(self.state_path, encoding="utf-8") as f:
                d = json.load(f)
            if not (isinstance(d, dict) and isinstance(d.get("sent"), list)
                    and all(isinstance(k, str) for k in d["sent"]) and isinstance(d.get("last_day"), str)):
                raise ValueError("报告发送记录格式不对")
            return set(d["sent"]), d["last_day"]
        except FileNotFoundError:
            return set(), ""

    def _save_state(self, sent, last_day):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"sent": sorted(sent), "last_day": last_day}, f)
        os.replace(tmp, self.state_path)

    def _read(self, key):
        """返回 (压缩的原文件, 解析后的记录)；读不了（包括刚被清理掉）返回 (None, None)。"""
        try:
            blob = (Path(self.out) / key).read_bytes()
            return blob, json.loads(gzip.decompress(blob))
        except (OSError, ValueError, EOFError, zlib.error, RecursionError) as e:
            log(f"跳过读不了的记录 {key}：{e}")
            return None, None

    def due(self, now):
        local = datetime.datetime.fromtimestamp(now, self.zone)
        today = local.strftime("%Y-%m-%d")
        if now < self.retry_after or (local.hour, local.minute) < self.at or self.done_day == today:
            return False
        try:
            _, self.done_day = self._load_state()
        except Exception as exc:
            self._backoff(now, exc)
            return False
        return self.done_day != today

    def maybe_start(self, now):
        if (self.thread and self.thread.is_alive()) or not self.due(now):
            return
        self.thread = threading.Thread(target=self._run_safe, args=(now,), daemon=True, name="viol-report")
        self.thread.start()

    def _run_safe(self, now):
        try:
            self.run(now)
        except Exception as exc:  # noqa: BLE001 - 报告出错不能拖垮别的，也不能每秒重试
            self._backoff(time.time(), exc)

    def _backoff(self, now, exc):
        self.retry_after = now + REPORT_RETRY
        log(f"报告出错（{exc.__class__.__name__}: {str(exc)[:200]}），1 小时后再试")

    def build(self, keys, day):
        """把这些记录打成一个 zip：汇总、每条的可读版（.md），原始记录（.json.gz）放到 mail_bytes 为止。"""
        url, token = env("NEWAPI_URL"), env("NEWAPI_TOKEN")
        newapi = NewApi(url, token) if url and token else None
        if newapi:
            ends = []
            for key in keys:
                _, rec = self._read(key)
                if isinstance(rec, dict) and isinstance(rec.get("candidates"), list):
                    for c in rec["candidates"]:
                        end = c.get("end_epoch") if isinstance(c, dict) else None
                        if isinstance(end, (float, int)) and 0 <= end < 1e12:
                            ends.append(end)
                del rec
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
                base = key.removesuffix(".json.gz").replace("/", "_")
                try:
                    for c in rec["candidates"]:
                        c["newapi"] = newapi.match(c) if newapi else None
                    top = rec["candidates"][0] if rec["candidates"] else {}
                    who = top.get("newapi")
                    auth = str(rec["flag"]["auth"])
                    md = readable(rec, bool(newapi))
                    by_who[f"{who['username']} / {who['token_name']}" if who else "没对上"] += 1
                    by_model[request_model(top) or "?"] += 1
                    by_auth[auth] += 1
                except Exception as exc:
                    log(f"这条记录读不了 {key}：{exc.__class__.__name__}")
                    md = "这条记录读不了"
                zf.writestr(f"{base}.md", md.encode("utf-8", "replace"))
                if raw_total + len(blob) <= self.mail_bytes:
                    zf.writestr(f"{base}.json.gz", blob, compress_type=zipfile.ZIP_STORED)
                    raw_total += len(blob)
                else:
                    skipped.append(key)
                del blob, rec
            text = summary(day, total, by_who, by_model, by_auth, newapi, skipped, self.out, self.keep_hours)
            text = text.encode("utf-8", "replace").decode("utf-8")
            zf.writestr("汇总.txt", text)
        top_who = [k for k, _ in by_who.most_common(3) if k != "没对上"] if newapi else []
        return total, text, buf.getvalue(), top_who

    def run(self, now=None, dry_run=None):
        """返回 True = 处理完（发了或没东西可发）；False = 出错，稍后再试。"""
        now = now or time.time()
        os.makedirs(self.out, mode=0o700, exist_ok=True)
        with open(self.lock_path, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)     # --viol-report-now 和常驻进程不会同时发
            sent, last_day = self._load_state()
            present = [f"{d.name}/{name}" for d in sorted(day_dirs(self.out))
                       for name in sorted(os.listdir(d)) if name.endswith(".json.gz")]
            sent.intersection_update(present)
            keys = [k for k in present if k not in sent]
            day = datetime.datetime.fromtimestamp(now, self.zone).strftime("%Y-%m-%d")
            if not keys:
                log("报告：没有新记录，不发邮件")
                if not dry_run:
                    self._save_state(sent, day)
                return True
            if not dry_run and not env("SMTP_HOST"):
                log(f"报告：有 {len(keys)} 条新记录，但没配置邮件（SMTP_HOST），记录留在 {self.out}")
                self._save_state(sent, day)
                return True
            total, text, blob, top_who = self.build(keys, day)
            if dry_run:
                Path(dry_run).write_bytes(blob)
                print(text)
                print(f"zip {len(blob)} 字节，已写到 {dry_run}（没发邮件，没记已发）")
                return True
            if total and not self.mailer(f"CPA 违规标记 {day}：{total} 条", text, blob, f"viol-{day}.zip"):
                self._save_state(sent, last_day)
                self.retry_after = time.time() + REPORT_RETRY
                log("报告邮件没发出去，1 小时后再试")
                if self.fail_day != day:
                    self.fail_day = day
                    self.event("VIOL_FAIL", "违规记录日报发不出去",
                               f"有 {total} 条新记录，邮件发送失败（原因见 guard 日志），1 小时后自动再试。")
                return False
            self._save_state(present, day)  # 读不了的记录也算处理过，不每天重试
            log(f"报告：已发送 {total} 条，附件 {len(blob) >> 10} KB")
            if total:
                who = f"，主要是 {'、'.join(top_who)}" if top_who else ""
                self.event("VIOL", f"昨天以来有 {total} 条请求被谷歌标了违规{who}", "详细内容见报告邮件。")
            return True


# ===================== 和 cpa_guard 接上 =====================

def limit(value, scale, option):
    scaled = value * scale
    if not math.isfinite(scaled) or scaled < 0:
        raise ValueError(f"{option} 要填非负的有限数字")
    return int(scaled)


def make_reporter(a, mailer, event):
    try:
        zone = zoneinfo.ZoneInfo(a.viol_report_tz)
    except (ValueError, zoneinfo.ZoneInfoNotFoundError):
        raise ValueError(f"--viol-report-tz 写错了：{a.viol_report_tz!r}（例如 Asia/Shanghai）") from None
    s = a.viol_report_at
    m = re.fullmatch(r"(\d{1,2}):(\d\d)", s.strip())
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise ValueError(f"--viol-report-at 要写成 时:分，例如 08:00；现在是 {s!r}")
    at = int(m.group(1)), int(m.group(2))
    limit(a.viol_keep_hours, 3600, "--viol-keep-hours")
    return Reporter(a.viol_dir, at, zone, limit(a.viol_mail_mb, 1 << 20, "--viol-mail-mb"),
                    a.viol_keep_hours, mailer, event)


def start(a, mailer, event):
    """启动镜像监听、日志跟踪和定时报告。"""
    dump_pending = False

    def status(*_):
        nonlocal dump_pending
        dump_pending = True

    signal.signal(signal.SIGUSR1, status)
    reporter = make_reporter(a, mailer, event)
    ring = Ring(RING_MB << 20, RING_MINUTES * 60)
    host, port = a.viol_listen.rsplit(":", 1)
    port = int(port)
    if not 0 <= port <= 65535:
        raise ValueError("--viol-listen 端口写错了")
    w = Watcher(ring, a.viol_dir, a.viol_keep_hours, limit(a.viol_store_mb, 1 << 20, "--viol-store-mb"),
                limit(a.viol_record_mb, 1 << 20, "--viol-record-mb"))
    cpa, ngx = Tail(os.path.join(a.log_dir, "main.log")), Tail(a.viol_nginx_log)
    stop = threading.Event()

    def loop():
        nonlocal dump_pending
        while not stop.is_set():
            try:
                if dump_pending:
                    dump_pending = False
                    ring.dump()
                for line in ngx.lines():
                    w.nginx_line(line)
                for line in cpa.lines():
                    w.cpa_line(line)
                now = time.time()
                w.process(now)
                w.prune(now)
                reporter.maybe_start(now)
            except Exception as exc:  # noqa: BLE001 - 不能停
                log(f"出错（已忽略，继续）：{exc.__class__.__name__}: {exc}")
            stop.wait(1)

    mail = "邮件已配置" if env("SMTP_HOST") else "没配置邮件，不发报告"
    newapi = "查 newAPI 用户" if env("NEWAPI_URL") and env("NEWAPI_TOKEN") else "不查 newAPI 用户"
    srv = Server((host, port), make_handler(ring))
    listener = None
    try:
        listener = threading.Thread(target=srv.serve_forever, daemon=True, name="viol-listen")
        watcher = threading.Thread(target=loop, daemon=True, name="viol-watch")
        listener.start()
        watcher.start()
        log(f"开始：监听 {a.viol_listen}，记录在 {a.viol_dir}（最多 {a.viol_keep_hours:g} 小时、共 {a.viol_store_mb:g} MB、"
            f"每条 {a.viol_record_mb:g} MB）；每天 {a.viol_report_tz} {a.viol_report_at} 发报告（{mail}，{newapi}）")
    except Exception:
        stop.set()
        try:
            if listener and listener.is_alive():
                srv.shutdown()
        finally:
            srv.server_close()
        raise


def add_arguments(ap):
    g = ap.add_argument_group("违规记录（viol）")
    g.add_argument("--viol", action="store_true", help="打开违规记录：存被谷歌标违规的请求原文，每天发报告（要先配 nginx，见 README 第 12 节）")
    g.add_argument("--viol-listen", default="127.0.0.1:8319", help="接收 nginx 复制过来的请求，默认 127.0.0.1:8319")
    g.add_argument("--viol-nginx-log", default="/var/log/nginx/cpa-violwatch.log", help="nginx 的专用访问日志")
    g.add_argument("--viol-dir", default="/root/cpa-guard/viol-records", help="记录放在哪")
    g.add_argument("--viol-keep-hours", type=float, default=72, help="记录最多保留几小时，默认 72")
    g.add_argument("--viol-store-mb", type=float, default=200, help="全部记录最多占多少 MB，默认 200（超了先删最旧的）")
    g.add_argument("--viol-record-mb", type=float, default=5, help="每条记录压缩后最多多少 MB，默认 5（超了先去掉图片）")
    g.add_argument("--viol-report-at", default="08:00", help="每天几点发报告（--viol-report-tz 时区），默认 08:00")
    g.add_argument("--viol-report-tz", default="Asia/Shanghai", help="默认 Asia/Shanghai")
    g.add_argument("--viol-mail-mb", type=float, default=12, help="报告附件里原始记录加起来最多多少 MB，默认 12（超出的只附可读版）")
    g.add_argument("--viol-report-now", action="store_true", help="现在把没发过的记录发一次报告，然后退出")
    g.add_argument("--viol-dry-run", metavar="ZIP", help="和 --viol-report-now 一起用：不发邮件、不记已发，把 zip 写到这个文件")

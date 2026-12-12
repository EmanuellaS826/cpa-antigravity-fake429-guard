#!/usr/bin/env python3
# Copyright (c) 2026 EmanuellaS826 (https://github.com/EmanuellaS826/cpa-antigravity-fake429-guard)
# SPDX-License-Identifier: MIT
"""给 viol 功能改 nginx：在"反代到 CPA 的那个 location"里加 mirror，并加一个接收镜像的 location。

只用 python3 标准库。保守：只有"恰好找到一处反代到 CPA 端口的 location、结构看得懂"才会改，
改之前先备份，改完跑 nginx -t，不通过就恢复原样、什么都不重新加载。

  python3 setup_nginx.py --port 8317 --dry-run     只显示会怎么改（diff），不动任何文件
  python3 setup_nginx.py --port 8317 --check       只判断状态
  python3 setup_nginx.py --port 8317               备份、修改、nginx -t、重新加载
  python3 setup_nginx.py --restore                 用备份把 nginx 配置还原（卸载时用）

退出码：0 已改好（--check / --dry-run：可以改）  3 以前就改好了  4 没找到（没有 nginx 或没有反代到该端口的 location）
        5 找到好几处，不敢选  6 结构看不懂 / 只改了一半  7 nginx -t 没通过，已还原  8 还原时发现文件被人改过
        9 nginx 本来的配置就有错  1 其他错误
"""
import argparse
import datetime
import difflib
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

MIRROR_URI = "/__viol_mirror"
FORMAT_NAME = "violwatch"
LOG_FORMAT = "log_format violwatch '$msec $request_time $status $request_id \"$uri\"';"
VIOL_LOG = "/var/log/nginx/cpa-violwatch.log"
HTTP_INCLUDES = {'/etc/nginx/mime.types', 'mime.types', '/etc/nginx/sites-enabled/*', '/etc/nginx/conf.d/*.conf'}
RECORD = "patch.json"

EXIT_OK, EXIT_ALREADY, EXIT_NOT_FOUND, EXIT_AMBIGUOUS, EXIT_UNSUPPORTED = 0, 3, 4, 5, 6
EXIT_TEST_FAILED, EXIT_CHANGED, EXIT_BROKEN = 7, 8, 9

PROXY_RE = re.compile(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)(?:[/?]|$)")


class ParseError(Exception):
    pass


# ---------------------------------------------------------------- nginx 配置的最小解析（带位置）

class Node:
    def __init__(self, name, args, start):
        self.name, self.args, self.start = name, args, start
        self.open = self.close = None  # '{' 和 '}' 的位置（块才有）
        self.end = start               # 简单指令：分号后一位
        self.children = []
        self.parent = None

    @property
    def is_block(self):
        return self.open is not None


def tokenize(s):
    toks, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
        elif c == "#":
            while i < n and s[i] != "\n":
                i += 1
        elif c in "{};":
            toks.append((c, c, i, i + 1))
            i += 1
        elif c in "\"'":
            j = i + 1
            while j < n and s[j] != c:
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                raise ParseError("引号没有闭合")
            toks.append(("word", s[i + 1:j], i, j + 1))
            i = j + 1
        else:
            j = i
            while j < n and not s[j].isspace() and s[j] not in ";{}":
                if s[j] == "$" and s[j + 1:j + 2] == "{":  # ${var}
                    k = s.find("}", j)
                    if k < 0:
                        raise ParseError("${ 没有闭合")
                    j = k + 1
                else:
                    j += 1
            toks.append(("word", s[i:j], i, j))
            i = j
    return toks


def parse(s):
    root = Node("", [], 0)
    stack, words = [root], []

    def attach(node):
        node.parent = stack[-1]
        stack[-1].children.append(node)

    for kind, text, start, end in tokenize(s):
        if kind == "word":
            words.append((text, start))
        elif kind in (';', '{'):
            if not words:
                raise ParseError('缺少指令名')
            node = Node(words[0][0], [w[0] for w in words[1:]], words[0][1])
            node.end = end
            attach(node)
            if kind == '{':
                node.open = start
                stack.append(node)
            words = []
        else:  # }
            if words or len(stack) == 1:
                raise ParseError("} 位置不对")
            stack[-1].close = start
            stack[-1].end = end
            stack.pop()
    if words or len(stack) != 1:
        raise ParseError("括号没有配对")
    return root


def walk(node):
    for ch in node.children:
        yield ch
        yield from walk(ch)


def args(node, name):
    return [c.args for c in node.children if c.name == name]


# ---------------------------------------------------------------- 找文件、找 location

def read_text(path):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def write_text(path, text, expected=None):
    """同目录替换；不覆盖检查后被别人改过的文件。"""
    directory = os.path.dirname(os.path.abspath(path))
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        try:
            f.write(text.encode('utf-8', 'surrogateescape'))
            if expected is not None:
                st = os.stat(path)
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
                os.fchmod(f.fileno(), st.st_mode & 0o7777)
            f.flush()
            os.fsync(f.fileno())
            if os.path.islink(path) or (expected is not None and read_text(path) != expected):
                raise ValueError('文件已变化，请手动检查配置和备份。')
            os.replace(f.name, path)
        finally:
            if os.path.exists(f.name):
                os.unlink(f.name)


def run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace', timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return p.returncode, p.stdout


def loaded_files(files):
    """nginx 实际加载的配置文件（按真实路径去重）。--file 指定了就只看指定的。"""
    if files:
        paths = list(files)
    else:
        if not shutil.which("nginx"):
            return None, "这台机器上没有 nginx（找不到 nginx 命令）"
        code, out = run(["nginx", "-T"])
        if code != 0:
            raise RuntimeError('nginx -T 失败，请在本机检查原配置。')
        paths = re.findall(r"^# configuration file (.+):$", out, re.M)
    seen, result = set(), []
    for p in paths:
        real = os.path.realpath(p)
        if real not in seen and os.path.isfile(real):
            seen.add(real)
            result.append(real)
    return result, ""


class Site:
    def __init__(self, path):
        self.path = path
        self.text = read_text(path)
        self.root = parse(self.text)  # 可能抛 ParseError

    def line_no(self, pos):
        return self.text.count("\n", 0, pos) + 1


def proxy_port(loc):
    for ch in loc.children:
        if ch.name == "proxy_pass" and ch.args:
            m = PROXY_RE.match(ch.args[0])
            if m:
                return int(m.group(1))
    return None


def find_candidates(sites, port):
    found = []
    for site in sites:
        for node in walk(site.root):
            if node.name == "location" and node.is_block and proxy_port(node) == port:
                found.append((site, node))
    return found


# ---------------------------------------------------------------- 判断状态、生成修改

def line_start(text, pos):
    return text.rfind("\n", 0, pos) + 1


def indent_of(text, pos):
    """pos 所在行，pos 之前只有空白就返回这段空白，否则 None。"""
    seg = text[line_start(text, pos):pos]
    return seg if not seg.strip() else None


def mirror_block(port):
    # nginx 自己按已缓冲的请求体生成 Content-Length，不照抄客户端的长度或分块编码。
    return f'''location = {MIRROR_URI} {{
    internal;
    proxy_pass http://127.0.0.1:{port}$request_uri;
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_set_header X-Viol-Rid $request_id;
    proxy_set_header User-Agent $http_user_agent;
    proxy_set_header Content-Type $content_type;
    proxy_connect_timeout 1s;
    proxy_send_timeout 5s;
    proxy_read_timeout 5s;
    access_log off;
    error_log /var/log/nginx/cpa-violwatch-error.log crit;
}}'''


def location_lines(log, inherited):
    return [f'mirror {MIRROR_URI};', 'mirror_request_body on;', *inherited,
            f'access_log {log} {FORMAT_NAME};']


def inspect_site(site, loc, sites, a):
    def directives(block):
        return [(n.name, n.args, n.is_block) for n in block.children]

    # 只接受直接写在 server、location 和单一 http 中的配置。
    server = loc.parent
    if server.name != 'server' or server.parent.name not in ('', 'http'):
        raise ValueError('站点结构不明确')
    http = [(s, n) for s in sites for n in s.root.children if n.name == 'http']
    if len(http) > 1:
        raise ValueError('找到多个 http 块')
    # nginx -T 只列出文件，不能判断任意 include 的继承关系。只允许常见的站点集合和 mime 文件。
    for s in sites:
        for n in walk(s.root):
            if n.name == 'include' and n.parent.name in ('server', 'location', 'if'):
                raise ValueError('站点使用 include，无法确认反代和日志设置')
            if n.name == 'include' and n.parent.name == 'http' and n.args[0] not in HTTP_INCLUDES:
                raise ValueError('http 使用自定义 include')
            if n.parent is s.root and n.name in ('access_log', 'mirror', 'proxy_pass', 'mirror_request_body',
                                                  'proxy_request_buffering', 'location', 'proxy_pass_request_body',
                                                  'proxy_set_body', 'proxy_method', 'client_body_in_file_only'):
                raise ValueError('配置分散在多个文件中')
            if n.name == 'include' and n.parent is s.root and n.args != ['/etc/nginx/modules-enabled/*.conf']:
                raise ValueError('无法确定 include 的作用范围')
    scopes = [(site, loc), (site, server), *http]
    for _, scope in scopes:
        if any(args(scope, k) for k in ('proxy_set_body', 'proxy_method', 'client_body_in_file_only')):
            raise ValueError('上级或反代位置修改了请求体或方法')
        if scope is not loc and (args(scope, 'mirror') or args(scope, 'mirror_request_body')):
            raise ValueError('上级已有镜像设置')
        for name in ('access_log', 'proxy_request_buffering', 'proxy_pass_request_body'):
            if any(v[:1] == ['off'] for v in args(scope, name)):
                raise ValueError(f'发现 {name} off')
    if args(loc, 'location') or args(loc, 'if'):
        raise ValueError('反代位置中有嵌套配置')

    formats = [n.args for s in sites for n in walk(s.root)
               if n.name == 'log_format' and n.args[:1] == [FORMAT_NAME]]
    targets = [c for c in server.children if c.name == 'location' and c.args[-1:] == [MIRROR_URI]]
    if formats or targets or args(loc, 'mirror') or args(loc, 'mirror_request_body'):
        expected = parse(mirror_block(a.mirror_port)).children[0]
        if (formats == [parse(LOG_FORMAT).children[0].args] and len(targets) == 1 and
                targets[0].args == expected.args and args(loc, 'mirror') == [[MIRROR_URI]] and
                args(loc, 'mirror_request_body') == [['on']] and [a.log, FORMAT_NAME] in args(loc, 'access_log') and
                directives(targets[0]) == directives(expected)):
            return None  # 已配置
        raise ValueError('已有镜像或日志配置与要求不符')
    if a.log != VIOL_LOG:
        raise ValueError('自定义日志路径请手动配置')
    for source, scope in scopes:
        logs = [source.text[c.start:c.end] for c in scope.children if c.name == 'access_log']
        if logs:
            return [] if scope is loc else logs
    raise ValueError('找不到明确的 access_log，不能猜测原日志路径')


def build_new_text(site, loc, mirror_port, inherited):
    text, server = site.text, loc.parent
    eol = "\r\n" if text.count("\r\n") * 2 > text.count("\n") else "\n"

    s_ind = indent_of(text, server.start)
    l_ind = indent_of(text, loc.start)
    loc_close_ind = indent_of(text, loc.close)
    srv_close_ind = indent_of(text, server.close)
    if None in (s_ind, l_ind, loc_close_ind, srv_close_ind):
        raise ValueError("server 或 location 的括号和别的内容写在同一行，看不懂排版")

    first = loc.children[0] if loc.children else None
    inner = indent_of(text, first.start) if first is not None else None
    if inner is None:
        inner = l_ind + "    "
    loc_add = ''.join(inner + line + eol for line in location_lines(VIOL_LOG, inherited))
    srv_add = eol + ''.join(l_ind + line + eol for line in mirror_block(mirror_port).splitlines())

    edits = [(line_start(text, server.start), s_ind + LOG_FORMAT + eol + eol),
             (line_start(text, loc.close), loc_add), (line_start(text, server.close), srv_add)]

    new = text
    for pos, add in sorted(edits, key=lambda e: -e[0]):
        new = new[:pos] + add + new[pos:]
    return new


# ---------------------------------------------------------------- nginx 动作

def apply_change(a, path, before, after):
    """失败时只回滚本次写入；配置被别人改动或重载结果不明时保留恢复记录。"""
    write_text(path, after, before)
    if not a.no_test and run(['nginx', '-t'])[0]:
        write_text(path, before, after)
        print('nginx -t 没通过，已还原，未重载。')
        return EXIT_TEST_FAILED
    if read_text(path) != after:
        raise ValueError('检查时配置被改动，未重载。请手动检查。')
    if not a.no_reload:
        reload_cmd = ['systemctl', 'reload', 'nginx']
        if run(reload_cmd)[0]:
            write_text(path, before, after)
            if run(['nginx', '-t'])[0] or run(reload_cmd)[0]:
                raise ValueError('重载失败，已恢复文件。请检查 nginx 和备份。')
            print('重载失败，已恢复并重载旧配置。')
            return 1
        print('已重新加载 nginx。')
    return EXIT_OK


def sha256(text):
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def label(site, loc):
    return f"{site.path} 第 {site.line_no(loc.start)} 行"


def manual_hint(a):
    print('手动配置前请核对原有日志、镜像和请求缓冲设置。不要重复添加已有项。')
    print('# http 内，server 外：', LOG_FORMAT, sep='\n')
    print('# CPA 的 location 内，保留原 access_log，若有继承请把原指令复制到这里：')
    print(*location_lines(a.log, []), sep='\n')
    print('# 同一 server 内：', mirror_block(a.mirror_port), sep='\n')
    print('确认接收进程和端口后，再执行 nginx -t && systemctl reload nginx。')


# ---------------------------------------------------------------- 主要流程

def do_patch(a):
    if a.port == a.mirror_port:
        print('CPA 和镜像接收端口不能相同。')
        return EXIT_UNSUPPORTED
    try:
        paths, why = loaded_files(a.file)
    except RuntimeError as exc:
        print(exc)
        return EXIT_BROKEN
    if paths is None:
        print(why)
        return EXIT_NOT_FOUND
    sites = []
    for p in paths:
        try:
            sites.append(Site(p))
        except (ParseError, OSError) as exc:
            print(f'无法解析 {p}（{exc}），不自动修改。')
            manual_hint(a)
            return EXIT_UNSUPPORTED
    found = find_candidates(sites, a.port)
    if not found:
        print(f"没有找到反代到 CPA 端口 {a.port} 的 location（proxy_pass http://127.0.0.1:{a.port}）。")
        print("可能 CPA 没有放在 nginx 后面，或者 nginx 是用 upstream 名字 / 别的写法反代的。")
        manual_hint(a)
        return EXIT_NOT_FOUND
    if len(found) > 1:
        print(f"找到 {len(found)} 处反代到 CPA 端口 {a.port} 的 location，不敢自己选：")
        for site, loc in found:
            print("  - " + label(site, loc))
        manual_hint(a)
        return EXIT_AMBIGUOUS
    site, loc = found[0]
    try:
        inherited = inspect_site(site, loc, sites, a)
        if inherited is None:
            print(f'nginx 已配置（{label(site, loc)}）。')
            return EXIT_ALREADY
        new = build_new_text(site, loc, a.mirror_port, inherited)
        parse(new)  # 改完的文本自己再解析一遍，括号不配对就不要写
    except (ValueError, ParseError) as exc:
        print(f"{label(site, loc)}：{exc}")
        manual_hint(a)
        return EXIT_UNSUPPORTED

    if a.dry_run or a.check:
        if a.dry_run:
            sys.stdout.writelines(difflib.unified_diff(
                site.text.splitlines(True), new.splitlines(True),
                fromfile=site.path, tofile=site.path + '（修改后）', n=0))
        print(f"可以自动修改：{label(site, loc)}")
        return EXIT_OK

    if not a.no_test and not shutil.which("nginx"):
        print("找不到 nginx 命令，没法做 nginx -t，所以不改。")
        return EXIT_NOT_FOUND
    os.makedirs(a.backup_dir, mode=0o700, exist_ok=True)
    record = os.path.join(a.backup_dir, RECORD)
    if os.path.exists(record):
        print('已有 nginx 修改记录，请先确认旧备份。')
        return EXIT_CHANGED
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    backup = os.path.join(a.backup_dir, f"{os.path.basename(site.path)}.{stamp}.bak")
    write_text(backup, site.text)
    write_text(record, json.dumps({'file': site.path, 'backup': backup, 'sha256': sha256(new),
                                  'original_sha256': sha256(site.text), 'port': a.port}))
    rc = apply_change(a, site.path, site.text, new)
    if rc:
        os.remove(record)
    else:
        print(f'已修改：{label(site, loc)}')
        print(f'原文件备份在：{backup}')
    return rc


def do_restore(a):
    record = os.path.join(a.backup_dir, RECORD)
    rec_path = os.path.join(a.reapply, RECORD) if a.reapply else record
    try:
        with open(rec_path, encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError):
        print("没有找到我们改过 nginx 的记录，不用还原。")
        return EXIT_NOT_FOUND
    target, backup = rec["file"], rec["backup"]
    if not os.path.isfile(backup):
        print(f"备份文件不见了：{backup}，没法自动还原，请手动把 viol 加的三处配置删掉。")
        return 1
    if not os.path.isfile(target):
        print(f"{target} 不存在了，没有可还原的。")
        return 1
    cur = read_text(target)
    original = read_text(backup)
    if a.reapply:
        patched = read_text(os.path.join(a.reapply, 'patched'))
        if (cur != original or sha256(original) != rec.get('original_sha256') or
                sha256(patched) != rec.get('sha256') or os.path.lexists(record)):
            print('配置或备份已变化，不能恢复镜像。')
            return EXIT_CHANGED
        write_text(record, read_text(rec_path))
        rc = apply_change(a, target, cur, patched)
        if rc:                                   # 已确认还原成原样，记录作废；结果不明时 apply_change 会抛错，记录保留
            os.remove(record)
        return rc
    if sha256(cur) != rec.get('sha256') or sha256(original) != rec.get('original_sha256'):
        print('配置或备份已变化，或旧备份缺少校验值。请手动核对，不自动覆盖。')
        return EXIT_CHANGED
    if a.dry_run:
        # 还原可能会添加含密钥的旧行，只显示行号和修改范围。
        for line in difflib.unified_diff(cur.splitlines(True), original.splitlines(True), n=0):
            if line.startswith('@@'):
                sys.stdout.write(line)
        return EXIT_OK
    if a.check:
        return EXIT_OK
    if a.save_patch:
        write_text(os.path.join(a.save_patch, 'patched'), cur)
        write_text(os.path.join(a.save_patch, RECORD), read_text(record))
    rc = apply_change(a, target, cur, original)
    if rc:
        return rc
    os.remove(rec_path)
    print(f'已还原：{target}')
    return EXIT_OK


def main():
    ap = argparse.ArgumentParser(description="给 viol 功能自动改 nginx（加 mirror）")
    ap.add_argument("--port", type=int, default=8317, help="CPA 的端口，默认 8317")
    ap.add_argument('--log', default=VIOL_LOG, help='检查已配置的专用访问日志路径')
    ap.add_argument("--mirror-port", type=int, default=8319, help="viol 接收镜像请求的端口，默认 8319")
    ap.add_argument("--file", action="append", help="只看这个配置文件（可重复；默认看 nginx 实际加载的全部文件）")
    ap.add_argument("--backup-dir", default=os.path.join(os.environ.get("INSTALL_DIR", "/root/cpa-guard"), "nginx-backup"))
    ap.add_argument("--dry-run", action="store_true", help="只显示会怎么改，不动文件")
    ap.add_argument("--check", action="store_true", help="只判断能不能改、是不是已经改好")
    ap.add_argument("--restore", action="store_true", help="用备份还原 nginx 配置")
    ap.add_argument('--snippet', action='store_true', help='仅显示手动配置示例')
    ap.add_argument('--save-patch', help=argparse.SUPPRESS)
    ap.add_argument('--reapply', help=argparse.SUPPRESS)
    ap.add_argument('--force', action='store_true', help='不再支持强制覆盖，请手动核对')
    ap.add_argument("--no-test", action="store_true", help="不跑 nginx -t（只用于测试）")
    ap.add_argument("--no-reload", action="store_true", help="不重新加载 nginx（只用于测试）")
    a = ap.parse_args()
    try:
        if a.snippet:
            manual_hint(a)
            return EXIT_OK
        if a.reapply and (a.check or a.dry_run or a.no_test or a.no_reload):
            ap.error('恢复镜像时必须检查并重载 nginx')
        if a.force:
            print('不能强制还原，请手动核对备份。')
            return EXIT_CHANGED
        if a.check or a.dry_run:
            return do_restore(a) if a.restore else do_patch(a)
        if a.no_test and not (a.no_reload and a.file):
            ap.error('--no-test 只允许与 --file --no-reload 一起用于离线测试')
        with open('/run/cpa-guard-nginx.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return do_restore(a) if a.restore or a.reapply else do_patch(a)
    except (OSError, ValueError, KeyError) as exc:
        print(f'出错：{exc}')
        return 1


if __name__ == "__main__":
    sys.exit(main())

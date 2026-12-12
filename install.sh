#!/usr/bin/env bash
# Copyright (c) 2026 EmanuellaS826 (https://github.com/EmanuellaS826/cpa-antigravity-fake429-guard)
# SPDX-License-Identifier: MIT
# 在 CPA 服务器上用 root 运行。用法见 --help 和 DEPLOY.md。
set +x
set -euo pipefail
umask 077

REPO_URL=https://github.com/EmanuellaS826/cpa-antigravity-fake429-guard
export CPA_GUARD_REF=${CPA_GUARD_REF:-main}
FILES=(cpa_guard.py find_trigger.py viol.py setup_nginx.py install.sh guard.env.example)
INSTALL_DIR=${INSTALL_DIR:-/root/cpa-guard}
export INSTALL_DIR
SERVICE=${SERVICE_NAME:-cpa-guard}
UNIT=/etc/systemd/system/$SERVICE.service
ENVF=$INSTALL_DIR/guard.env
NGINX_BACKUP=$INSTALL_DIR/nginx-backup
MANIFEST=$INSTALL_DIR/.cpa-guard-install
LEGACY=/etc/systemd/system/viol-watch.service
VIOL_DEFAULT_LOG=/var/log/nginx/cpa-violwatch.log

KEYS=(CPA_MGMT_KEY SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS MAIL_FROM MAIL_TO BARK_URL MAIL_EVENTS
    CPA_DIR LOG_DIR CPA_BASE CPA_API_KEY REWRITE_MODEL HOURLY_BUDGET DAILY_BUDGET REPORT_ONLY
    VIOL_WATCH VIOL_REPORT_AT NEWAPI_URL NEWAPI_TOKEN VIOL_NGINX_LOG)

CHECK_ONLY=0 UNATTENDED=0 NGINX_AUTO=0 MANUAL=0 ACTION=menu PURGE=0

usage() {
    cat <<'TXT'
用法：bash install.sh [选项]
  无选项                  打开菜单（非终端自动用 --unattended）
  --unattended, -y        读取 guard.env，检查并安装
  --check                 只检查、发测试通知，不安装
  --setup-nginx           允许无人值守安装为违规记录修改 nginx
  --manual-nginx          先启动接收端，再手动配置 nginx 并验证日志
  --uninstall [--purge]   卸载并尝试还原 nginx；--purge 同时删除设置和记录
TXT
}

for arg in "$@"; do
    case $arg in
        --check) CHECK_ONLY=1 UNATTENDED=1 ;;
        --unattended | -y) UNATTENDED=1 ;;
        --setup-nginx) NGINX_AUTO=1 ;;
        --manual-nginx) MANUAL=1 ;;
        --uninstall) ACTION=uninstall UNATTENDED=1 ;;
        --purge) PURGE=1 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done
[[ -t 0 && -t 1 ]] || UNATTENDED=1

ok() { echo "  [OK] $*"; }
note() { echo "  [提醒] $*"; }
fail() { echo "[失败] $*" >&2; exit 1; }
step() { echo "== $*"; }

[[ $ACTION == uninstall || $PURGE == 0 ]] || fail "--purge 只能和 --uninstall 一起用"
[[ $ACTION != uninstall || $CHECK_ONLY == 0 ]] || fail "--check 不能和 --uninstall 一起用"
(( !MANUAL || !NGINX_AUTO )) || fail '不能同时选自动和手动配置 nginx'
[[ $CPA_GUARD_REF =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] || fail '请指定有效的版本号或提交号'
[[ $EUID == 0 ]] || fail "请用 root 运行"
[[ $SERVICE =~ ^[a-zA-Z0-9_-]+$ ]] || fail "服务名不正确"
[[ $INSTALL_DIR == /* && $(realpath -m "$INSTALL_DIR") == "$INSTALL_DIR" && $INSTALL_DIR != / ]] || fail "请用安装目录的绝对路径"
PY=$(type -P python3) || fail '请先安装 Python 3.9 或更新版本'
[[ $PY == /* && -f $PY && -x $PY && $PY != *[\"\$%\\]* && $PY != *[[:cntrl:]]* ]] || fail '请检查 Python 解释器路径'
unset "${KEYS[@]}"
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' || fail "需要 Python 3.9 或更新版本"
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
TMP=$(mktemp -d /tmp/cpa-guard.XXXXXX)
trap 'rm -rf -- "$TMP"' EXIT
export PYTHONDONTWRITEBYTECODE=1

# 独立脚本和压缩包用同一版本。先完整下载并检查退出码，再执行。
download() {
    local url=$REPO_URL/archive/${1:-$CPA_GUARD_REF}.tar.gz archive=$TMP/src.tar.gz
    step "下载 $CPA_GUARD_REF"
    if command -v curl >/dev/null; then
        curl -fsSL --retry 3 --connect-timeout 15 -o "$archive" "$url"
    elif command -v wget >/dev/null; then
        wget -q -O "$archive" "$url"
    else
        "$PY" -c 'import urllib.request,sys; urllib.request.urlretrieve(*sys.argv[1:])' "$url" "$archive"
    fi && tar xzf "$archive" --strip-components=1 -C "$TMP" &&
        [[ -f $TMP/install.sh && -f $TMP/cpa_guard.py ]]
}

resolve_ref() {
    if [[ $CPA_GUARD_REF =~ ^[0-9a-fA-F]{40}$ ]]; then echo "$CPA_GUARD_REF"; return; fi
    "$PY" - "$CPA_GUARD_REF" <<'PY'
import json, re, sys, urllib.request
url = 'https://api.github.com/repos/EmanuellaS826/cpa-antigravity-fake429-guard/commits/' + sys.argv[1]
try:
    with urllib.request.urlopen(url, timeout=15) as r:
        sha = json.load(r)['sha']
    if not re.fullmatch('[0-9a-f]{40}', sha):
        sys.exit(1)
    print(sha)
except (OSError, ValueError, KeyError, TypeError):
    sys.exit(1)
PY
}

if [[ ! -f $SRC/cpa_guard.py ]]; then
    download || fail "下载失败，请检查网络或手动下载完整仓库"
    bash "$TMP/install.sh" "$@"
    exit
fi

# 对话框；装不上 whiptail 时改用普通提问。
WT=()
ui_init() {
    [[ ${CPA_GUARD_UI:-} != plain ]] || return 0
    if ! locale charmap 2>/dev/null | grep -qi 'utf-\?8'; then export LC_ALL=C.UTF-8; fi
    local rows cols
    if [[ ${TERM:-dumb} == dumb ]] || ! tput cols >/dev/null 2>&1 || ! read -r rows cols < <(stty size) ||
        (( rows < 20 || cols < 64 )); then
        note '终端太小或不支持对话框，改用普通提问。'
        return 0
    fi
    if ! command -v whiptail >/dev/null; then
        step '安装 whiptail'
        if command -v apt-get >/dev/null; then
            DEBIAN_FRONTEND=noninteractive apt-get install -y whiptail >/dev/null 2>&1 ||
                { apt-get update >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y whiptail >/dev/null 2>&1; } || true
        elif command -v dnf >/dev/null; then
            dnf install -y newt >/dev/null 2>&1 || true
        elif command -v yum >/dev/null; then
            yum install -y newt >/dev/null 2>&1 || true
        fi
    fi
    if command -v whiptail >/dev/null && locale charmap 2>/dev/null | grep -qi 'utf-\?8'; then
        WT=(whiptail --backtitle 'cpa-guard 安装向导' --ok-button 确定 --cancel-button 取消 --yes-button 是 --no-button 否)
    else
        note '无法使用 whiptail，改用普通提问。'
    fi
}

# whiptail 不按中文显示宽度折行。先折行再算高度，长消息允许滚动。
dialog() {
    local mode=$1 title=$2 text=$3 rows cols line i ch width used h=7 result='' opts=()
    shift 3
    read -r rows cols < <(stty size) || { rows=24; cols=80; }
    (( cols > 80 )) && cols=80
    (( cols >= 64 && rows >= 20 )) || return 2
    while IFS= read -r line; do
        used=0
        for ((i=0; i<${#line}; i++)); do
            ch=${line:i:1}
            if [[ $ch == [\ -~] ]]; then width=1; else width=2; fi
            if (( used + width > cols - 14 )); then result+=$'\n'; used=0; ((h+=1)); fi
            result+=$ch
            ((used+=width))
        done
        result+=$'\n'
        ((h+=1))
    done <<<"$text"
    case $mode in
        --menu|--checklist)
            opts+=(--notags)
            [[ $mode != --checklist ]] || opts+=(--separate-output)
            ((h+=$1+1)) ;;
        --inputbox|--passwordbox) ((h+=2)) ;;
        --yesno) [[ $1 == yes ]] || opts+=(--defaultno); shift ;;
    esac
    if (( h >= rows )); then h=$((rows-1)); opts+=(--scrolltext); fi
    local rc=0
    "${WT[@]}" --title "$title" "${opts[@]}" "$mode" "${result%$'\n'}" "$h" "$((cols-6))" "$@" || rc=$?
    case $rc in 0|1) return "$rc" ;; 255) return 1 ;; *) return 2 ;; esac
}

plain() { WT=(); note '对话框不可用，改用普通提问。'; }

msg() {
    if ((${#WT[@]})); then dialog --msgbox "$@" && return 0; [[ $? == 2 ]] || return 0; plain; fi
    printf '\n== %s ==\n%s\n' "$@"; read -r -p '按回车继续 ' _ || true
}

info() {
    if ((${#WT[@]})); then dialog --infobox 检查中 "$1" || true; else step "$1"; fi
}

confirm() {
    local def=${3:-yes} prompt='Y/n' answer
    if ((${#WT[@]})); then dialog --yesno "$1" "$2" "$def" && return 0; [[ $? == 2 ]] || return 1; plain; fi
    [[ $def == yes ]] || prompt='y/N'
    printf '\n== %s ==\n%s\n' "$1" "$2"
    read -r -p "[$prompt] " answer || return 1
    [[ ${answer:-$def} =~ ^([yY]([eE][sS])?|是)$ ]]
}

# 只捕获 whiptail 的选择或输入，不捕获画面。
choose() {
    V=$(dialog "$@" 3>&1 1>&2 2>&3) && return 0
    [[ $? == 1 && -z $V ]] || plain
    return 1
}

menu() {
    local title=$1 text=$2 tags=() c
    shift 2
    if ((${#WT[@]})); then choose --menu "$title" "$text" "$(($#/2))" "$@" && return 0; ((${#WT[@]})) && return 1; fi
    printf '\n== %s ==\n%s\n' "$title" "$text"
    while (($#)); do
        tags+=("$1")
        printf '  %d) %s\n' "${#tags[@]}" "$2"
        shift 2
    done
    while read -r -p '输入序号，回车取消：' c && [[ -n $c ]]; do
        if [[ $c =~ ^[1-9]$ ]] && ((c<=${#tags[@]})); then V=${tags[c-1]}; return 0; fi
    done
    return 1
}

# ask 变量名 标题 提示 [默认值] [secret]。密码和 Bark 地址不显示，也不传给命令行。
ask() {
    local key=$1 title=$2 text=$3 preset=${!1:-${4:-}} mode=--inputbox args read_opts
    args=("$preset") read_opts=(-e -i "$preset")
    if [[ ${5:-} == secret ]]; then
        mode=--passwordbox args=() read_opts=(-s)
        [[ -z $preset ]] || text+=$'\n留空沿用已填的值。'
    fi
    while true; do
        if ((${#WT[@]})); then
            if ! choose "$mode" "$title" "$text" "${args[@]}"; then
                ((${#WT[@]})) || continue
                confirm 退出向导 '退出且不保存？' no && return 1
                continue
            fi
        else
            printf '\n== %s ==\n%s\n' "$title" "$text"
            IFS= read -r "${read_opts[@]}" -p '> ' V || return 1
            echo
        fi
        if [[ $mode == --passwordbox ]]; then
            V=${V:-$preset}
            [[ -n $V ]] || { msg 没有填 '请填写后继续。'; continue; }
        fi
        printf -v "$key" '%s' "$V"
        return 0
    done
}

# 把 guard.env 当数据读，不作为 shell 脚本执行。密钥只传给需要它的子进程。
load_env() {
    local k line
    for k in "${KEYS[@]}"; do printf -v "$k" %s ''; done
    [[ ! -L $ENVF ]] || fail 'guard.env 不能是符号链接'
    [[ -e $ENVF ]] || return 0
    [[ -f $ENVF && -O $ENVF && $(stat -c %h "$ENVF") == 1 ]] || fail '请使用 root 自有的普通 guard.env 文件'
    chmod 600 "$ENVF"
    "$PY" - "$ENVF" "${KEYS[@]}" >"$TMP/values" <<'PY' || fail "guard.env 格式不对，每行应为 KEY='值'"
import re, sys

for line in open(sys.argv[1], encoding='utf-8'):
    line = line.strip()
    if not line or line.startswith(('#', ';')):
        continue
    k, sep, v = line.partition('=')
    if not sep or not re.fullmatch(r'[A-Za-z_]\w*', k):
        sys.exit(1)
    if k not in sys.argv[2:]:
        continue
    if re.fullmatch(r"'[^']*'", v):
        v = v[1:-1]
    elif re.fullmatch(r'"(?:[^"\\]|\\.)*"', v):
        v = re.sub(r'\\([\\"$`])', r'\1', v[1:-1])
    elif not re.fullmatch(r'''[^\s'"\\]*''', v):
        sys.exit(1)
    print(k + '=' + v)
PY
    while IFS= read -r line; do printf -v "${line%%=*}" '%s' "${line#*=}"; done <"$TMP/values"
    rm -f "$TMP/values"
}

# 只在向导保存设置时写文件，保留手写的其他项和注释。升级不重写。
write_env() (
    export "${KEYS[@]}"
    "$PY" - "$ENVF" "$SRC/guard.env.example" "$1" "$SAVE" "${KEYS[@]}" <<'PY'
import os, re, sys
from pathlib import Path

target, template = map(Path, sys.argv[1:3])
dest, mode = sys.argv[3:5]
keys = sys.argv[5:] if mode == '1' else ['VIOL_WATCH']

def assignment(k):
    v = os.environ[k]
    if '\n' in v or '\r' in v:
        sys.exit('设置不能含换行')
    # bash 和 systemd 都支持这两种写法。
    if "'" not in v:
        return f"{k}='{v}'"
    return k + '="' + re.sub(r'([\\"$`])', r'\\\1', v) + '"'

lines = (target if target.exists() else template).read_bytes().decode().splitlines(keepends=True)
seen = set()
for i, line in enumerate(lines):
    k = line.lstrip().partition('=')[0]
    if k in keys:
        lines[i] = assignment(k) + ('\r\n' if line.endswith('\r\n') else '\n')
        seen.add(k)
with open(dest, 'w', encoding='utf-8') as f:
    f.writelines(lines)
    if lines and not lines[-1].endswith('\n'):
        f.write('\n')
    for k in keys:
        if k not in seen:
            print(assignment(k), file=f)
PY
)

valid_time() { [[ $1 =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; }
viol_conflict() { [[ -f /root/.config/systemd/user/viol-watch.service ]]; }

validate() {
    [[ -n $CPA_MGMT_KEY ]] || { echo '请填 CPA_MGMT_KEY'; return 1; }
    [[ -n $SMTP_HOST$BARK_URL ]] || { echo '邮件和 Bark 至少选一种'; return 1; }
    if [[ -n $SMTP_HOST ]]; then
        [[ -n $SMTP_USER && -n $SMTP_PASS ]] || { echo '请填 SMTP_USER 和 SMTP_PASS'; return 1; }
        [[ ${SMTP_PORT:-465} =~ ^(465|587)$ ]] || { echo 'SMTP_PORT 只能填 465 或 587'; return 1; }
    fi
    [[ $MAIL_EVENTS != 0 || -n $BARK_URL ]] || { echo 'MAIL_EVENTS=0 时必须填 BARK_URL'; return 1; }
    [[ $HOURLY_BUDGET =~ ^[0-9]*$ && $DAILY_BUDGET =~ ^[0-9]*$ ]] || { echo '预算请填数字'; return 1; }
    [[ $VIOL_WATCH == 1 ]] || return 0
    if viol_conflict; then echo '请先处理 root 用户级的 viol-watch 服务，避免占用同一端口'; return 1; fi
    valid_time "${VIOL_REPORT_AT:-08:00}" || { echo 'VIOL_REPORT_AT 应为 HH:MM，例如 08:00'; return 1; }
    [[ -z $NEWAPI_URL$NEWAPI_TOKEN || ( -n $NEWAPI_URL && -n $NEWAPI_TOKEN ) ]] || {
        echo 'NEWAPI_URL 和 NEWAPI_TOKEN 请同时填写或同时留空'; return 1;
    }
}

# 找 CPA、检查管理密钥和模型。只把非密钥参数传给 systemd。
detect_cpa() {
    local detected
    detected=$(cd "$SRC" && export CPA_DIR LOG_DIR CPA_BASE CPA_API_KEY CPA_MGMT_KEY REWRITE_MODEL VIOL_NGINX_LOG && "$PY" - <<'PY'
import glob, json, os, re, sys, urllib.error, urllib.request, urllib.parse
from pathlib import Path
import cpa_guard

sys.excepthook = lambda typ, *_: print(f'CPA 检查失败：{typ.__name__}', file=sys.stderr)

def say(msg):
    print("  " + msg, file=sys.stderr)

def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)

def env(name):
    return os.environ.get(name, "").strip()

# --- config.yaml
instances = 0
for exe in Path('/proc').glob('[0-9]*/exe'):
    try:
        instances += 'cli-proxy' in os.path.basename(os.readlink(exe)).lower()
    except OSError:
        continue
if instances > 1 and not (env('CPA_DIR') and env('LOG_DIR')):
    die('发现多个 CPA 进程，请明确填写 CPA_DIR 和 LOG_DIR')

def trusted(path):
    for part in (path, *path.parents):
        st = part.lstat()
        if st.st_uid != 0 or st.st_mode & 0o022:
            return False
    return path.is_file()

if env("CPA_DIR"):
    dirs = [env("CPA_DIR")]
    if not os.path.isfile(os.path.join(dirs[0], "config.yaml")):
        die(f"CPA_DIR={dirs[0]} 里没有 config.yaml")
else:
    found = set()
    for top in ("/root", "/opt", "/home", "/srv", "/usr/local", "/etc"):
        for depth in ("*", "*/*", "*/*/*"):
            for p in glob.glob(os.path.join(top, depth, "config.yaml")):
                if "node_modules" in p or p.startswith(os.environ["INSTALL_DIR"] + "/"):
                    continue
                try:
                    if not trusted(Path(p)):
                        continue
                    t = open(p, encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                if re.search(r"^\s*auth-dir\s*:", t, re.M) and "api-keys" in t:
                    found.add(os.path.dirname(os.path.realpath(p)))
    dirs = sorted(found)
    if not dirs:
        die('找不到可信的 CPA 配置。请核对所有者和权限，或明确填写 CPA_DIR 和 LOG_DIR。')
    if len(dirs) > 1:
        die("找到好几个像 CPA 的 config.yaml：" + "、".join(dirs) + "。请在 guard.env 里填 CPA_DIR 选定一个")
cpa_dir = dirs[0]
cfg = open(os.path.join(cpa_dir, "config.yaml"), encoding="utf-8", errors="replace").read()
say(f"[OK] CPA 配置：{cpa_dir}/config.yaml")

# --- address
m = re.search(r"^port\s*:\s*[\"']?(\d+)", cfg, re.M)
port = str(int(m.group(1))) if m else '8317'
base = (env("CPA_BASE") or f"http://127.0.0.1:{port}").rstrip("/")
url = urllib.parse.urlsplit(base)
if url.scheme == 'http' and url.hostname not in ('127.0.0.1', 'localhost', '::1'):
    die('远程 CPA 必须使用 https://')
if url.scheme not in ('http', 'https') or not url.hostname or url.username is not None or url.query or url.fragment:
    die('请检查 CPA_BASE，不要在地址里放密码或密钥')

def call(path, key):
    req = urllib.request.Request(base + path)
    req.add_unredirected_header('Authorization', 'Bearer ' + key)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (OSError, ValueError) as e:
        die(f'连不上 CPA：{type(e).__name__}。请检查 CPA_BASE 和 CPA 运行状态')

# --- management key
code, _ = call(cpa_guard.ft.MGMT + "/config", env("CPA_MGMT_KEY"))
if code in (401, 403):
    die("CPA_MGMT_KEY 不对：CPA 拒绝了（要填管理面板的登录密码明文）")
if code == 404:
    die("CPA 没有管理接口：config.yaml 里 remote-management 的 secret-key 没设，或者 CPA 版本太旧（要 8.1 以上）")
if code != 200:
    die(f"CPA 管理接口返回 {code}，不正常")
code, body = call(cpa_guard.ft.MGMT + cpa_guard.PROVIDER, env("CPA_MGMT_KEY"))
if code == 404:
    die("CPA 的 config.yaml 里没有 oauth → providers → antigravity 这一段。"
        "照仓库 README 第 3 节把那段配置加进 config.yaml，重启 CPA，再运行本脚本")
if code != 200:
    die(f"读取反重力配置返回 {code}，不正常")
say('[OK] 管理密码正确')
if "sensitive-patterns-replace" not in json.loads(body or b"{}"):
    say("[提醒] 反重力配置里还没有基础规则。不加也能用，但建议照 README 第 3 节加上，能少触发很多 429")

# --- client key + models
api_key = env("CPA_API_KEY") or cpa_guard.client_key(cfg)
if not api_key:
    die("config.yaml 里找不到 api-keys，请在 guard.env 填 CPA_API_KEY")
code, body = call("/v1/models", api_key)
if code != 200:
    die(f"用客户端密钥列模型返回 {code}。请在 guard.env 填一个能用的 CPA_API_KEY")
models = [x.get("id", "") for x in json.loads(body).get("data", [])]
wanted = [x.strip() for x in env("REWRITE_MODEL").split(",") if x.strip()] or ["deepseek-flash", "gemini-3.8-flash-high"]
missing = [x for x in wanted if x not in models]
rewrite = [x for x in wanted if x in models]
if env("REWRITE_MODEL") and missing:
    die("REWRITE_MODEL 里这些模型 CPA 没有：" + "、".join(missing))
if not rewrite:
    flash = [x for x in models if "flash" in x]
    die("CPA 里没有默认的翻译模型（deepseek-flash、gemini-3.8-flash-high）。请在 guard.env 填 REWRITE_MODEL，"
        "选一个便宜、快的模型，例如：" + "、".join(flash[:8] or models[:8]))
say("[OK] 翻译模型：" + ",".join(rewrite))

# --- logs
if env('LOG_DIR'):
    log_dir = env('LOG_DIR')
    if not os.path.isdir(log_dir):
        die('找不到 CPA 日志目录，请检查 LOG_DIR')
else:
    candidates = [Path(cpa_dir) / 'logs']
    m = re.search(r'''^auth-dir\s*:\s*["']?([^"'\s#]+)''', cfg, re.M)
    if m:
        candidates.append(Path(cpa_dir) / Path(m.group(1)).expanduser() / 'logs')
    logs = {p.resolve() for p in candidates if (p / 'main.log').is_file()}
    if len(logs) != 1:
        die('无法确认这份配置对应的日志，请明确填写 CPA_DIR 和 LOG_DIR')
    log_dir = str(logs.pop())
say(f"[OK] 日志目录：{log_dir}")
if not re.search(r"^\s*error-logs-max-files\s*:\s*[1-9]", cfg, re.M):
    say("[提醒] config.yaml 里没设 error-logs-max-files（建议 300，见 README 第 3 节），出错日志可能留不住")

values = [cpa_dir, log_dir, base, ','.join(rewrite), port, str(url.port or (443 if url.scheme == 'https' else 80))]
values.append('local' if url.hostname in ('localhost', '127.0.0.1', '::1') else 'remote')
if any(re.search(r'[\x00-\x1f"\\$%]', v) for v in values + [os.environ['INSTALL_DIR'], os.environ['VIOL_NGINX_LOG']]):
    die('路径、地址或模型名含 systemd 特殊字符')
print(*values, sep='\t')
PY
    ) || return 1
    IFS=$'\t' read -r DET_CPA_DIR DET_LOG_DIR DET_BASE DET_REWRITE DET_PORT BASE_PORT BASE_HOST <<<"$detected"
}

check_newapi() (
    [[ $VIOL_WATCH == 1 && -n $NEWAPI_URL$NEWAPI_TOKEN ]] || return 0
    export NEWAPI_TOKEN NEWAPI_URL
    "$PY" - <<'PY'
import json, os, sys, urllib.request, urllib.parse

url = os.environ['NEWAPI_URL'].strip().rstrip('/')
token = os.environ['NEWAPI_TOKEN'].strip()
if not url.startswith(('https://', 'http://')) or not token.startswith('nap_'):
    sys.exit('请填完整网址和 nap_ 开头的令牌')
try:
    parsed = urllib.parse.urlsplit(url)
    if not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment:
        sys.exit('请检查 newAPI 网址')
    if parsed.scheme == 'http' and parsed.hostname not in ('127.0.0.1', 'localhost', '::1'):
        sys.exit('远程 newAPI 必须使用 https://')
    req = urllib.request.Request(url + '/api/log/?p=1&page_size=1', headers={'User-Agent': 'viol-watch/1.0'})
    req.add_unredirected_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.load(r)
except Exception as e:
    sys.exit(f'newAPI 日志读取失败（{getattr(e, "code", type(e).__name__)}），请检查网址和 log:read 权限')
if not isinstance(data, dict) or data.get('success') is not True:
    sys.exit('请检查 newAPI 令牌和 log:read 权限')
PY
)

unit_dir() {
    if [[ -f $UNIT ]]; then sed -n 's/.*--cpa-dir "\([^"]*\)".*/\1/p' "$UNIT"; fi
}

# 测试只使用临时状态目录，不回显远端错误正文（可能包含密钥）。
send_test() (
    case ${1:-all} in mail) BARK_URL='' ;; bark) SMTP_HOST='' ;; esac
    export BARK_URL SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS MAIL_TO MAIL_FROM
    # pipefail 保留 --test-notify 的退出码；只允许输出已知的错误类型。
    if "$PY" "$SRC/cpa_guard.py" --cpa-dir "${DET_CPA_DIR:-${CPA_DIR:-$(unit_dir)}}" \
        --state-dir "$TMP/state" --test-notify 2>&1 |
        sed -nE 's/^.*(邮件|Bark) 通知失败：(SMTPAuthenticationError|TimeoutError|ConnectionRefusedError|OSError).*$/\1 通知失败：\2/p'; then
        return 0
    fi
    echo '请检查邮箱授权码、SMTP 端口或 Bark 地址。'
    return 1
)

nginx_helper() { "$PY" "$SRC/setup_nginx.py" --backup-dir "$NGINX_BACKUP" "$@"; }

# 这里只检查和征求同意，服务健康且端口归属核实后才允许写 nginx。
plan_nginx() {
    local rc=0 out
    [[ $DET_PORT != 8319 && $BASE_PORT != 8319 ]] || fail 'CPA 不能和镜像都用 8319 端口'
    command -v ss >/dev/null || fail '请先安装 ss（iproute2）以检查镜像端口'
    if ((MANUAL)); then NGINX=manual; return 0; fi
    if [[ $DET_PORT != "$BASE_PORT" || $BASE_HOST != local ]]; then
        out='自动配置要求 CPA_BASE 指向本机且端口与 config.yaml 一致。' rc=6
    else
        out=$(nginx_helper --check --port "$DET_PORT" --log "$LOG") || rc=$?
    fi
    if ((CHECK_ONLY)); then echo "$out"; return 0; fi
    if ((rc == 3)); then NGINX=existing; return 0; fi
    if ((rc == 0)); then
        if ((UNATTENDED)); then
            ((NGINX_AUTO)) || fail 'nginx 尚未配置。授权自动修改请加 --setup-nginx。'
        elif ! confirm '修改 nginx' "$out
启动并检查服务后，备份并添加镜像和专用日志？"; then rc=1; fi
        if ((rc == 0)); then NGINX=patch; return 0; fi
    fi
    ((UNATTENDED)) && fail "${out%%$'\n'*} 手动配置请加 --manual-nginx，先不要打开镜像。"
    msg '请检查 nginx' "${out%%$'\n'*} 先不要打开镜像。"
    menu 违规记录 '接下来怎么办？' manual '手动配置 nginx（含已配好）' skip '不开违规记录，继续安装' quit 停止安装 || return 1
    case $V in
        manual) NGINX=manual ;;
        skip)
            if ((SAVE == 0)); then
                confirm 关闭违规记录 '升级只会把 guard.env 的 VIOL_WATCH 清空，继续吗？' no || return 1
                SAVE=2
            fi
            VIOL_WATCH='' ;;
        *) return 1 ;;
    esac
}

main_pid() { systemctl show "$SERVICE" -p MainPID --value; }

check_listener() {
    local pid
    pid=$(main_pid) && [[ $pid =~ ^[1-9][0-9]*$ ]] &&
        ss -H -ltnp 'sport = :8319' | awk -v pid="$pid" '
            $4 == "127.0.0.1:8319" && index($0, "pid=" pid ",") {ok=1}
            END {exit !(NR == 1 && ok)}' || { echo '无法确认 8319 由 cpa-guard 监听。' >&2; return 1; }
}

# 手动镜像无法安全地自动撤回。提交部署后才请管理员配置，超时绝不关闭监听。
verify_manual() {
    local size i snippet
    size=$(stat -c %s "$LOG" 2>/dev/null || echo 0)
    snippet=$(nginx_helper --snippet --log "$LOG")
    if ((UNATTENDED)); then
        echo "接收端已就绪。现在可在另一终端配置并重载 nginx："
        echo "$snippet"
    else
        msg '接收端已就绪' "请在另一终端配置并重载 nginx，完成后继续。已配好可直接继续。
$snippet"
    fi
    note '请在 180 秒内通过 nginx 正常使用 CPA。只检查监听和日志增长，不验证正文或请求头。'
    for ((i=0; i<180; i++)); do
        if [[ -f $LOG ]] && (( $(stat -c %s "$LOG") > size )); then check_listener; return; fi
        sleep 1
    done
    fail '未看到日志增长，接收服务仍保留。请检查 nginx；停用服务前务必先移除手动镜像并重载 nginx。'
}

service_args() {
    local a="--cpa-dir \"$DET_CPA_DIR\" --log-dir \"$DET_LOG_DIR\" --state-dir \"$INSTALL_DIR/state\" --base \"$DET_BASE\""
    a="$a --rewrite-model \"$DET_REWRITE\" --hourly-budget ${HOURLY_BUDGET:-10} --daily-budget ${DAILY_BUDGET:-24}"
    [ "$REPORT_ONLY" != 1 ] || a="$a --no-apply"
    if [ "$VIOL_WATCH" = 1 ]; then
        a="$a --viol --viol-nginx-log \"${VIOL_NGINX_LOG:-$VIOL_DEFAULT_LOG}\" --viol-dir \"$INSTALL_DIR/viol-records\" --viol-report-at ${VIOL_REPORT_AT:-08:00}"
    fi
    echo "$a"
}

make_unit() {
    cat >"$1" <<UNITFILE
[Unit]
Description=cpa-guard: handle CPA Antigravity fake 429, watch accounts, record VIOLATIVE requests
After=network-online.target nginx.service
Wants=network-online.target

[Service]
EnvironmentFile=$ENVF
UMask=0077
ExecStart="$PY" -u "$INSTALL_DIR/cpa_guard.py" $(service_args)
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
UNITFILE
}

# 不接管别的程序或共享目录。无标记的旧安装只能包含已知文件。
check_dir() {
    local f
    [[ -e $INSTALL_DIR ]] || return 0
    [[ -d $INSTALL_DIR && -O $INSTALL_DIR ]] || fail '安装目录须归 root 所有'
    for f in "${FILES[@]}" guard.env state viol-records nginx-backup .cpa-guard-install; do
        [[ ! -L $INSTALL_DIR/$f ]] || fail '安装文件和数据目录不能是符号链接'
    done
    for f in "${FILES[@]}" unit; do
        local prev=$INSTALL_DIR/$f.prev
        if [[ -e $prev || -L $prev ]]; then
            [[ -f $prev && ! -L $prev && -O $prev ]] && grep -Fxq "$f.prev" "$MANIFEST" 2>/dev/null ||
                fail '备份路径不属于本次安装或不是普通文件，请手动检查。'
        fi
    done
    if [[ -f $MANIFEST ]]; then
        [[ -O $MANIFEST ]] && grep -Fxq cpa_guard.py "$MANIFEST" || fail '安装清单无效'
        return 0
    fi
    for f in "$INSTALL_DIR"/* "$INSTALL_DIR"/.[!.]* "$INSTALL_DIR"/..?*; do
        [[ -e $f || -L $f ]] || continue
        case ${f##*/} in
            cpa_guard.py|find_trigger.py|viol.py|viol_watch.py|setup_nginx.py|install.sh|guard.env|guard.env.example|state|viol-records|__pycache__|nginx-backup) ;;
            *) fail '目录中有其他文件，请用独立的安装目录。' ;;
        esac
    done
}

owns_unit() {
    [[ -f $1 && -O $1 && ! -L $1 ]] && "$PY" - "$1" "$INSTALL_DIR/$2" <<'PY'
import re, shlex, sys
lines = re.findall(r'^\s*ExecStart\s*=(.*)$', open(sys.argv[1]).read(), re.M)
if len(lines) != 1:
    sys.exit(1)
cmd = shlex.split(lines[0])
if cmd and re.fullmatch(r'.*/python3(?:\.\d+)?', cmd[0]):
    cmd = cmd[1:]
    if cmd[:1] == ['-u']:
        cmd = cmd[1:]
sys.exit(cmd[:1] != [sys.argv[2]])
PY
}

check_unit() {
    local fragment
    fragment=$(systemctl show "$SERVICE" -p FragmentPath --value 2>/dev/null || true)
    [[ -z $fragment || $fragment == "$UNIT" ]] || fail '同名服务来自其他位置，不修改。'
    if [[ -e $UNIT || -L $UNIT ]]; then owns_unit "$UNIT" cpa_guard.py || fail '同名服务不属于此安装，不修改。'; fi
}

rollback() {
    local f
    note '安装失败，正在恢复原版本。'
    if [[ $NGINX == patch && -f $NGINX_BACKUP/patch.json && $had_patch == 0 ]]; then
        nginx_helper --restore || { note 'nginx 状态不明，保留监听和备份，请手动检查。'; return 1; }
    fi
    systemctl stop "$SERVICE" || true
    if [[ -f $stage/unit.prev ]]; then
        install -m 644 "$stage/unit.prev" "$UNIT" || return 1
    else
        systemctl disable "$SERVICE" >/dev/null 2>&1 || true
        rm -f "$UNIT" || return 1
    fi
    for f in "${switch[@]}"; do
        if [[ -f $stage/$f.prev ]]; then mv -f "$stage/$f.prev" "$INSTALL_DIR/$f" || return 1
        else rm -f "$INSTALL_DIR/$f" || return 1; fi
    done
    systemctl daemon-reload || return 1
    if ((legacy_active)); then systemctl start viol-watch || return 1; fi
    if [[ -f $UNIT ]]; then
        if ((was_enabled)); then systemctl enable "$SERVICE" || return 1
        else systemctl disable "$SERVICE" || return 1; fi
        if ((was_active)); then systemctl restart "$SERVICE" || return 1; fi
    fi
    if [[ -f $stage/patch.json && ! -e $NGINX_BACKUP/patch.json ]]; then
        sleep 2
        check_listener && nginx_helper --reapply "$stage" || return 1
    fi
}

# 先完成所有复制，再切换。在子进程中直接运行，失败由 EXIT 回退。
deploy() (
    local f had_patch=0 legacy=0 legacy_active=0 switch=("${FILES[@]}" .cpa-guard-install)
    local was_active=0 was_enabled=0
    check_unit
    prepare_dir
    stage=$(mktemp -d "$INSTALL_DIR/.stage.XXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    for f in "${FILES[@]}"; do install -m 700 "$SRC/$f" "$stage/$f"; done
    if ((SAVE)); then write_env "$stage/guard.env"; switch+=(guard.env); fi
    make_unit "$stage/$SERVICE.service"
    printf '%s\n' "${FILES[@]}" guard.env >"$stage/.cpa-guard-install"
    for f in "${FILES[@]}" unit; do
        if [[ -f $INSTALL_DIR/$f.prev || ( $f != unit && -f $INSTALL_DIR/$f ) || ( $f == unit && -f $UNIT ) ]]; then
            echo "$f.prev" >>"$stage/.cpa-guard-install"
        fi
    done
    for f in state viol-records; do
        if [[ ! -e $INSTALL_DIR/$f ]] || grep -Fxq "$f/" "$MANIFEST" 2>/dev/null; then
            echo "$f/" >>"$stage/.cpa-guard-install"
            mkdir -p "$INSTALL_DIR/$f"
        fi
    done
    for f in "${switch[@]}"; do
        if [[ -e $INSTALL_DIR/$f ]]; then cp -p "$INSTALL_DIR/$f" "$stage/$f.prev"; fi
    done
    if [[ -f $UNIT ]]; then
        cp -p "$UNIT" "$stage/unit.prev"
        if systemctl is-active --quiet "$SERVICE"; then was_active=1; fi
        if systemctl is-enabled --quiet "$SERVICE"; then was_enabled=1; fi
    fi
    if [[ -f $NGINX_BACKUP/patch.json ]]; then had_patch=1; fi
    if [[ $VIOL_WATCH == 1 && -f $LEGACY ]]; then
        owns_unit "$LEGACY" viol_watch.py || fail '同名 viol-watch 不属于此安装，请先手动处理。'
        legacy=1
        if systemctl is-active --quiet viol-watch; then legacy_active=1; fi
    fi
    if [[ $VIOL_WATCH != 1 && $had_patch == 1 ]]; then
        check_listener || fail '原接收端不可用，请手动检查镜像。'
        nginx_helper --restore --save-patch "$stage"
    fi
    trap 'rollback && rm -rf -- "$stage" || note "请检查备份：$stage"' EXIT
    if ((legacy_active)); then systemctl stop viol-watch; fi
    for f in "${switch[@]}"; do mv -f "$stage/$f" "$INSTALL_DIR/$f"; done
    install -m 644 "$stage/$SERVICE.service" "$UNIT"
    step "启动 $SERVICE"
    systemctl daemon-reload
    systemctl enable "$SERVICE" >/dev/null
    systemctl restart "$SERVICE"
    sleep 5
    systemctl is-active --quiet "$SERVICE" || fail '服务未启动，请检查运行日志。'
    if [[ $VIOL_WATCH == 1 ]]; then
        check_listener
        if [[ $NGINX == patch ]]; then
            nginx_helper --port "$DET_PORT"
            check_listener
        fi
        [[ $NGINX == manual || -f $LOG ]] || fail '没有找到 nginx 专用日志。'
    fi
    trap 'rm -rf -- "$stage"' EXIT
    if ((legacy)); then
        systemctl disable viol-watch
        rm -f "$LEGACY"
        systemctl daemon-reload
    fi
    for f in "${FILES[@]}" unit; do
        if [[ -f $stage/$f.prev ]]; then mv -f "$stage/$f.prev" "$INSTALL_DIR/$f.prev"; fi
    done
)

confirm_restore() {
    [[ -f $NGINX_BACKUP/patch.json ]] || return 0
    if ((!UNATTENDED)); then confirm '还原 nginx' '停止监听前需还原 nginx，继续吗？' || return 1; fi
}

prepare_dir() {
    check_dir
    mkdir -p "$INSTALL_DIR"
    chmod 700 "$INSTALL_DIR"
}

summary() {
    echo "通知：${SMTP_HOST:+邮件 }${BARK_URL:+Bark}"
    [[ $MAIL_EVENTS != 0 ]] || echo '日常通知只发 Bark'
    if [[ $VIOL_WATCH == 1 ]]; then
        if [[ -n $SMTP_HOST ]]; then echo "违规记录：开启，有新记录时每天 ${VIOL_REPORT_AT:-08:00} 发报告"
        else echo "违规记录：只保存，未设邮箱（报告时间 ${VIOL_REPORT_AT:-08:00}）"; fi
        [[ -z $NEWAPI_URL ]] || echo 'newAPI：已设置'
    else
        echo '违规记录：关闭'
    fi
    echo "预算：每小时 ${HOURLY_BUDGET:-10} 次，每天 ${DAILY_BUDGET:-24} 次"
    [[ $REPORT_ONLY != 1 ]] || echo '只通知，不改规则'
}

apply() {
    local text NGINX=none LOG=${VIOL_NGINX_LOG:-$VIOL_DEFAULT_LOG}
    if [[ $VIOL_WATCH == 1 ]]; then
        plan_nginx || { msg 已取消 '未保存设置。'; return 0; }
    fi
    if ((CHECK_ONLY)); then echo '检查完成，未安装服务。'; return 0; fi
    if [[ $VIOL_WATCH != 1 ]]; then confirm_restore || return 0; fi
    step "安装到 $INSTALL_DIR"
    deploy
    if [[ $NGINX == manual ]]; then verify_manual; fi
    text="$SERVICE 已启动，开机自动运行。
$(summary)

日志：journalctl -u $SERVICE -f
状态：systemctl status $SERVICE
菜单：bash $INSTALL_DIR/install.sh
处理记录：$INSTALL_DIR/state/events.log"
    [[ $VIOL_WATCH != 1 ]] || text+=$'\n'"违规记录：$INSTALL_DIR/viol-records"
    if ((UNATTENDED)); then echo "安装完成。$text"; else msg 安装完成 "$text"; fi
}

run_unattended() {
    local error
    if [[ ! -f $ENVF ]]; then
        ((CHECK_ONLY)) && fail "请先填写 $ENVF"
        prepare_dir
        install -m 600 "$SRC/guard.env.example" "$ENVF"
        echo "已生成配置文件：$ENVF。填好管理密码和通知方式后再运行。"
        exit 2
    fi
    step "读取 $ENVF"
    load_env
    error=$(validate) || fail "$error"
    step '检查 CPA 和模型'
    detect_cpa || fail 'CPA 检查失败，原因见上方'
    error=$(check_newapi 2>&1) || fail "$error"
    step '发测试通知'
    error=$(send_test) || fail "测试通知没发出去：$error"
    ok '测试通知已发出，请确认收到。'
    apply
}

uninstall() {
    local f purge=$PURGE
    check_unit
    if ((!UNATTENDED)); then confirm 卸载 "停用并删除 $SERVICE 服务？" no || return 0; fi
    if [[ -f $NGINX_BACKUP/patch.json ]]; then
        confirm_restore || return 0
        nginx_helper --restore || fail 'nginx 未还原，保留原服务和备份，请手动处理。'
    fi
    if [[ -f $UNIT ]]; then
        systemctl disable --now "$SERVICE" >/dev/null 2>&1 || fail "无法停用 $SERVICE"
        rm -f "$UNIT"
        systemctl daemon-reload
    fi
    if [[ -d $INSTALL_DIR ]]; then
        if ((!UNATTENDED)) && confirm 删除数据 '删除程序、设置和本次安装创建的记录目录？' no; then purge=1; fi
        if ((purge)); then
            [[ -f $MANIFEST ]] || fail '无安装清单，请手动清理旧文件。'
            for f in "${FILES[@]}" guard.env "${FILES[@]/%/.prev}" unit.prev; do
                if grep -Fxq "$f" "$MANIFEST"; then rm -f -- "$INSTALL_DIR/$f"; fi
            done
            for f in state viol-records; do
                if grep -Fxq "$f/" "$MANIFEST"; then rm -rf -- "$INSTALL_DIR/$f"; fi
            done
            rm -f -- "$MANIFEST"
            rmdir "$INSTALL_DIR" 2>/dev/null || true
        fi
    fi
    [[ ! -d $INSTALL_DIR ]] || note "已保留 $INSTALL_DIR"
    if ((UNATTENDED)); then echo '卸载完成。'; else msg 卸载完成 '服务已删除。'; fi
}

# 设置向导。各页可以取消，只有最终确认后才保存。
wiz_cpa() {
    while true; do
        ask CPA_MGMT_KEY 'CPA 管理密码' '请输入 CPA 管理面板的登录密码，不是客户端密钥。' '' secret || return 1
        info '检查管理密码、模型和日志…'
        if detect_cpa 2>"$TMP/check"; then msg 'CPA 检查通过' "$(<"$TMP/check")"; return 0; fi
        msg 没通过 "$(<"$TMP/check")"
        menu 重试 '请选择：' retry '重新输入管理密码' dirs '指定配置和日志目录' model '指定翻译模型' quit '退出向导' || return 1
        case $V in
            dirs) ask CPA_DIR 'CPA 配置目录' 'config.yaml 所在目录，留空自动查找。' || return 1
                  ask LOG_DIR 'CPA 日志目录' 'main.log 所在目录，留空自动查找。' || return 1 ;;
            model) ask REWRITE_MODEL 翻译模型 '多个模型用英文逗号隔开。' || return 1 ;;
            quit) return 1 ;;
        esac
    done
}

mail_settings() {
    local choices=() old=$SMTP_HOST
    [[ -z $SMTP_HOST ]] || choices+=(keep '沿用现有服务器和端口')
    menu '邮件：邮箱类型' '发件邮箱要先开通 SMTP。' "${choices[@]}" qq 'QQ 邮箱' 163 '163 邮箱' \
        gmail Gmail outlook 'Outlook / Hotmail' other '其他邮箱' || return 1
    case $V in
        qq|163|gmail) SMTP_HOST=smtp.$V.com SMTP_PORT=465 ;;
        outlook) SMTP_HOST=smtp-mail.outlook.com SMTP_PORT=587 ;;
        other)
            ask SMTP_HOST '邮件：服务器地址' '例如 smtp.example.com' || return 1
            [[ -n $SMTP_HOST ]] || { msg 没有填 '请填 SMTP 服务器地址。'; return 1; }
            menu '邮件：端口' '请选择 SMTP 端口。' 465 '465（SSL）' 587 '587（STARTTLS）' || return 1
            SMTP_PORT=$V ;;
    esac
    [[ $old == "$SMTP_HOST" ]] || SMTP_PASS=''
    while true; do
        ask SMTP_USER '邮件：发件邮箱' '请输入邮箱地址。' || return 1
        [[ $SMTP_USER == ?*@?* ]] && break
        msg 格式不对 '请填完整邮箱地址。'
    done
    ask SMTP_PASS '邮件：授权码' '填写 SMTP 授权码或应用专用密码。' '' secret &&
        ask MAIL_TO '邮件：收件邮箱' '留空发给自己，多个地址用英文逗号隔开。'
}

wiz_channel() {
    local channel=$1 name=$2 error
    while true; do
        if [[ $channel == mail ]]; then mail_settings || return 1
        else ask BARK_URL Bark '输入 Bark 地址：https://api.day.app/你的密钥' '' secret || return 1; fi
        info "正在发${name}测试通知…"
        if error=$(send_test "$channel"); then msg "${name}已发出" '请确认收到测试通知。'; return 0; fi
        menu "${name}没发出去" "$error" retry '重新填写' skip '先继续，以后再改' quit '退出向导' || return 1
        case $V in skip) return 0 ;; quit) return 1 ;; esac
    done
}

wiz_notify() {
    local mail=ON bark=OFF picks
    [[ -z $BARK_URL ]] || bark=ON
    [[ -n $SMTP_HOST || $bark == OFF ]] || mail=OFF
    while true; do
        if ((${#WT[@]})); then
            if ! choose --checklist 通知方式 '空格勾选，至少选一种。' 2 mail 邮件 "$mail" bark 'Bark（iPhone 推送）' "$bark"; then
                ((${#WT[@]})) && return 1
                continue
            fi
            picks=$V
        else
            picks=''
            confirm 通知方式 '用邮件？' "$(default_yes "$mail" ON)" && picks+=mail
            confirm 通知方式 '用 Bark？' "$(default_yes "$bark" ON)" && picks+=bark
        fi
        [[ -n $picks ]] && break
        msg 至少选一个 '请选择邮件或 Bark。'
    done
    if [[ $picks == *mail* ]]; then wiz_channel mail 邮件 || return 1
    else SMTP_HOST='' SMTP_USER='' SMTP_PASS='' MAIL_TO='' SMTP_PORT=465; fi
    if [[ $picks == *bark* ]]; then wiz_channel bark Bark || return 1
    else BARK_URL='' MAIL_EVENTS=''; fi
}

default_yes() { if [[ $1 == "$2" ]]; then echo yes; else echo no; fi; }

wiz_viol() {
    local error old def=no
    if ! confirm '违规记录（可选）' '开启违规记录吗？需要配置 nginx。
请求在内存里最多保留 30 分钟。谷歌标记违规时保存可能相关的原文，有新记录就发日报。' "$(default_yes "$VIOL_WATCH" 1)"; then
        VIOL_WATCH=''
        return 0
    fi
    if viol_conflict; then msg 不能开启 '请先处理 root 用户级的 viol-watch 服务。'; return 1; fi
    VIOL_WATCH=1
    [[ -n $SMTP_HOST ]] || msg 提醒 '未设置邮箱，只保存记录，不发报告。'
    while true; do
        ask VIOL_REPORT_AT 报告时间 '每天几点发报告？北京时间，格式 HH:MM。' 08:00 || return 1
        valid_time "$VIOL_REPORT_AT" && break
        msg 格式不对 '请填 00:00 至 23:59，例如 07:05。'
    done
    [[ -z $NEWAPI_URL ]] || def=yes
    if confirm 'newAPI（可选）' '读取 newAPI 日志，推测是哪个用户发的？' "$def"; then
        while true; do
            old=$NEWAPI_URL
            ask NEWAPI_URL 'newAPI 网址' '例如 https://newapi.example.com' || return 1
            [[ $NEWAPI_URL == "$old" ]] || NEWAPI_TOKEN=''
            ask NEWAPI_TOKEN 'newAPI 令牌' '填 nap_ 开头的访问令牌，只勾日志读取（log:read）。' '' secret || return 1
            info '检查 newAPI 日志权限…'
            if error=$(check_newapi 2>&1); then msg 'newAPI 通过' '可以读取日志。'; break; fi
            menu 'newAPI 没通过' "$error" retry '重新填写' skip '不用 newAPI' quit '退出向导' || return 1
            case $V in skip) NEWAPI_URL='' NEWAPI_TOKEN=''; break ;; quit) return 1 ;; esac
        done
    else
        NEWAPI_URL='' NEWAPI_TOKEN=''
    fi
}

budget() {
    while true; do
        ask "$1" "$2" '最多允许多少次上游 429？' "$3" || return 1
        [[ ${!1} =~ ^[0-9]+$ ]] && return 0
        msg 格式不对 '请填数字。'
    done
}

wizard() {
    local model error def
    msg 欢迎 'cpa-guard 自动处理假 429，账号被封或额度用完时通知你。
请准备管理密码和邮箱授权码或 Bark 地址。
方向键选择，Tab 切换按钮，回车确认。'
    wiz_cpa && wiz_notify && wiz_viol || return 1
    if [[ -n $SMTP_HOST && -n $BARK_URL ]]; then
        def=yes
        [[ $MAIL_EVENTS != 0 ]] || def=no
        if confirm 日常通知 '除 Bark 外也发邮件？选否只用邮件发日报。' "$def"; then MAIL_EVENTS=''; else MAIL_EVENTS=0; fi
    fi
    model=$REWRITE_MODEL
    if confirm 高级设置 '调整预算、只通知模式或翻译模型？' no; then
        budget HOURLY_BUDGET 每小时预算 10 && budget DAILY_BUDGET 每天预算 24 || return 1
        if confirm 只通知 '只通知，不自动改规则？' "$(default_yes "$REPORT_ONLY" 1)"; then REPORT_ONLY=1; else REPORT_ONLY=''; fi
        ask REWRITE_MODEL 翻译模型 '多个模型用英文逗号隔开，留空自动选。' || return 1
        if [[ $model != "$REWRITE_MODEL" ]] && ! detect_cpa 2>"$TMP/check"; then msg 没通过 "$(<"$TMP/check")"; return 1; fi
    fi
    error=$(validate) || { msg 设置有问题 "$error"; return 1; }
}

configure() {
    local action=$1 title=确认安装 commit
    if [[ $action == install && $SRC == "$INSTALL_DIR" ]] && confirm 检查更新 "查询 GitHub 版本 $CPA_GUARD_REF？"; then
        if commit=$(resolve_ref); then
            confirm 确认版本 "版本：$CPA_GUARD_REF
提交：$commit
下载并使用这个版本？" || return 0
            if download "$commit"; then
                flock -u 9
                CPA_GUARD_AUTO=install bash "$TMP/install.sh"
                exit
            fi
        fi
        msg 下载失败 '无法确认版本或下载失败，继续使用本地版本。'
    fi
    SAVE=1
    if [[ $action == install && -f $ENVF ]] && validate >/dev/null && confirm 升级 '沿用现有设置升级？选否重新设置。'; then
        info '检查现有设置…'
        if { detect_cpa && check_newapi; } 2>"$TMP/check"; then SAVE=0 title=确认升级
        else msg 现有设置有问题 "$(<"$TMP/check")"; fi
    fi
    if ((SAVE)) && ! wizard; then msg 已取消 '未保存设置。'; return 0; fi
    if confirm "$title" "CPA：$DET_CPA_DIR
$(summary)
确认安装并重启 $SERVICE？"; then apply; else msg 已取消 '未保存设置。'; fi
}

menu_state() {
    if [[ ! -f $UNIT ]]; then echo 未安装
    elif systemctl is-active --quiet "$SERVICE"; then echo 正在运行
    else echo 未运行; fi
}

status() {
    local dir=$INSTALL_DIR/viol-records
    echo "$SERVICE：$(menu_state)"
    [[ -f $UNIT ]] || return 0
    echo "开机启动：$(systemctl is-enabled "$SERVICE" 2>/dev/null)"
    echo '设置文件（重新安装后生效）：'
    summary
    local pid
    pid=$(main_pid)
    if [[ $pid =~ ^[1-9][0-9]*$ && -r /proc/$pid/cmdline ]]; then
        "$PY" - "$pid" <<'PY'
import sys
args = open('/proc/' + sys.argv[1] + '/cmdline', 'rb').read().decode().split('\0')
print('实际运行：违规记录' + ('开启' if '--viol' in args else '关闭'))
for arg, name in [('--viol-report-at', '报告时间'), ('--hourly-budget', '每小时'), ('--daily-budget', '每天')]:
    if arg in args:
        print(name, args[args.index(arg)+1])
PY
    else echo '无法读取运行参数'; fi
    if [[ -d $dir ]]; then echo "已保存 $(find "$dir" -name '*.json.gz' | wc -l) 条违规记录"; fi
    # 只展示状态计数，不显示请求、账号或可能含密钥的原始日志。
    "$PY" "$INSTALL_DIR/cpa_guard.py" --state-dir "$INSTALL_DIR/state" --cpa-dir "$(unit_dir)" \
        --hourly-budget "${HOURLY_BUDGET:-10}" --daily-budget "${DAILY_BUDGET:-24}" --status 2>/dev/null |
        "$PY" -c 'import json,sys
d=json.load(sys.stdin)
print("预算剩余：", d["budget_left"], "待处理：", len(d["pending"]))
print("已暂停：", "是" if d["halted"] else "否", "封号：", len(d["banned_accounts"]))' 2>/dev/null || note '暂时读不到状态'
    echo "最近日志：journalctl -u $SERVICE -n 8"
}

main_menu() {
    local action error
    while menu 主菜单 "当前状态：$(menu_state)" install '安装 / 升级' settings 修改设置 status 查看运行状态 \
        test 发测试通知 uninstall 卸载 exit 退出; do
        action=$V
        case $action in
            exit) break ;;
            uninstall) uninstall; [[ -f $SRC/install.sh ]] || break; continue ;;
            settings|test) [[ -f $ENVF ]] || { msg 还没安装 '请先安装。'; continue; } ;;
        esac
        load_env
        DET_CPA_DIR=''
        case $action in
            install|settings) configure "$action" ;;
            status) msg 运行状态 "$(status)" ;;
            test)
                info '正在发测试通知…'
                if error=$(send_test); then msg 发出去了 '请确认收到测试通知。'; else msg 没发出去 "$error"; fi ;;
        esac
    done
}

SAVE=0
command -v systemctl >/dev/null || fail '需要 systemd'
# 整次安装（含读配置、切换、回滚）和卸载互斥；下载的独立脚本在此之前已转交入口。
exec 9>/run/cpa-guard-install.lock
flock -n 9 || fail '已有安装或卸载正在运行，请稍后再试。'
trap 'flock -u 9; rm -rf -- "$TMP"' EXIT
check_dir
check_unit
if [[ $ACTION == uninstall ]]; then uninstall; exit; fi
for file in "${FILES[@]}"; do [[ -f $SRC/$file ]] || fail "缺少 $file，请下载完整仓库"; done
if [[ $CHECK_ONLY == 0 && -f /root/.config/systemd/user/cpa-guard.service ]]; then
    fail '已有 root 用户级的 cpa-guard 服务，请先处理旧服务。'
fi
if viol_conflict; then note '已有 root 用户级的 viol-watch 服务，不能同时开启违规记录。'; fi
if ((UNATTENDED)); then
    run_unattended
else
    ui_init
    if [[ ${CPA_GUARD_AUTO:-} == install ]]; then load_env; configure install; fi
    main_menu
fi

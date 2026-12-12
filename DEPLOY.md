# 安装和维护 cpa-guard

在 **CPA 所在的 Linux 服务器**上用 root 操作。需要 systemd、Python 3.9 以上和正在运行的 CPA 8.1 以上。CPA 要有反重力账号，并在 `config.yaml` 的 `remote-management` 下设置 `secret-key`。

只安装一个系统服务 `cpa-guard`，负责处理假 429、提醒账号异常，以及可选的违规记录。安装目录默认是 `/root/cpa-guard`。已有 root 用户级的 `cpa-guard.service` 时不要再装第二份。

## 用 SSH 菜单安装

准备好管理面板的登录密码、邮箱的 SMTP 授权码或 Bark 地址。默认 `main` 是最新开发版，会随时变化。建议先执行 `export CPA_GUARD_REF=已核对的40位提交号`（把等号右边换成实际提交号），也可指定可信标签。只有固定提交号才能确保脚本和源码完全对应。用 Bash 运行：

```bash
(set -e; umask 077; d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT; export CPA_GUARD_REF=${CPA_GUARD_REF:-main}; curl -fsSL -o "$d/install.sh" "https://raw.githubusercontent.com/EmanuellaS826/cpa-antigravity-fake429-guard/$CPA_GUARD_REF/install.sh"; bash "$d/install.sh")
```

命令先完整下载脚本，成功后才运行。脚本会按同一版本下载源码。请勿改为管道或 `bash <(curl …)`。已有完整仓库时可以直接运行 `bash install.sh`。终端太小或对话框不可用时会改用普通提问，也可用 `CPA_GUARD_UI=plain bash install.sh`。

1. 选 **安装 / 升级**。方向键选择，空格勾选，Tab 切换按钮，回车确认。缺少 `whiptail` 会尝试用 apt-get、dnf 或 yum 安装，无法使用时改为普通提问。
2. 输入管理密码。向导马上检查密码、模型和日志目录，没通过可以重填。登录密码不是客户端密钥，也不是配置里的密码哈希。
3. 选邮件、Bark 或两者。向导会发测试通知，请确认收到。邮件没收到先看垃圾箱。密码、授权码、Bark 地址和令牌不显示，已保存时留空沿用。
4. 按需开启违规记录（见下文）。高级设置可调整预算、只通知模式和翻译模型。不清楚就保持默认。
5. 核对摘要后确认。需要自动修改 nginx 时会另外询问。完成后服务自动启动，开机也会启动。

以后用 `bash /root/cpa-guard/install.sh` 打开菜单，可升级、修改设置并重启、查看状态、发测试通知或卸载。菜单升级会显示版本名和提交号，确认后按该提交下载。新会话默认仍是 `main`，需要固定版本时请再次设置 `CPA_GUARD_REF`。同一时间只能运行一个安装向导。

## 无人值守安装（AI / 自动化）

没有终端时自动进入这个模式。自动化请显式传 `--unattended`。不要改程序或 CPA 配置，不要自行发模型请求或制造 429。**不要输出 `guard.env`、密码、授权码、Bark 地址或令牌**。请让管理员在服务器上私下填写，避免写入聊天、命令历史或日志。出现 `[失败]` 或异常退出就停下，说明原因，请管理员决定；不要绕过检查。

### 1. 下载完整程序

在同一个 root Bash 会话中依次执行，每条成功后再继续：

```bash
src=$(mktemp -d /root/cpa-guard-src.XXXXXX)
export CPA_GUARD_REF=${CPA_GUARD_REF:-main}
curl -fsSL -o "$src/source.tar.gz" "https://github.com/EmanuellaS826/cpa-antigravity-fake429-guard/archive/$CPA_GUARD_REF.tar.gz"
tar xzf "$src/source.tar.gz" --strip-components=1 -C "$src"
cd "$src"
```

### 2. 准备设置

```bash
if [ ! -f /root/cpa-guard/guard.env ]; then bash install.sh --unattended; fi
```

首次生成 `/root/cpa-guard/guard.env` 后退出码为 **2**，这是正常的。已有文件不要覆盖。用编辑器填写，每行 `KEY='值'`，格式和全部选项见 `guard.env.example`。文件权限应为 `600`，目录为 `700`。

| 配置项 | 填什么 |
| --- | --- |
| `CPA_MGMT_KEY` | CPA 管理面板的登录密码明文 |
| `SMTP_HOST`、`SMTP_PORT` | QQ、163、Gmail 分别用 `smtp.qq.com`、`smtp.163.com`、`smtp.gmail.com`，通常用 `465`（SSL）；`587` 为 STARTTLS |
| `SMTP_USER`、`SMTP_PASS` | 发件邮箱和 SMTP 授权码或应用专用密码。先在邮箱设置里开通 SMTP |
| `MAIL_FROM`、`MAIL_TO` | 发件人和收件人，留空均用 `SMTP_USER`；多个收件人用英文逗号隔开 |
| `BARK_URL` | Bark 应用提供的完整地址。邮件和 Bark 至少填一种 |
| `MAIL_EVENTS` | 留空向已配置的渠道发日常通知；填 `0` 时只发 Bark，须填 `BARK_URL`。不影响测试通知和违规日报 |

### 3. 检查，再安装

```bash
bash install.sh --check
```

检查设置、管理接口、反重力配置、模型和日志目录，**实际发送测试通知**。不会复制程序、安装服务或修改 nginx。开启违规记录时还会检查 newAPI（如已填）和 nginx，留意 `[提醒]`。先确认收到测试通知，再安装：

```bash
bash install.sh --unattended
```

需要允许脚本配置 nginx 时用下节带 `--setup-nginx` 的命令代替。看到“安装完成”后确认 `systemctl is-active cpa-guard` 返回 `active`。升级时重新下载最新版，执行第 3 步；保留原 `guard.env` 和记录。手改设置后也要重新运行安装命令，不能只重启，因为启动参数可能有变化。

安装时先暂存文件，服务启动失败会尝试恢复原程序、服务文件和向导更改前的设置，再重启旧服务。手动改的配置请自行备份。成功升级会保留上一版程序和服务文件（`.prev`）。状态页分别显示文件设置和当前进程参数。完成后在同一会话清理本次下载：

```bash
cd /root && [[ $src == /root/cpa-guard-src.?????? ]] && rm -rf -- "$src"
```

## 可选：违规记录和日报

仅经管理员同意后开启。nginx 会把经过 CPA 站点的请求镜像到本机 `127.0.0.1:8319`。请求在内存里最多保留 30 分钟；谷歌标记违规时，可能相关的请求原文会保存到 `viol-records/`，默认最多 72 小时、共 200 MB。**记录和报告附件可能含敏感内容**，请确认有权保存并检查收件人。

- `VIOL_WATCH='1'` 开启，留空关闭。`VIOL_REPORT_AT='07:05'` 表示北京时间每天 07:05；留空默认 08:00。必须写两位小时和两位分钟。有新记录才发邮件，未配 SMTP 就只存记录。
- 可选：`NEWAPI_URL` 和 `NEWAPI_TOKEN` 一起填或一起留空。令牌在 newAPI 的“个人 → 安全与访问 → 访问令牌”创建，`nap_` 开头，只授予日志读取权限 `log:read`。向导会立即验证。报告按日志推测用户，不一定准确。
- 旧的 root 用户级 `viol-watch.service` 需先手动处理。旧系统服务仅在启动命令指向本安装目录的 `viol_watch.py` 时迁移：先暂停，等新服务正常后才移除。

需要 `ss`（Debian 包名 `iproute2`）。CPA 和镜像不能共用 8319。远程 CPA 和 newAPI 必须使用 HTTPS。镜像需要缓冲请求体，可能增加延迟及临时磁盘占用。自动生成的接收位置关闭原请求头转发，只补请求号、User-Agent 和 Content-Type，长度由 nginx 生成。请求地址和正文仍可能有敏感信息。

预览和授权自动配置：

```bash
python3 setup_nginx.py --port 8317 --dry-run
# 仅在管理员同意后执行：
bash install.sh --unattended --setup-nginx
```

预览端口按实际填写。自动配置要求 `CPA_BASE` 端口与配置文件一致、只有一个直接反代到该端口的 `location`，且日志继承关系明确。自定义 include、已有镜像、关闭请求缓冲或日志等情形需人工检查。安装程序会先启动服务，用 `ss` 确认 `127.0.0.1:8319` 的进程就是服务主进程，再备份和修改 nginx。`nginx -t` 失败还原文件，不重载。辅助脚本退出码 3 表示已按要求配置，6 表示需手动处理。

### 手动配置 nginx（含已配好的站点）

**先启动接收端，不要提前启用镜像。** 自定义日志路径请先设置 `VIOL_NGINX_LOG`。在向导选择“手动配置 nginx”，或运行：

```bash
bash install.sh --unattended --manual-nginx
```

1. 安装程序先启动服务，检查 8319 端口归属。看到“接收端已就绪”后，在另一个终端按提示的三处配置修改 nginx，保留原日志，不转发认证头。运行 `nginx -t && systemctl reload nginx`。已配好的站点核对即可。
2. 在 180 秒内通过 nginx 正常使用一次 CPA。安装程序只确认接收端口归属和专用日志增长，**不证明镜像正文到达，也不验证实际转发的请求头**。不要为了检查制造 429。超时不会停掉接收端；请排查后重试。停用服务前务必先移除手动镜像并重载 nginx。`--check` 不启动服务，也不做这项运行检查。

关闭违规记录或卸载前，脚本会先还原它修改的 nginx；还原失败会停止操作。手动配置的镜像请先自行撤销并重载，不要让 nginx 向空闲端口继续发送请求。

## 常见问题与维护

- 自动查找只信任 root 所有、组和其他人不能写的配置和父目录。多个 CPA 进程或无法确定日志目录时，明确填写 `CPA_DIR`（`config.yaml` 所在目录）和 `LOG_DIR`（含 `main.log`）。自动修改 nginx 要求 `CPA_BASE` 指向本机。缺少反重力配置请管理员查看 README 第 3 节。
- 找不到翻译模型：在 `REWRITE_MODEL` 中填写 CPA 已有的模型名，多个用英文逗号分隔。
- 通知失败：请核对授权码、SMTP 服务及端口是否可用，或检查 Bark 地址。
- 收到封号或暂停测试的通知，不要自动恢复，交给管理员处理。

```bash
systemctl status cpa-guard
journalctl -u cpa-guard -f
```

仅在本机查看，分享前请脱敏。处理记录在 `/root/cpa-guard/state/events.log`。

## 卸载

菜单选“卸载”，可选择删除数据。无人值守卸载默认保留设置和记录：

```bash
bash /root/cpa-guard/install.sh --uninstall
```

管理员明确同意才加 `--purge`。只清理安装清单中的程序、设置和安装时创建的记录目录。其他文件和 nginx 原始备份会保留。配置或备份被修改、旧备份没有校验值时请手动核对 `/root/cpa-guard/nginx-backup/`，不会强制覆盖。不要与其他程序共用安装目录，也不要使用其他服务的名称。

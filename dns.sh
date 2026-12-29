#!/usr/bin/env bash
# Interactive: bash dns.sh   |   Non-interactive: bash dns.sh openai DNS_IP
set -euo pipefail
if [[ $EUID != 0 ]]; then echo "请使用 root 运行。" >&2; exit 1; fi
if ! python3 -I -c 'import yaml' 2>/dev/null; then
    echo '请先安装依赖：Debian/Ubuntu: apt-get install -y python3 python3-yaml curl；Alpine: apk add python3 py3-yaml curl' >&2
    exit 1
fi

python3 -I -X utf8 - "$@" <<'PY'
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import yaml

ROOT = Path("/etc/xboard-node")
BASE = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-"
SERVICES = {"google-gemini": "Google（仅 Gemini）", "openai": "OpenAI", "netflix": "Netflix"}
MARK = " # managed by dns.sh"
LEGACY = " # managed by googledns.sh"
os.umask(0o077)


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def download(url):
    return subprocess.check_output(["curl", "-fsSL", "--proto", "=https", "--max-time", "30",
                                    "--max-filesize", "1048576", url])


def restart(port):
    if shutil.which("rc-service") and Path("/etc/init.d/xboard-node").exists():
        start = ["rc-service", "xboard-node", "restart"]
        check = ["rc-service", "xboard-node", "status"]
    else:
        start = ["systemctl", "restart", "xboard-node"]
        check = ["systemctl", "is-active", "--quiet", "xboard-node"]
    if subprocess.call(start, timeout=90):
        return False
    for _ in range(15):
        time.sleep(1)
        if subprocess.call(check, stdout=subprocess.DEVNULL) == 0:
            if not port or subprocess.call(["curl", "--noproxy", "*", "-fs", "--max-time", "2",
                                           "http://127.0.0.1:%d/healthz" % port],
                                          stdout=subprocess.DEVNULL) == 0:
                time.sleep(2)
                return subprocess.call(check, stdout=subprocess.DEVNULL) == 0
    return False


def atomic(path, content):
    if content is None:
        if path.exists():
            path.unlink()
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content)
        if path.exists():
            stat = path.stat()
            os.fchown(f.fileno(), stat.st_uid, stat.st_gid)
            os.fchmod(f.fileno(), stat.st_mode & 0o777)
    os.replace(f.name, path)


def address(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        sys.exit("请输入有效的 DNS IP，不含端口或网址。")
    require(not ip.is_multicast and not ip.is_unspecified and "%" not in value, "无效的 DNS IP")
    return str(ip)


def render(root, settings):
    servers = [{"type": "local", "tag": "system"}]
    rules, sets = [], []
    for key in SERVICES:
        if key not in settings:
            continue
        tag = "unlock-" + key
        servers.append({"type": "udp", "tag": tag, "server": settings[key], "server_port": 53})
        rules.append({"rule_set": [key], "action": "route", "server": tag})
        sets.append({"type": "remote", "tag": key, "format": "binary",
                     "url": BASE + key + ".srs", "initial_path": str(root / (key + ".srs")),
                     "update_interval": "24h"})
    return {"dns": {"servers": servers, "rules": rules, "final": "system"},
            "route": {"rule_set": sets}}


def read_settings(root, content, legacy):
    doc = json.loads(content)
    servers = doc["dns"]["servers"][1:]
    if legacy:
        ip = address(servers[0]["server"])
        template = content.replace(('"' + ip + '"').encode(), b'"__DNS_IP__"', 1)
        require(hashlib.sha256(template).hexdigest() ==
                "1469dfbf1ce79a08cd865484b280b8cf5bec50589cd966aeabeb0a9713cf92ef",
                "旧版 googledns.json 已手动修改，请先检查。")
        return {"google-gemini": ip}
    settings = {s["tag"][7:]: address(s["server"]) for s in servers}
    require(doc == render(root, settings), "检测到手动编辑的 DNS 配置，不会覆盖。")
    return settings


def show_status(root, settings, custom, instances, kernel):
    print("\n当前磁盘配置（只读，不代表实际解锁结果）")
    print("配置文件：", root / "config.yml")
    print("全局自定义配置：", kernel.get("custom_config") or "未设置")
    print("实例数：", len(instances))
    if not settings and kernel.get("custom_config"):
        print("检测到非本脚本管理的配置，无法判断其分流状态。")
        return
    if settings:
        print("作用范围：全局继承，独立 custom_config 优先。")
        if custom.name == "googledns.json":
            print("当前使用旧版 Gemini 配置。")
    for key, label in SERVICES.items():
        if key not in settings:
            print(f"  {label}：未启用")
            continue
        seed = root / (key + ".srs")
        state = "存在" if seed.is_file() else "缺失"
        print(f"  {label}：已配置  DNS {settings[key]}（UDP 53）")
        print(f"    规则：geosite-{key}.srs；本地初始文件：{seed}（{state}）")
    if settings:
        print("规则更新间隔：24h；其他域名：系统 DNS")


def select(settings, args, status):
    if args in (["status"], ["list"]):
        status()
        return
    if not args:
        print("\nXBNode 全局 DNS 分流（同机所有 sing-box 实例）")
        for i, (key, label) in enumerate(SERVICES.items(), 1):
            print(f"  {i}. {label}：{settings.get(key, '未启用')}")
        print("  4. 查看当前配置\n  5. 关闭全部\n  0. 退出\n变更会重启 xboard-node，现有连接可能中断。", flush=True)
        # stdin belongs to the downloaded script when invoked via curl | bash.
        with open("/dev/tty", encoding="utf-8") as tty:
            def ask(prompt):
                print(prompt, end="", flush=True)
                return tty.readline().strip()
            choice = ask("请选择 [0-5]：")
            if choice in ("", "0"):
                return
            if choice == "4":
                status()
                return
            if choice == "5":
                if ask("确认关闭全部分流？[y/N]：").lower() == "y":
                    return {}
                return
            require(choice in ("1", "2", "3"), "无效选择。")
            key = list(SERVICES)[int(choice) - 1]
            value = ask("请输入解锁 DNS IP（UDP 53），off 关闭该项，回车取消：")
            if not value:
                return
            args = [key, value]
    if args == ["off"]:
        return {}
    require(len(args) == 2, "用法：dns.sh [status | off | google/openai/netflix IP或off]")
    key, value = args
    key = key.lower()
    if key in ("google", "gemini"):
        key = "google-gemini"
    require(key in SERVICES, "未知服务。")
    result = settings.copy()
    if value.lower() == "off":
        result.pop(key, None)
    else:
        result[key] = address(value)
    return result


def configure(root, args):
    cfg = root / "config.yml"
    network = root / "config.yml.network.yml"
    require(cfg.is_file() and not cfg.is_symlink() and not network.is_symlink(), "检查 config.yml 和网络配置路径。")
    original = cfg.read_bytes()
    raw = original.decode("utf-8")
    data = yaml.safe_load(raw)
    require(isinstance(data, dict), "无效的 config.yml")
    instances = data.get("instances") or [data]
    port = int(instances[0].get("health_port") or 0)
    kernel = data.get("kernel") or {}
    legacy = LEGACY in raw
    marker = LEGACY if legacy else MARK
    custom = root / ("googledns.json" if legacy else "dns-unlock.json")
    managed = marker in raw and kernel.get("custom_config") == str(custom)
    require(not custom.is_symlink() and (managed or not custom.exists()), "已有 DNS 文件，拒绝覆盖。")
    old = {cfg: original, custom: custom.read_bytes() if managed else None}
    settings = read_settings(root, old[custom], legacy) if managed else {}
    def status():
        show_status(root, settings, custom, instances, kernel)

    desired = select(settings, args, status)
    if desired is None or desired == settings:
        return
    expected = dict(data)
    targets = {}
    if not desired:
        new = "".join(line for line in raw.splitlines(keepends=True) if not line.rstrip().endswith(marker))
        expected["kernel"] = dict(kernel)
        del expected["kernel"]["custom_config"]
        if not expected["kernel"] and "kernel:" + marker in raw:
            del expected["kernel"]
    else:
        if network.exists():
            for policy in (yaml.safe_load(network.read_bytes()) or {}).values():
                require(not policy.get("dns") and policy.get("ip", "auto") in ("", "auto"),
                        "已有 xbctl dns/ip 设置，请先检查，未改动配置。")
        for section in [data] + instances + [n for item in instances for n in item.get("nodes") or []]:
            k = section.get("kernel") or {}
            require(k.get("type") in (None, "", "singbox"), "只支持 sing-box，检测到其他内核。")
            require("custom_config" not in k or (section is data and managed),
                    "已有 custom_config，请手动合并。")
        path = root / "dns-unlock.json"
        expected["kernel"] = dict(kernel, custom_config=str(path))
        new = raw
        if legacy:
            require(managed and not path.exists() and not path.is_symlink(), "旧版配置冲突。")
            new = raw.replace(str(custom) + LEGACY, str(path) + MARK).replace(LEGACY, MARK)
            old[path] = None
        elif not managed:
            require(MARK not in raw, "发现未识别的分流配置。")
            tree = yaml.compose(raw)
            require(not tree.flow_style, "Use block-style YAML")
            entry = "custom_config: " + str(custom) + MARK + "\n"
            keys = [v for k, v in tree.value if k.value == "kernel"]
            if keys:
                k = keys[0]
                require(len(keys) == 1 and isinstance(k, yaml.MappingNode) and not k.flow_style
                        and k.value, "Unsupported kernel mapping")
                pos = k.value[0][0].start_mark
                new = raw[:pos.index] + entry + " " * pos.column + raw[pos.index:]
            else:
                pos = tree.value[0][0].start_mark.index
                new = raw[:pos] + "kernel:" + MARK + "\n  " + entry + raw[pos:]
        doc = render(root, desired)
        for item in doc["route"]["rule_set"]:
            seed = Path(item["initial_path"])
            require(not seed.is_symlink(), "规则路径为软链接。")
            if seed.exists():
                require(item["tag"] in settings, "已存在同名规则文件，拒绝覆盖。")
                continue
            content = download(item["url"])
            require(content.startswith(b"SRS") and len(content) <= 1048576, "规则下载失败。")
            old[seed] = None
            targets[seed] = content
        targets[path] = (json.dumps(doc, indent=2) + "\n").encode()
    targets[cfg] = new.encode()
    require(yaml.safe_load(new) == expected, "无法安全修改 YAML，已取消。")
    remove = [root / (key + ".srs") for key in settings if key not in desired]
    if not desired or legacy:
        remove.append(custom)
    for p in remove:
        require(not p.is_symlink(), "拒绝移动软链接。")
    changed = [p for p in targets if old[p] != targets[p]]
    if not changed:
        print("Already configured")
        return
    backup = Path(tempfile.mkdtemp(prefix="backup-dns-", dir=root))
    for p in changed:
        if old[p] is not None:
            (backup / p.name).write_bytes(old[p])
    print("Backup:", backup, flush=True)
    require(all((p.read_bytes() if p.exists() else None) == value for p, value in old.items()),
            "Configuration changed during installation; aborting")
    try:
        for p in changed:
            atomic(p, targets[p])
        if not restart(port):
            raise RuntimeError("Service health check failed")
    except BaseException:
        for p in reversed(changed):
            atomic(p, old[p])
        print("Configuration restored; restart successful:", restart(port), file=sys.stderr)
        raise
    for p in remove:
        if p.exists():
            os.replace(p, backup / p.name)
    print("已生效：" + "、".join(SERVICES[k] for k in desired) if desired else "已关闭全部 DNS 分流")


if __name__ == "__main__":
    try:
        require(ROOT.is_dir(), "未找到 /etc/xboard-node。")
        with (ROOT / ".googledns.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            configure(ROOT, sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit("已中断。")
    except Exception as err:
        sys.exit("DNS 设置失败 (%s)，请检查终端、配置和服务日志。" % type(err).__name__)
PY

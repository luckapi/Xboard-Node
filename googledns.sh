#!/usr/bin/env bash
# Usage: bash googledns.sh DNS_IP | off
set -euo pipefail
if [[ $# != 1 || $EUID != 0 ]]; then
    echo "Usage (root): bash googledns.sh DNS_IP | off" >&2
    exit 2
fi
if ! python3 -I -c 'import yaml' 2>/dev/null; then
    echo 'Install dependencies: apt-get install -y python3 python3-yaml  # Alpine: apk add python3 py3-yaml' >&2
    exit 1
fi

python3 -I - "$1" <<'PY'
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
TEMPLATE = "https://raw.githubusercontent.com/luckapi/Xboard-Node/dev/googledns.json"
SHA = "1469dfbf1ce79a08cd865484b280b8cf5bec50589cd966aeabeb0a9713cf92ef"
MARK = " # managed by googledns.sh"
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


def configure(root, arg):
    cfg = root / "config.yml"
    custom = root / "googledns.json"
    rules = root / "google-gemini.srs"
    network = root / "config.yml.network.yml"
    for path in (cfg, custom, rules, network):
        require(not path.is_symlink(), "Refusing symlink: " + str(path))
    original = cfg.read_bytes()
    raw = original.decode("utf-8")
    data = yaml.safe_load(raw)
    require(isinstance(data, dict), "Invalid root config")
    instances = data.get("instances") or [data]
    port = int(instances[0].get("health_port") or 0)
    kernel = data.get("kernel") or {}
    managed = MARK in raw and kernel.get("custom_config") == str(custom)
    old = {p: p.read_bytes() if p.exists() else None for p in (custom, rules)}
    if arg == "off":
        require(managed, "No managed Google DNS entry")
        lines = raw.splitlines(keepends=True)
        new = "".join(line for line in lines if not line.rstrip().endswith(MARK))
        expected = dict(data)
        expected["kernel"] = dict(kernel)
        del expected["kernel"]["custom_config"]
        if not expected["kernel"] and "kernel:" + MARK in raw:
            del expected["kernel"]
        targets = {cfg: new.encode()}
    else:
        ip = ipaddress.ip_address(arg)
        require(not ip.is_multicast and not ip.is_unspecified and "%" not in arg, "Invalid DNS IP")
        if network.exists():
            for policy in (yaml.safe_load(network.read_bytes()) or {}).values():
                require(not policy.get("dns") and policy.get("ip", "auto") in ("", "auto"),
                        "Conflicting xbctl dns/ip settings; review them first")
        for section in [data] + instances + [n for item in instances for n in item.get("nodes") or []]:
            k = section.get("kernel") or {}
            require(k.get("type") in (None, "", "singbox"), "Only sing-box is supported")
            require("custom_config" not in k or (section is data and managed),
                    "Existing custom_config: merge manually")
        expected = dict(data)
        expected["kernel"] = dict(kernel, custom_config=str(custom))
        new = raw
        if not managed:
            require(MARK not in raw and not custom.exists() and not rules.exists(),
                    "Existing Google DNS files or markers; inspect before installing")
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
        template = download(TEMPLATE)
        require(hashlib.sha256(template).hexdigest() == SHA, "Template checksum mismatch")
        def render(addr):
            return template.replace(b"__DNS_IP__", addr.encode())
        if managed and old[custom] is not None:
            previous = json.loads(old[custom])["dns"]["servers"][1]["server"]
            require(old[custom] == render(previous), "Local DNS file was edited; refusing overwrite")
        rendered = render(str(ip))
        seed = old[rules] or download(json.loads(rendered)["route"]["rule_set"][0]["url"])
        require(seed.startswith(b"SRS"), "Invalid Gemini rule set")
        targets = {rules: seed, custom: rendered, cfg: new.encode()}
    require(yaml.safe_load(new) == expected, "Unsafe YAML edit; no files changed")
    old[cfg] = original
    changed = [p for p in targets if old[p] != targets[p]]
    if not changed:
        print("Already configured")
        return
    backup = Path(tempfile.mkdtemp(prefix="backup-googledns-", dir=root))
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
    if arg == "off":
        for p in (custom, rules):
            if p.exists():
                os.replace(p, backup / p.name)
    print("Gemini DNS disabled" if arg == "off" else "Gemini DNS enabled")


if __name__ == "__main__":
    try:
        with (ROOT / ".googledns.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            configure(ROOT, sys.argv[1])
    except Exception as err:
        sys.exit("Google DNS setup failed (%s); check config and service logs" % type(err).__name__)
PY

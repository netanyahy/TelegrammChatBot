#!/usr/bin/env python3
"""Update /usr/local/etc/sing-box.json from an HTTPS subscription URL or vless:// key(s)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse as urlparse
import urllib.request
from pathlib import Path

CONFIG_PATH = Path("/usr/local/etc/sing-box.json")
PROXY_ADDR = "127.0.0.1"
PROXY_PORT = 1080
MAX_NODES = 12
MAX_SUBSCRIPTION_BYTES = 1_048_576


def fetch_subscription(url: str) -> list[str]:
    parsed = urlparse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("Поддерживаются только защищённые https:// ссылки на подписку.")
    req = urllib.request.Request(url, headers={"User-Agent": "sing-box"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read(MAX_SUBSCRIPTION_BYTES).decode("utf-8", errors="ignore").strip()

    if "vless://" in raw:
        return [line.strip() for line in raw.splitlines() if line.strip().startswith("vless://")]

    padded = raw + "=" * (-len(raw) % 4)
    decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
    return [line.strip() for line in decoded.splitlines() if line.strip().startswith("vless://")]


def parse_vless_outbound(uri: str, tag: str) -> dict | None:
    parsed = urlparse.urlsplit(uri)
    if parsed.scheme != "vless" or not parsed.hostname or not parsed.username:
        return None

    qs = {k: v[0] for k, v in urlparse.parse_qs(parsed.query).items()}
    security = qs.get("security", "none").lower()
    net_type = qs.get("type", "tcp").lower()

    ob: dict = {
        "type": "vless",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "uuid": parsed.username,
    }
    if qs.get("flow"):
        ob["flow"] = qs["flow"]

    if security in ("reality", "tls"):
        tls_cfg: dict = {
            "enabled": True,
            "server_name": qs.get("sni") or parsed.hostname,
            "utls": {
                "enabled": True,
                "fingerprint": qs.get("fp", "chrome"),
            },
        }
        if security == "reality":
            pbk = qs.get("pbk", "")
            if not pbk:
                return None
            tls_cfg["reality"] = {
                "enabled": True,
                "public_key": pbk,
                "short_id": qs.get("sid", ""),
            }
        ob["tls"] = tls_cfg

    if net_type == "ws":
        ws_cfg: dict = {"type": "ws", "path": qs.get("path", "/")}
        if qs.get("host"):
            ws_cfg["headers"] = {"Host": qs["host"]}
        ob["transport"] = ws_cfg
    elif net_type == "grpc" and qs.get("serviceName"):
        ob["transport"] = {"type": "grpc", "service_name": qs["serviceName"]}

    return ob


def build_singbox_config(uris: list[str]) -> tuple[dict, list[str]]:
    outbounds: list[dict] = []
    labels: list[str] = []

    for uri in uris:
        remark = urlparse.unquote(urlparse.urlsplit(uri).fragment)
        if len(uris) > 1 and ("Россия" in remark or "Russia" in remark):
            continue
        tag = f"vless-{len(outbounds) + 1}"
        ob = parse_vless_outbound(uri, tag)
        if ob is None:
            continue
        outbounds.append(ob)
        labels.append(remark or f"{ob['server']}:{ob['server_port']}")
        if len(outbounds) >= MAX_NODES:
            break

    if not outbounds:
        raise ValueError("Не удалось распознать ни одного рабочего vless:// узла")

    tags = [o["tag"] for o in outbounds]
    if len(tags) == 1:
        top_outbounds = [*outbounds, {"type": "direct", "tag": "direct"}]
        final_tag = tags[0]
    else:
        top_outbounds = [
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": tags,
                "url": "https://api.telegram.org",
                "interval": "5m",
                "tolerance": 100,
            },
            *outbounds,
            {"type": "direct", "tag": "direct"},
        ]
        final_tag = "auto"

    cfg = {
        "log": {"level": "info"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "socks-in",
                "listen": PROXY_ADDR,
                "listen_port": PROXY_PORT,
            }
        ],
        "outbounds": top_outbounds,
        "route": {"final": final_tag},
    }
    return cfg, labels


def main() -> int:
    if len(sys.argv) > 1:
        raw_input = " ".join(sys.argv[1:]).strip()
    elif not sys.stdin.isatty():
        raw_input = sys.stdin.read().strip()
    else:
        raw_input = input("Введите https:// ссылку на подписку или ключ vless://: ").strip()

    if not raw_input:
        print("Пустой ввод, отмена.")
        return 1

    if raw_input.startswith(("https://", "http://")):
        print("Загружаю подписку...")
        uris = fetch_subscription(raw_input)
    else:
        uris = [part.strip() for part in raw_input.replace(",", "\n").splitlines() if "vless://" in part]

    cfg, labels = build_singbox_config(uris)
    print(f"Распознано узлов: {len(labels)}")
    for idx, label in enumerate(labels, 1):
        print(f"  {idx}. {label}")

    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sing-box.", suffix=".json", dir=str(CONFIG_PATH.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_fh:
            json.dump(cfg, tmp_fh, indent=2, ensure_ascii=False)

        chk = subprocess.run(
            ["sing-box", "check", "-c", str(tmp_path)],
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            print("Ошибка проверки sing-box:", chk.stderr or chk.stdout)
            return 1

        if CONFIG_PATH.exists():
            shutil.copy2(CONFIG_PATH, CONFIG_PATH.with_suffix(".json.bak"))
        os.replace(tmp_path, CONFIG_PATH)
    finally:
        tmp_path.unlink(missing_ok=True)

    print("Конфиг /usr/local/etc/sing-box.json обновлён (0600). Перезапускаю sing-box...")
    subprocess.run(
        ["service", "sing-box", "restart"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    subprocess.run(["sleep", "2"], check=False)

    probe = subprocess.run(
        [
            "curl", "-sSI", "--max-time", "8",
            "-x", f"socks5h://{PROXY_ADDR}:{PROXY_PORT}",
            "https://api.telegram.org",
        ],
        capture_output=True,
        text=True,
    )
    first_line = (probe.stdout or probe.stderr).splitlines()[0] if (probe.stdout or probe.stderr) else "no output"
    print(f"Проверка Telegram API через прокси: {first_line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

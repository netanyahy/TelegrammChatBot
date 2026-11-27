"""Configuration loaded from environment variables and .env."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True, slots=True)
class Config:
    """Runtime settings for the DiaTh Telegram Business bot and web panel."""

    bot_token: str
    proxy_url: str | None
    brand_name: str
    admin_ids: frozenset[int]
    access_price_stars: int
    base_storage_bytes: int
    storage_pack_1gb_stars: int
    min_server_free_bytes: int
    admin_unlimited_storage: bool
    cache_stickers: bool
    default_retention_days: int
    retention_month_days: int
    retention_month_stars: int
    retention_max_months: int
    admin_unlimited_retention: bool
    web_enabled: bool
    web_host: str
    web_port: int
    web_base_url: str
    web_secret: str
    web_no_auth: bool
    web_tunnel_log: Path | None
    base_dir: Path
    db_path: Path
    media_dir: Path
    templates_dir: Path
    max_media_bytes: int = 20 * 1024 * 1024
    source_url: str = "https://github.com/netanyahy/TelegrammChatBot"


def _parse_admin_ids(raw: str) -> frozenset[int]:
    ids: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            ids.add(int(token))
        except ValueError:
            continue
    return frozenset(ids)


def _parse_int_env(name: str, default: int, minimum: int = 0) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def load_config(base_dir: Path | None = None) -> Config:
    """Load configuration from .env inside base_dir (or CWD)."""
    root = (base_dir or Path(__file__).resolve().parent.parent).resolve()
    load_dotenv(root / ".env")

    token = os.getenv("BOT_TOKEN", "").strip()
    if not token:
        raise RuntimeError("BOT_TOKEN is missing in .env or environment")

    proxy_raw = os.getenv("PROXY_URL", "").strip()
    proxy_url = proxy_raw or None
    brand_name = os.getenv("BOT_BRAND", "DiaTh").strip() or "DiaTh"
    source_raw = os.getenv("SOURCE_URL", "https://github.com/netanyahy/TelegrammChatBot").strip()
    source_url = source_raw if source_raw.startswith("https://") else ""
    admin_ids = _parse_admin_ids(os.getenv("ADMIN_IDS", ""))

    access_price_stars = _parse_int_env("ACCESS_PRICE_STARS", 15, minimum=1)
    base_storage_gb = _parse_int_env("BASE_STORAGE_GB", 1, minimum=1)
    storage_pack_1gb_stars = _parse_int_env("STORAGE_PACK_1GB_STARS", 10, minimum=1)
    min_server_free_gb = _parse_int_env("MIN_SERVER_FREE_GB", 6, minimum=1)
    admin_unlimited_storage = _parse_bool_env("ADMIN_UNLIMITED_STORAGE", True)
    cache_stickers = _parse_bool_env("CACHE_STICKERS", False)
    default_retention_days = _parse_int_env("DEFAULT_RETENTION_DAYS", 45, minimum=1)
    retention_month_days = _parse_int_env("RETENTION_MONTH_DAYS", 30, minimum=1)
    retention_month_stars = _parse_int_env("RETENTION_MONTH_STARS", 30, minimum=1)
    retention_max_months = _parse_int_env("RETENTION_MAX_MONTHS", 2, minimum=1)
    admin_unlimited_retention = _parse_bool_env("ADMIN_UNLIMITED_RETENTION", True)

    web_enabled = _parse_bool_env("WEB_ENABLED", True)
    web_host = os.getenv("WEB_HOST", "127.0.0.1").strip() or "127.0.0.1"
    web_port = _parse_int_env("WEB_PORT", 8080, minimum=1)
    db_path = Path(os.getenv("DB_PATH", str(root / "data" / "bot.db")))
    media_dir = Path(os.getenv("MEDIA_DIR", str(root / "media")))
    templates_dir = Path(os.getenv("TEMPLATES_DIR", str(root / "templates")))

    db_path.parent.mkdir(parents=True, exist_ok=True)
    media_dir.mkdir(parents=True, exist_ok=True)
    templates_dir.mkdir(parents=True, exist_ok=True)

    web_base_url = os.getenv("WEB_BASE_URL", f"http://127.0.0.1:{web_port}").strip().rstrip("/")
    web_secret = os.getenv("WEB_SECRET", "").strip()
    weak_markers = ("replace_with", "changeme", "example", "secret_here", "your_secret")
    if web_secret and (len(web_secret) < 32 or any(m in web_secret.lower() for m in weak_markers)):
        raise RuntimeError("WEB_SECRET in .env is a placeholder or shorter than 32 characters")
    if not web_secret:
        secret_file = db_path.parent / ".web_secret"
        if secret_file.is_file():
            web_secret = secret_file.read_text(encoding="utf-8").strip()
        if len(web_secret) < 32:
            web_secret = secrets.token_hex(32)
            fd = os.open(str(secret_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(web_secret)

    tunnel_log_raw = os.getenv("WEB_TUNNEL_LOG", "/var/log/diath_tunnel.log").strip()
    web_tunnel_log = Path(tunnel_log_raw) if tunnel_log_raw else None
    raw_no_auth = _parse_bool_env("WEB_NO_AUTH", False)
    web_no_auth = (
        raw_no_auth
        and web_host in ("127.0.0.1", "::1", "localhost")
        and not web_base_url.startswith("https://")
        and web_tunnel_log is None
    )

    return Config(
        bot_token=token,
        proxy_url=proxy_url,
        brand_name=brand_name,
        admin_ids=admin_ids,
        access_price_stars=access_price_stars,
        base_storage_bytes=base_storage_gb * 1024 * 1024 * 1024,
        storage_pack_1gb_stars=storage_pack_1gb_stars,
        min_server_free_bytes=min_server_free_gb * 1024 * 1024 * 1024,
        admin_unlimited_storage=admin_unlimited_storage,
        cache_stickers=cache_stickers,
        default_retention_days=default_retention_days,
        retention_month_days=retention_month_days,
        retention_month_stars=retention_month_stars,
        retention_max_months=retention_max_months,
        admin_unlimited_retention=admin_unlimited_retention,
        web_enabled=web_enabled,
        web_host=web_host,
        web_port=web_port,
        web_base_url=web_base_url,
        web_secret=web_secret,
        web_no_auth=web_no_auth,
        web_tunnel_log=web_tunnel_log,
        base_dir=root,
        db_path=db_path,
        media_dir=media_dir,
        templates_dir=templates_dir,
        source_url=source_url,
    )

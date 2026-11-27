"""DiaTh Web Panel & Telegram Mini App backend (aiohttp.web)."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import json
import logging
import mimetypes
import re
import stat
import time
from collections import defaultdict, deque
import urllib.parse as urlparse
from typing import Any

from aiohttp import web

from .config import Config
from .db import Database

logger = logging.getLogger(__name__)

COOKIE_NAME = "diath_session"
TOKEN_TTL_SECONDS = 7 * 24 * 3600
TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9.-]+\.(?:lhr\.life|trycloudflare\.com)")
SAFE_INLINE_MIMES = frozenset(
    {
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif",
        "video/mp4",
        "video/webm",
        "audio/ogg",
        "audio/mpeg",
        "audio/mp4",
    }
)
PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP", "Via")


def _parse_int(raw: str) -> int | None:
    try:
        return int(raw.strip())
    except (ValueError, TypeError):
        return None


def _is_https_request(request: web.Request, config: Config) -> bool:
    return (
        request.secure
        or request.headers.get("X-Forwarded-Proto", "").strip().lower() == "https"
        or resolve_web_url(config).startswith("https://")
    )


def resolve_web_url(config: Config) -> str:
    """Return explicit HTTPS WEB_BASE_URL or latest HTTPS tunnel URL from tunnel log."""
    if config.web_base_url.startswith("https://"):
        return config.web_base_url
    if config.web_tunnel_log and config.web_tunnel_log.is_file():
        try:
            mode = config.web_tunnel_log.stat().st_mode
            if mode & stat.S_IWOTH:
                logger.warning("Ignoring world-writable tunnel log %s", config.web_tunnel_log)
                return config.web_base_url
            with config.web_tunnel_log.open("rb") as fh:
                fh.seek(0, 2)
                size = fh.tell()
                fh.seek(max(0, size - 32768), 0)
                content = fh.read().decode("utf-8", errors="ignore")
            matches = TRYCLOUDFLARE_RE.findall(content)
            if matches:
                return matches[-1]
        except Exception as exc:
            logger.warning("Failed reading tunnel log %s: %s", config.web_tunnel_log, exc)
    return config.web_base_url


def create_auth_token(
    user_id: int,
    secret: str,
    ttl: int = TOKEN_TTL_SECONDS,
    version: int = 1,
) -> str:
    """Create an HMAC-SHA256 signed token bound to user_id, expiry, and token version."""
    exp = int(time.time()) + ttl
    payload = f"{user_id}:{exp}:{version}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_auth_token_with_version(token: str, secret: str) -> tuple[int, int] | None:
    """Validate token signature and expiration; return (user_id, version) or None."""
    parts = token.strip().split(":")
    if len(parts) == 4:
        uid_raw, exp_raw, ver_raw, sig = parts
        ver = _parse_int(ver_raw)
        if ver is None or ver <= 0:
            return None
        payload = f"{uid_raw}:{exp_raw}:{ver_raw}"
    elif len(parts) == 3:
        uid_raw, exp_raw, sig = parts
        ver = 1
        payload = f"{uid_raw}:{exp_raw}"
    else:
        return None

    uid = _parse_int(uid_raw)
    exp = _parse_int(exp_raw)
    if uid is None or exp is None or exp < int(time.time()):
        return None
    expected = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return uid, ver


def verify_auth_token(token: str, secret: str) -> int | None:
    """Validate token signature and expiration; return user_id or None."""
    res = verify_auth_token_with_version(token, secret)
    return res[0] if res is not None else None


def verify_telegram_webapp_init_data(
    init_data: str,
    bot_token: str,
    max_age: int = 3600,
) -> dict[str, Any] | None:
    """Verify Telegram Mini App initData HMAC-SHA256 signature and return parsed user dict."""
    if not init_data or not bot_token:
        return None
    pairs = urlparse.parse_qsl(init_data, keep_blank_values=True)
    if not pairs:
        return None

    data_map = dict(pairs)
    received_hash = data_map.pop("hash", "")
    if not received_hash:
        return None

    try:
        auth_date = int(data_map.get("auth_date", "0"))
    except ValueError:
        return None
    now = int(time.time())
    if auth_date <= 0 or abs(now - auth_date) > max_age:
        return None

    check_lines = [f"{k}={v}" for k, v in sorted(data_map.items())]
    data_check_string = "\n".join(check_lines)

    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    calc_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc_hash, received_hash):
        return None

    raw_user = data_map.get("user")
    if not raw_user:
        return None
    try:
        user_obj = json.loads(raw_user)
    except json.JSONDecodeError:
        return None
    if not isinstance(user_obj, dict) or not isinstance(user_obj.get("id"), int):
        return None
    return user_obj


async def _get_authenticated_user(
    request: web.Request, db: Database, config: Config
) -> tuple[int, bool, str | None, bool] | None:
    if config.web_no_auth and config.web_host in ("127.0.0.1", "::1", "localhost"):
        has_proxy_hdr = any(request.headers.get(h) for h in PROXY_HEADERS)
        if request.remote in ("127.0.0.1", "::1") and not has_proxy_hdr:
            admin_uid = next(iter(sorted(config.admin_ids)), 0)
            return admin_uid, True, None, False

    hdr_token = (request.headers.get("X-DiaTh-Token") or "").strip()
    raw_token = (
        hdr_token
        or request.cookies.get(COOKIE_NAME)
        or request.query.get("t")
        or ""
    ).strip()
    if not raw_token:
        return None
    verified = verify_auth_token_with_version(raw_token, config.web_secret)
    if verified is None:
        return None
    uid, ver = verified
    if ver != await db.get_token_version(uid):
        return None
    if not await db.has_access(uid, None, config.admin_ids):
        return None
    return uid, (uid in config.admin_ids), raw_token, bool(hdr_token)


def _build_summary(chats: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "chats_count": len(chats),
        "total_messages": sum(int(c.get("total_count", 0)) for c in chats),
        "deleted_count": sum(int(c.get("deleted_count", 0)) for c in chats),
        "edited_count": sum(int(c.get("edited_count", 0)) for c in chats),
        "ttl_count": sum(int(c.get("ttl_count", 0)) for c in chats),
        "media_count": sum(int(c.get("media_count", 0)) for c in chats),
    }


def _format_export_txt(brand_name: str, chat_title: str, messages: list[dict[str, Any]]) -> str:
    lines = [
        f"{brand_name} — Экспорт диалога: {chat_title}",
        f"Сообщений: {len(messages)}",
        "=" * 60,
        "",
    ]
    for m in messages:
        stamp = dt.datetime.fromtimestamp(int(m["message_date"])).strftime("%Y-%m-%d %H:%M:%S")
        sender = "Вы" if m["is_outgoing"] else (m["sender_name"] or "Собеседник")
        flags = []
        if m["deleted"]:
            flags.append("УДАЛЕНО")
        if m["edit_count"]:
            flags.append(f"ПРАВОК:{m['edit_count']}")
        if m["has_protected_content"]:
            flags.append("ОДНОРАЗОВОЕ")
        if m["media_type"] != "text":
            flags.append(m["media_type"].upper())
        flag_str = f" [{' | '.join(flags)}]" if flags else ""
        lines.append(f"[{stamp}] {sender}{flag_str}:")
        if m["text"]:
            lines.append(f"  {m['text']}")
        elif m["media_type"] != "text":
            lines.append(f"  [{m['media_type']}]")
        for idx, ed in enumerate(m.get("edits") or [], 1):
            ed_ts = dt.datetime.fromtimestamp(int(ed["edited_at"])).strftime("%H:%M:%S")
            lines.append(f"    (правка #{idx} в {ed_ts}) Было: {ed['old_text'] or '—'}")
        lines.append("")
    return "\n".join(lines)


def _format_export_html(brand_name: str, chat_title: str, messages: list[dict[str, Any]]) -> str:
    safe_brand = html.escape(brand_name)
    safe_title = html.escape(chat_title)
    rows: list[str] = []
    for m in messages:
        stamp = dt.datetime.fromtimestamp(int(m["message_date"])).strftime("%d.%m.%Y %H:%M:%S")
        sender = html.escape("Вы" if m["is_outgoing"] else (m["sender_name"] or "Собеседник"))
        cls = "msg out" if m["is_outgoing"] else "msg in"
        if m["deleted"]:
            cls += " del"
        elif m["edit_count"]:
            cls += " ed"
        badges = []
        if m["deleted"]:
            badges.append('<span class="b b-del">УДАЛЕНО</span>')
        if m["edit_count"]:
            badges.append(f'<span class="b b-ed">ИЗМЕНЕНО ({m["edit_count"]})</span>')
        if m["has_protected_content"]:
            badges.append('<span class="b b-ttl">ОДНОРАЗОВОЕ</span>')
        if m["media_type"] != "text":
            badges.append(f'<span class="b b-med">{html.escape(m["media_type"])}</span>')
        body_text = html.escape(m["text"] or f"[{m['media_type']}]")
        edits_html = ""
        if m.get("edits"):
            ed_lines = "".join(
                f"<div><b>Было:</b> {html.escape(e['old_text'] or '—')}</div>"
                for e in m["edits"]
            )
            edits_html = f'<div class="edits">{ed_lines}</div>'
        rows.append(
            f'<div class="{cls}"><div class="top"><b>{sender}</b> {" ".join(badges)}'
            f'<span>{stamp}</span></div><div class="txt">{body_text}</div>{edits_html}</div>'
        )
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{safe_brand} · {safe_title}</title>
<style>
  body {{ margin:0; padding:24px; background:#111215; color:#f3f4f6; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
  .wrap {{ max-width:760px; margin:0 auto; }}
  h1 {{ font-size:20px; margin:0 0 6px; }}
  .sub {{ color:#9ca3af; font-size:13px; margin-bottom:20px; }}
  .msg {{ background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.12); border-radius:16px; padding:12px 14px; margin-bottom:10px; }}
  .msg.out {{ background:rgba(255,255,255,0.11); }}
  .msg.del {{ border-left:3px solid #f87171; background:rgba(248,113,113,0.12); }}
  .msg.ed {{ border-left:3px solid #fbbf24; }}
  .top {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:12px; color:#d1d5db; margin-bottom:6px; }}
  .top span:last-child {{ margin-left:auto; color:#9ca3af; font-size:11px; }}
  .txt {{ white-space:pre-wrap; line-height:1.45; font-size:14px; }}
  .edits {{ margin-top:8px; padding:8px 10px; border-radius:10px; background:rgba(0,0,0,0.28); font-size:12px; color:#d1d5db; }}
  .b {{ font-size:10px; padding:2px 6px; border-radius:999px; font-weight:600; }}
  .b-del {{ background:rgba(248,113,113,0.2); color:#fca5a5; }}
  .b-ed {{ background:rgba(251,191,36,0.18); color:#fde68a; }}
  .b-ttl {{ background:rgba(192,132,252,0.2); color:#e9d5ff; }}
  .b-med {{ background:rgba(255,255,255,0.12); color:#e5e7eb; }}
</style></head><body><div class="wrap">
<h1>{safe_brand} · {safe_title}</h1>
<div class="sub">Экспортировано сообщений: {len(messages)}</div>
{"".join(rows)}
</div></body></html>"""


def build_web_app(config: Config, db: Database) -> web.Application:
    """Build aiohttp web application for the DiaTh chat archive & Telegram Mini App."""
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    @web.middleware
    async def security_and_rate_middleware(
        request: web.Request, handler: Any
    ) -> web.StreamResponse:
        path = request.path
        if path.startswith("/api/"):
            client_key = f"{request.remote or 'unknown'}:{request.headers.get('X-Forwarded-For', '').split(',')[0].strip()}"
            bucket_key = f"{'auth' if path == '/api/webapp-auth' else 'api'}:{client_key}"
            limit_count = 15 if path == "/api/webapp-auth" else 120
            now_mono = time.monotonic()
            dq = rate_buckets[bucket_key]
            while dq and now_mono - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= limit_count:
                return web.json_response({"error": "rate_limited"}, status=429)
            dq.append(now_mono)
            if len(rate_buckets) > 4096:
                rate_buckets.clear()

        resp = await handler(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    app = web.Application(middlewares=[security_and_rate_middleware])

    async def handle_index(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.Response(
                text=_render_webapp_gate_html(config.brand_name, config.access_price_stars),
                content_type="text/html",
            )
        uid, is_admin, tok, _ = auth
        return web.Response(
            text=_render_app_html(
                config.brand_name,
                uid,
                is_admin,
                no_auth=config.web_no_auth,
                session_token=tok or "",
            ),
            content_type="text/html",
        )

    async def handle_auth(request: web.Request) -> web.Response:
        token = request.query.get("t", "").strip()
        verified = verify_auth_token_with_version(token, config.web_secret)
        if verified is None:
            return web.Response(
                text=_render_webapp_gate_html(
                    config.brand_name,
                    config.access_price_stars,
                    error="Ссылка устарела или доступ отозван. Откройте панель из бота через /web.",
                ),
                content_type="text/html",
                status=403,
            )
        uid, ver = verified
        if ver != await db.get_token_version(uid) or not await db.has_access(uid, None, config.admin_ids):
            return web.Response(
                text=_render_webapp_gate_html(
                    config.brand_name,
                    config.access_price_stars,
                    error="Ссылка устарела или доступ отозван. Откройте панель из бота через /web.",
                ),
                content_type="text/html",
                status=403,
            )
        session_cookie = create_auth_token(uid, config.web_secret, ttl=30 * 24 * 3600, version=ver)
        resp = web.HTTPFound("/")
        resp.set_cookie(
            COOKIE_NAME,
            session_cookie,
            max_age=30 * 24 * 3600,
            httponly=True,
            samesite="Lax",
            secure=_is_https_request(request, config),
        )
        raise resp

    async def api_webapp_auth(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid_json"}, status=400)

        init_data = str(body.get("init_data", "")).strip()
        user_obj = verify_telegram_webapp_init_data(init_data, config.bot_token)
        if user_obj is None:
            return web.json_response({"ok": False, "error": "invalid_init_data"}, status=401)

        uid = int(user_obj["id"])
        username = user_obj.get("username")
        if not await db.has_access(uid, username, config.admin_ids):
            return web.json_response(
                {
                    "ok": False,
                    "error": "no_access",
                    "price_stars": config.access_price_stars,
                },
                status=403,
            )

        ver = await db.get_token_version(uid)
        token = create_auth_token(uid, config.web_secret, ttl=30 * 24 * 3600, version=ver)
        resp = web.json_response({"ok": True, "user_id": uid, "token": token})
        resp.set_cookie(
            COOKIE_NAME,
            token,
            max_age=30 * 24 * 3600,
            httponly=True,
            samesite="Lax",
            secure=_is_https_request(request, config),
        )
        return resp

    async def api_browser_link(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, _, _, used_header = auth
        if not config.web_no_auth and not used_header:
            return web.json_response({"error": "csrf_required"}, status=403)
        ver = await db.get_token_version(uid)
        short_tok = create_auth_token(uid, config.web_secret, ttl=120, version=ver)
        return web.json_response({"url": f"/auth?t={urlparse.quote(short_tok, safe='')}"})

    async def handle_logout(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is not None and not config.web_no_auth:
            await db.bump_token_version(auth[0])
        resp = web.HTTPFound("/")
        resp.del_cookie(COOKIE_NAME)
        raise resp

    async def api_chats(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, is_admin, _, _ = auth

        search = request.query.get("q", "")
        scope = request.query.get("scope", "mine")
        owner_raw = request.query.get("owner_id", "")

        include_all = is_admin and scope == "all"
        owner_filter = _parse_int(owner_raw) if (include_all and owner_raw.strip()) else None

        chats = await db.web_list_chats(
            viewer_user_id=uid,
            include_all_owners=include_all,
            owner_filter=owner_filter,
            search=search,
        )
        owners = await db.web_list_owners() if is_admin else []
        is_unlimited = is_admin and config.admin_unlimited_storage
        is_ret_unlimited = is_admin and config.admin_unlimited_retention
        storage = await db.get_storage_status(
            uid,
            config.base_storage_bytes,
            is_unlimited=is_unlimited,
            retention_days=config.default_retention_days,
            retention_month_days=config.retention_month_days,
            retention_max_months=config.retention_max_months,
            is_retention_unlimited=is_ret_unlimited,
        )
        storage["pack_1gb_stars"] = config.storage_pack_1gb_stars
        storage["retention_month_stars"] = config.retention_month_stars
        storage["retention_max_months"] = config.retention_max_months
        return web.json_response(
            {
                "viewer_id": uid,
                "is_admin": is_admin,
                "summary": _build_summary(chats),
                "storage": storage,
                "chats": chats,
                "owners": owners,
            }
        )

    async def api_storage_cleanup(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, is_admin, _, used_header = auth
        if not config.web_no_auth and not used_header:
            return web.json_response({"error": "csrf_required"}, status=403)
        if config.web_no_auth and request.headers.get("X-DiaTh-Requested-With") != "1":
            return web.json_response({"error": "csrf_required"}, status=403)

        removed, freed = await db.cleanup_user_normal_media(uid, media_dir=config.media_dir)
        is_unlimited = is_admin and config.admin_unlimited_storage
        is_ret_unlimited = is_admin and config.admin_unlimited_retention
        storage = await db.get_storage_status(
            uid,
            config.base_storage_bytes,
            is_unlimited=is_unlimited,
            retention_days=config.default_retention_days,
            retention_month_days=config.retention_month_days,
            retention_max_months=config.retention_max_months,
            is_retention_unlimited=is_ret_unlimited,
        )
        storage["pack_1gb_stars"] = config.storage_pack_1gb_stars
        storage["retention_month_stars"] = config.retention_month_stars
        storage["retention_max_months"] = config.retention_max_months
        return web.json_response(
            {
                "ok": True,
                "removed": removed,
                "freed_bytes": freed,
                "storage": storage,
            }
        )

    async def api_media_feed(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, is_admin, _, _ = auth

        scope = request.query.get("scope", "mine")
        owner_raw = request.query.get("owner_id", "")
        include_all = is_admin and scope == "all"
        owner_filter = _parse_int(owner_raw) if (include_all and owner_raw.strip()) else None

        items = await db.web_list_media(
            viewer_user_id=uid,
            include_all_owners=include_all,
            owner_filter=owner_filter,
            limit=120,
        )
        return web.json_response({"items": items})

    async def api_messages(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, is_admin, _, _ = auth

        conn_id = request.match_info["conn_id"]
        chat_id = _parse_int(request.match_info["chat_id"])
        if chat_id is None:
            return web.json_response({"error": "invalid chat_id"}, status=400)

        msg_filter = request.query.get("filter", "all")
        if msg_filter not in ("all", "deleted", "edited", "media", "ttl"):
            msg_filter = "all"

        messages = await db.web_get_chat_messages(
            connection_id=conn_id,
            chat_id=chat_id,
            viewer_user_id=uid,
            is_admin=is_admin,
            msg_filter=msg_filter,
            limit=500,
        )
        if messages is None:
            return web.json_response({"error": "not found or forbidden"}, status=404)
        return web.json_response({"messages": messages})

    async def api_export(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, is_admin, _, _ = auth

        conn_id = request.match_info["conn_id"]
        chat_id = _parse_int(request.match_info["chat_id"])
        if chat_id is None:
            return web.json_response({"error": "invalid chat_id"}, status=400)

        fmt = request.query.get("format", "txt").lower()
        if fmt not in ("txt", "html"):
            fmt = "txt"

        messages = await db.web_get_chat_messages(
            connection_id=conn_id,
            chat_id=chat_id,
            viewer_user_id=uid,
            is_admin=is_admin,
            msg_filter="all",
            limit=5000,
        )
        if messages is None:
            return web.json_response({"error": "not found or forbidden"}, status=404)

        chat_title = messages[0]["chat_title"] if messages else f"Chat {chat_id}"
        filename = f"diath_chat_{chat_id}.{fmt}"
        if fmt == "html":
            payload = _format_export_html(config.brand_name, chat_title, messages)
            ctype = "text/html"
        else:
            payload = _format_export_txt(config.brand_name, chat_title, messages)
            ctype = "text/plain"

        return web.Response(
            text=payload,
            content_type=ctype,
            charset="utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    async def api_media(request: web.Request) -> web.StreamResponse:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            raise web.HTTPUnauthorized()
        uid, is_admin, _, _ = auth

        conn_id = request.match_info["conn_id"]
        chat_id = _parse_int(request.match_info["chat_id"])
        message_id = _parse_int(request.match_info["message_id"])
        if chat_id is None or message_id is None:
            raise web.HTTPBadRequest()

        path = await db.web_get_media_path(
            connection_id=conn_id,
            chat_id=chat_id,
            message_id=message_id,
            viewer_user_id=uid,
            is_admin=is_admin,
        )
        if path is None:
            raise web.HTTPNotFound()

        media_root = config.media_dir.resolve()
        try:
            path.relative_to(media_root)
        except ValueError:
            raise web.HTTPForbidden()

        ctype, _ = mimetypes.guess_type(str(path))
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", path.name) or "file.bin"
        force_dl = request.query.get("download") == "1" or ctype not in SAFE_INLINE_MIMES
        headers = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        }
        if force_dl:
            headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
            headers["Content-Type"] = "application/octet-stream"
        return web.FileResponse(path=path, headers=headers)

    app.router.add_get("/", handle_index)
    app.router.add_get("/auth", handle_auth)
    app.router.add_get("/logout", handle_logout)
    app.router.add_post("/api/webapp-auth", api_webapp_auth)
    app.router.add_post("/api/browser-link", api_browser_link)
    app.router.add_get("/api/chats", api_chats)
    app.router.add_post("/api/storage/cleanup", api_storage_cleanup)
    app.router.add_get("/api/media-feed", api_media_feed)
    app.router.add_get("/api/chats/{conn_id}/{chat_id}/messages", api_messages)
    app.router.add_get("/api/chats/{conn_id}/{chat_id}/export", api_export)
    app.router.add_get("/api/media/{conn_id}/{chat_id}/{message_id}", api_media)
    return app


def _render_webapp_gate_html(
    brand_name: str,
    price_stars: int,
    error: str | None = None,
) -> str:
    safe_brand = html.escape(brand_name)
    err_block = f'<div class="err">{html.escape(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{safe_brand} · Mini App</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
  @keyframes fadePop {{
    from {{ opacity:0; transform:translateY(12px) scale(.97); }}
    to {{ opacity:1; transform:translateY(0) scale(1); }}
  }}
  body {{
    margin:0; min-height:100vh; display:grid; place-items:center;
    background:radial-gradient(60% 45% at 25% 15%, rgba(255,255,255,.08), transparent 65%), #111215;
    color:#f3f4f6; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",Roboto,sans-serif;
  }}
  .card {{
    max-width:410px; width:90%; border-radius:26px; padding:28px;
    background:linear-gradient(180deg, rgba(255,255,255,.09), rgba(255,255,255,.035));
    backdrop-filter:blur(26px) saturate(165%); -webkit-backdrop-filter:blur(26px) saturate(165%);
    border:1px solid rgba(255,255,255,.15);
    box-shadow:inset 0 1px 0 rgba(255,255,255,.22), 0 24px 60px rgba(0,0,0,.55);
    animation:fadePop .42s cubic-bezier(.22,1.24,.36,1) both;
  }}
  .badge {{
    display:inline-block; font-size:11px; font-weight:600; letter-spacing:.08em;
    color:#d1d5db; background:rgba(255,255,255,.08); border:1px solid rgba(255,255,255,.14);
    padding:4px 10px; border-radius:999px; margin-bottom:14px;
  }}
  h1 {{ margin:0 0 10px; font-size:21px; font-weight:600; color:#f9fafb; }}
  p {{ margin:0; line-height:1.55; color:#9ca3af; font-size:14px; }}
  .err {{
    background:rgba(248,113,113,.15); border:1px solid rgba(248,113,113,.3);
    color:#fca5a5; padding:10px 12px; border-radius:14px; margin-bottom:14px; font-size:13px;
  }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">{safe_brand.upper()} · LIQUID GLASS</div>
    <h1 id="title">Проверка доступа Telegram...</h1>
    {err_block}
    <p id="msg">Если вы открыли эту страницу из браузера, нажмите кнопку <b>Открыть архив в Telegram</b> внутри бота.</p>
  </div>
<script>
(async () => {{
  const tg = window.Telegram && window.Telegram.WebApp;
  if (!tg || !tg.initData) {{
    document.getElementById("title").textContent = "Вход через Telegram";
    return;
  }}
  tg.ready();
  tg.expand();
  try {{
    const res = await fetch("/api/webapp-auth", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json" }},
      body: JSON.stringify({{ init_data: tg.initData }})
    }});
    const data = await res.json();
    if (res.ok && data.ok && data.token) {{
      location.replace("/");
      return;
    }}
    if (data.error === "no_access") {{
      document.getElementById("title").textContent = "Доступ не активирован";
      document.getElementById("msg").innerHTML = "Активируйте доступ к {safe_brand} за <b>{price_stars} ⭐️ Telegram Stars</b> в чате бота (/start) или попросите администратора добавить вас.";
      return;
    }}
    document.getElementById("title").textContent = "Ошибка авторизации";
    document.getElementById("msg").textContent = "Закройте окно и откройте Mini App заново из бота.";
  }} catch (_e) {{
    document.getElementById("title").textContent = "Ошибка сети";
    document.getElementById("msg").textContent = "Не удалось связаться с сервером. Попробуйте снова.";
  }}
}})();
</script>
</body>
</html>"""


def _render_app_html(
    brand_name: str,
    viewer_id: int,
    is_admin: bool,
    no_auth: bool = False,
    session_token: str = "",
) -> str:
    safe_brand = html.escape(brand_name)
    all_selected = " selected" if no_auth else ""
    mine_selected = "" if no_auth else " selected"
    logout_link = (
        ""
        if no_auth
        else '<a href="/logout" class="glass pressable pill-btn" style="text-decoration:none;color:#d1d5db;">Выйти</a>'
    )
    admin_controls_block = (
        f"""
        <div class="admin-panel glass">
          <div class="admin-label">Режим администратора</div>
          <div class="admin-row">
            <select id="scopeSelect" title="Чьи диалоги показывать">
              <option value="mine"{mine_selected}>Мои диалоги</option>
              <option value="all"{all_selected}>Все аккаунты</option>
            </select>
            <select id="ownerSelect" style="display:none" title="Фильтр по владельцу">
              <option value="">Все владельцы</option>
            </select>
          </div>
        </div>
        """
        if is_admin
        else ""
    )
    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<title>{safe_brand} · Архив диалогов</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
  :root {{
    --bg: #111215;
    --border: rgba(255, 255, 255, 0.12);
    --highlight: rgba(255, 255, 255, 0.20);
    --text: #f3f4f6;
    --muted: #9ca3af;
    --dim: #6b7280;
    --spring: cubic-bezier(0.22, 1.24, 0.36, 1);
    --ease-ios: cubic-bezier(0.32, 0.72, 0, 1);
  }}
  * {{ box-sizing: border-box; -webkit-tap-highlight-color: transparent; }}
  html {{
    margin:0; height:100%; background:#121317 !important; background-color:#121317 !important;
  }}
  body {{
    margin:0; height:100dvh; display:flex; flex-direction:column; overflow:hidden;
    color:var(--text);
    font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",Roboto,sans-serif;
    background-color:#121317 !important;
    background-image:
      radial-gradient(85% 45% at 20% 0%, rgba(255,255,255,0.085), transparent 58%),
      radial-gradient(60% 45% at 88% 96%, rgba(156,163,175,0.075), transparent 62%);
    background-size:130% 130%;
    animation:ambientDrift 16s ease-in-out infinite;
  }}

  @keyframes ambientDrift {{
    0%, 100% {{ background-position:0% 0%, 100% 100%; }}
    50% {{ background-position:16% 12%, 82% 84%; }}
  }}
  @keyframes riseIn {{
    from {{ opacity:0; transform:translateY(10px) scale(0.98); }}
    to {{ opacity:1; transform:translateY(0) scale(1); }}
  }}
  @keyframes msgPopIn {{
    from {{ opacity:0; transform:translateY(12px) scale(0.96); }}
    to {{ opacity:1; transform:translateY(0) scale(1); }}
  }}
  @keyframes livePulse {{
    0% {{ box-shadow:0 0 0 0 rgba(52, 211, 153, 0.55); }}
    70% {{ box-shadow:0 0 0 6px rgba(52, 211, 153, 0); }}
    100% {{ box-shadow:0 0 0 0 rgba(52, 211, 153, 0); }}
  }}

  .glass {{
    background:linear-gradient(180deg, rgba(255,255,255,0.085), rgba(255,255,255,0.035));
    backdrop-filter:blur(22px) saturate(160%);
    -webkit-backdrop-filter:blur(22px) saturate(160%);
    border:1px solid var(--border);
    box-shadow:inset 0 1px 0 var(--highlight), 0 10px 28px rgba(0,0,0,0.34);
    transition:transform 0.22s var(--spring), background 0.22s ease, border-color 0.22s ease;
  }}
  .glass-pill {{
    background:linear-gradient(180deg, rgba(46,48,56,0.84), rgba(24,26,31,0.9));
    backdrop-filter:blur(28px) saturate(185%);
    -webkit-backdrop-filter:blur(28px) saturate(185%);
    border:1px solid rgba(255,255,255,0.16);
    box-shadow:inset 0 1px 0 rgba(255,255,255,0.24), 0 18px 42px rgba(0,0,0,0.55);
  }}
  .glass-lens {{
    background:linear-gradient(180deg, rgba(255,255,255,0.22), rgba(255,255,255,0.085)) !important;
    border-color:rgba(255,255,255,0.26) !important;
    box-shadow:inset 0 1px 0 rgba(255,255,255,0.34), 0 6px 18px rgba(0,0,0,0.28) !important;
    color:#ffffff !important;
  }}
  .pressable {{ transition:transform 0.18s var(--spring), opacity 0.2s ease, background 0.2s ease; cursor:pointer; }}
  .pressable:active {{ transform:scale(0.96); }}

  .glass-sheen {{ position:relative; overflow:hidden; }}
  .glass-sheen::after {{
    content:""; position:absolute; inset:0;
    background:linear-gradient(115deg, transparent 25%, rgba(255,255,255,0.11) 50%, transparent 75%);
    transform:translateX(-125%); transition:transform 0.65s var(--ease-ios); pointer-events:none;
  }}
  .glass-sheen:hover::after {{ transform:translateX(125%); }}

  header {{
    padding:10px 14px 8px; display:flex; align-items:center; justify-content:space-between; gap:10px;
    border-bottom:1px solid rgba(255,255,255,0.09); background:rgba(255,255,255,0.02);
    backdrop-filter:blur(16px); flex-shrink:0; z-index:10;
  }}
  .brand {{ display:flex; align-items:center; gap:10px; min-width:0; }}
  .logo {{
    width:32px; height:32px; border-radius:50%; display:grid; place-items:center;
    font-size:11px; font-weight:700; color:#fff; flex-shrink:0;
  }}
  .brand-title {{ font-size:14px; font-weight:600; display:flex; align-items:center; gap:7px; color:#fff; }}
  .brand-sub {{ font-size:11px; color:var(--muted); }}
  .live-badge {{
    display:inline-flex; align-items:center; gap:5px; font-size:10px; font-weight:600;
    padding:2px 8px; border-radius:999px; background:rgba(255,255,255,0.08);
    border:1px solid rgba(255,255,255,0.12); color:#e5e7eb; cursor:pointer;
  }}
  .live-badge.off {{ opacity:0.55; }}
  .live-dot {{ width:6px; height:6px; border-radius:50%; background:#34d399; animation:livePulse 2.2s infinite; }}
  .live-badge.off .live-dot {{ background:#6b7280; animation:none; }}

  .hdr-right {{ display:flex; align-items:center; gap:6px; flex-shrink:0; }}
  .pill-btn {{
    border-radius:999px; padding:6px 11px; font-size:11px; font-weight:500;
    color:#e5e7eb; display:inline-flex; align-items:center; gap:5px; border:1px solid var(--border);
  }}
  select, input {{ font:inherit; color:var(--text); outline:none; }}
  select {{
    background:rgba(30,32,38,0.86); border:1px solid var(--border); border-radius:12px;
    padding:6px 9px; font-size:11px;
  }}

  .stats-strip-wrap {{ padding:8px 14px 4px; flex-shrink:0; z-index:9; }}
  .stats-strip {{
    border-radius:18px; padding:7px; display:grid; grid-template-columns:repeat(4,1fr); gap:6px; text-align:center;
  }}
  .stat-cell {{ border-radius:12px; padding:6px 4px; background:rgba(255,255,255,0.03); transition:background .2s; }}
  .stat-cell:hover {{ background:rgba(255,255,255,0.07); }}
  .stat-val {{ font-size:15px; font-weight:600; font-variant-numeric:tabular-nums; color:#fff; }}
  .stat-lbl {{ font-size:10px; color:var(--muted); margin-top:1px; }}

  .workspace {{
    flex:1; min-height:0; position:relative; display:flex; overflow:hidden;
  }}
  .pane {{
    display:flex; flex-direction:column; min-height:0; width:100%;
    transition:transform 0.36s var(--ease-ios), opacity 0.28s ease, filter 0.28s ease;
  }}

  .desktop-tabs {{ display:none; }}

  /* Desktop 2 columns & PC adaptation */
  @media (min-width: 840px) {{
    header {{ padding:10px 24px; }}
    .stats-strip-wrap {{ padding:8px 24px 6px; max-width:1440px; width:100%; margin:0 auto; }}
    .workspace {{ max-width:1440px; width:100%; margin:0 auto; border-left:1px solid rgba(255,255,255,0.06); border-right:1px solid rgba(255,255,255,0.06); }}
    .sidebar-pane {{ width:360px; flex-shrink:0; border-right:1px solid rgba(255,255,255,0.1); }}
    .main-pane {{ flex:1; }}
    .back-only-mobile {{ display:none !important; }}
    .bottom-dock {{ display:none !important; }}
    .desktop-tabs {{
      display:flex; align-items:center; gap:4px; padding:4px; border-radius:999px;
      background:rgba(255,255,255,0.05); border:1px solid rgba(255,255,255,0.12);
    }}
    .desktop-tab {{
      border:none; background:transparent; color:#9ca3af; padding:6px 13px; border-radius:999px;
      font-size:12px; font-weight:500; display:inline-flex; align-items:center; gap:6px; cursor:pointer;
      transition:background 0.2s ease, color 0.2s ease;
    }}
    .desktop-tab:hover {{ color:#fff; }}
    .desktop-tab.active {{
      background:linear-gradient(180deg, rgba(255,255,255,0.22), rgba(255,255,255,0.085));
      border:1px solid rgba(255,255,255,0.24);
      box-shadow:inset 0 1px 0 rgba(255,255,255,0.3);
      color:#fff;
    }}
    .scroll-area {{ padding-bottom:20px !important; }}
    .media-grid {{ grid-template-columns:repeat(auto-fill, minmax(200px, 1fr)) !important; padding:16px 24px 24px !important; }}
    .summary-scroll {{ max-width:920px; width:100%; margin:0 auto; padding:16px 24px 28px !important; }}
    .msg-wrap {{ max-width:70% !important; }}
    .overlay-tab-pane {{
      position:absolute; inset:0; z-index:15; background:rgba(18,19,23,0.96);
      backdrop-filter:blur(26px);
    }}
  }}

  /* Mobile / Mini App iOS push/pop */
  @media (max-width: 839px) {{
    .pane-hidden-left {{
      position:absolute; inset:0; transform:translateX(-22%) scale(0.96);
      opacity:0; filter:blur(4px); pointer-events:none;
    }}
    .pane-hidden-right {{
      position:absolute; inset:0; transform:translateX(100%);
      opacity:0; pointer-events:none;
    }}
    .pane-visible {{
      position:relative; transform:translateX(0) scale(1);
      opacity:1; filter:blur(0); pointer-events:auto;
    }}
  }}
  .pane-hidden {{ display:none !important; }}

  .controls-pad {{ padding:8px 14px; display:flex; flex-direction:column; gap:8px; flex-shrink:0; }}
  .search-box {{
    border-radius:16px; padding:8px 12px; display:flex; align-items:center; gap:8px;
  }}
  .search-box input {{ background:transparent; border:none; width:100%; font-size:13px; color:#fff; }}
  .search-box input::placeholder {{ color:var(--muted); }}
  .chips-row {{ display:flex; gap:6px; overflow-x:auto; padding-bottom:2px; scrollbar-width:none; }}
  .chips-row::-webkit-scrollbar {{ display:none; }}
  .chip {{
    border-radius:999px; padding:5px 11px; font-size:11px; font-weight:500;
    color:#d1d5db; white-space:nowrap; flex-shrink:0;
  }}

  .scroll-area {{ flex:1; min-height:0; overflow-y:auto; padding:6px 14px 96px; display:flex; flex-direction:column; gap:8px; }}
  .scroll-area > * {{ flex-shrink:0; }}
  .scroll-area::-webkit-scrollbar {{ width:6px; }}
  .scroll-area::-webkit-scrollbar-thumb {{ background:rgba(255,255,255,0.16); border-radius:999px; }}

  .chat-card {{
    border-radius:18px; padding:11px 12px; display:flex; align-items:center; gap:11px;
    flex-shrink:0; min-height:66px;
    animation:riseIn 0.36s var(--spring) both;
    animation-delay:calc(min(var(--i, 0), 12) * 35ms);
  }}
  .chat-card:hover {{ background:rgba(255,255,255,0.09); }}
  .avatar {{
    width:42px; height:42px; border-radius:50%;
    background:linear-gradient(135deg, #4b5563, #1f2937);
    border:1px solid rgba(255,255,255,0.18);
    display:grid; place-items:center; font-size:12px; font-weight:700; color:#fff; flex-shrink:0;
  }}
  .chat-meta {{ flex:1; min-width:0; }}
  .chat-top {{ display:flex; justify-content:space-between; align-items:center; gap:8px; }}
  .chat-name {{ font-size:14px; font-weight:600; color:#fff; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }}
  .chat-time {{ font-size:11px; color:var(--muted); flex-shrink:0; }}
  .chat-prev {{ font-size:12px; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; margin-top:2px; }}
  .badges {{ display:flex; gap:5px; flex-wrap:wrap; margin-top:6px; }}
  .tag {{ font-size:10px; font-weight:600; padding:2px 7px; border-radius:999px; }}
  .tag-del {{ background:rgba(248,113,113,0.16); color:#fca5a5; border:1px solid rgba(248,113,113,0.26); }}
  .tag-ed {{ background:rgba(251,191,36,0.15); color:#fde68a; border:1px solid rgba(251,191,36,0.25); }}
  .tag-ttl {{ background:rgba(192,132,252,0.16); color:#e9d5ff; border:1px solid rgba(192,132,252,0.26); }}
  .tag-cnt {{ background:rgba(255,255,255,0.07); color:#d1d5db; border:1px solid rgba(255,255,255,0.1); }}

  /* Thread view */
  .thread-hdr {{
    padding:9px 14px; border-bottom:1px solid rgba(255,255,255,0.09);
    background:rgba(255,255,255,0.025); backdrop-filter:blur(18px);
    display:flex; flex-direction:column; gap:8px; flex-shrink:0;
  }}
  .thread-row {{ display:flex; align-items:center; justify-content:space-between; gap:8px; }}
  .thread-left {{ display:flex; align-items:center; gap:8px; min-width:0; flex:1; }}
  .thread-title {{ font-size:14px; font-weight:600; color:#fff; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }}
  .thread-sub {{ font-size:11px; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }}
  .thread-search-row {{ display:flex; gap:6px; align-items:center; }}
  .thread-search-row .search-box {{ flex:1; padding:6px 10px; border-radius:12px; }}
  .thread-search-row .search-box input {{ font-size:12px; }}

  .day-sep {{ display:flex; justify-content:center; margin:4px 0; }}
  .day-sep span {{ font-size:11px; color:#d1d5db; padding:3px 11px; border-radius:999px; }}

  .msg-wrap {{
    display:flex; flex-direction:column; max-width:86%;
    animation:msgPopIn 0.32s var(--spring) both;
    animation-delay:calc(min(var(--i, 0), 12) * 28ms);
  }}
  .msg-wrap.in {{ align-self:flex-start; }}
  .msg-wrap.out {{ align-self:flex-end; }}
  .bubble {{
    border-radius:18px; padding:9px 12px; word-break:break-word;
    background:linear-gradient(180deg, rgba(255,255,255,0.085), rgba(255,255,255,0.045));
    border:1px solid rgba(255,255,255,0.11);
    box-shadow:inset 0 1px 0 rgba(255,255,255,0.12);
  }}
  .msg-wrap.out .bubble {{
    background:linear-gradient(180deg, rgba(255,255,255,0.145), rgba(255,255,255,0.08));
    border-color:rgba(255,255,255,0.18);
    box-shadow:inset 0 1px 0 rgba(255,255,255,0.2);
  }}
  .bubble.is-deleted {{
    border-left:3px solid #f87171;
    background:linear-gradient(180deg, rgba(248,113,113,0.13), rgba(255,255,255,0.04));
  }}
  .bubble.is-edited {{ border-left:3px solid #fbbf24; }}
  .msg-top {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; margin-bottom:4px; font-size:11px; }}
  .sender {{ font-weight:600; color:#e5e7eb; }}
  .msg-text {{ font-size:13.5px; line-height:1.45; white-space:pre-wrap; color:#f9fafb; }}
  .msg-time {{ font-size:10px; color:var(--muted); text-align:right; margin-top:5px; }}

  /* Accordion edit history */
  .accordion {{
    margin-top:8px; border-radius:12px; padding:7px 9px;
    background:rgba(0,0,0,0.26); border:1px solid rgba(255,255,255,0.1); font-size:12px;
  }}
  .acc-btn {{
    width:100%; background:none; border:none; padding:0; color:#fde68a; font-size:11.5px; font-weight:600;
    display:flex; align-items:center; justify-content:space-between; cursor:pointer; text-align:left;
  }}
  .acc-chev {{ transition:transform 0.28s var(--spring); font-size:10px; }}
  .accordion.open .acc-chev {{ transform:rotate(90deg); }}
  .acc-body {{
    display:grid; grid-template-rows:0fr; opacity:0;
    transition:grid-template-rows 0.28s var(--ease-ios), opacity 0.25s ease;
  }}
  .accordion.open .acc-body {{ grid-template-rows:1fr; opacity:1; }}
  .acc-inner {{ overflow:hidden; }}
  .acc-list {{ margin-top:7px; padding-top:7px; border-top:1px solid rgba(255,255,255,0.1); display:flex; flex-direction:column; gap:4px; color:#d1d5db; }}

  /* Media */
  .media-box {{ margin:5px 0; display:flex; flex-direction:column; gap:6px; }}
  .media-box img {{ max-width:280px; max-height:300px; border-radius:12px; cursor:pointer; display:block; }}
  .media-box video {{ max-width:280px; max-height:320px; border-radius:12px; background:#000; display:block; }}
  .media-box video.circle {{ width:200px; height:200px; border-radius:50%; object-fit:cover; }}
  .media-box audio {{ max-width:260px; width:100%; }}
  .media-actions {{ display:flex; gap:6px; flex-wrap:wrap; align-items:center; }}
  .dl-btn {{
    display:inline-flex; align-items:center; gap:5px; padding:4px 9px; border-radius:9px;
    font-size:11px; color:#f3f4f6; text-decoration:none; border:1px solid rgba(255,255,255,0.14);
    background:rgba(255,255,255,0.08); cursor:pointer;
  }}

  /* Media Grid tab */
  .media-grid {{
    display:grid; grid-template-columns:repeat(auto-fill, minmax(150px, 1fr)); gap:10px;
    padding:10px 14px 96px; overflow-y:auto; flex:1;
  }}
  .media-tile {{
    border-radius:16px; padding:8px; display:flex; flex-direction:column; gap:6px;
    animation:riseIn 0.35s var(--spring) both;
    animation-delay:calc(min(var(--i, 0), 12) * 30ms);
  }}
  .media-thumb {{ width:100%; height:118px; border-radius:10px; object-fit:cover; background:#0b0c0e; cursor:pointer; }}

  /* Summary view */
  .summary-scroll {{ flex:1; overflow-y:auto; padding:10px 14px 96px; display:flex; flex-direction:column; gap:10px; }}
  .sum-card {{ border-radius:18px; padding:14px; animation:riseIn 0.35s var(--spring) both; }}
  .sum-card h3 {{ margin:0 0 10px; font-size:14px; font-weight:600; color:#fff; }}
  .sum-grid {{ display:grid; grid-template-columns:repeat(2,1fr); gap:8px; }}
  .sum-kpi {{ border-radius:12px; padding:10px; background:rgba(255,255,255,0.04); border:1px solid rgba(255,255,255,0.08); }}
  .sum-kpi strong {{ display:block; font-size:18px; color:#fff; }}
  .sum-kpi span {{ font-size:11px; color:var(--muted); }}
  .admin-panel {{ border-radius:18px; padding:12px 14px; }}
  .admin-label {{ font-size:12px; font-weight:600; color:#e5e7eb; margin-bottom:8px; }}
  .admin-row {{ display:flex; gap:8px; flex-wrap:wrap; }}

  /* Floating iOS Liquid Glass Bottom Tab Bar */
  .bottom-dock {{
    position:fixed; bottom:max(10px, env(safe-area-inset-bottom)); left:0; right:0;
    display:flex; justify-content:center; padding:0 14px; pointer-events:none; z-index:25;
  }}
  .bottom-pill {{
    pointer-events:auto; position:relative; border-radius:999px; padding:5px;
    display:flex; align-items:center; width:100%; max-width:370px;
  }}
  #tabSlider {{
    position:absolute; top:5px; bottom:5px; left:5px;
    width:calc((100% - 10px) / 4); border-radius:999px;
    background:linear-gradient(180deg, rgba(255,255,255,0.23), rgba(255,255,255,0.09));
    border:1px solid rgba(255,255,255,0.26);
    box-shadow:inset 0 1px 0 rgba(255,255,255,0.34), 0 6px 16px rgba(0,0,0,0.3);
    transition:transform 0.38s var(--spring); pointer-events:none; z-index:0;
  }}
  .bottom-tab {{
    position:relative; z-index:1; flex:1; border:none; background:transparent;
    padding:6px 4px; border-radius:999px; color:#9ca3af;
    display:flex; flex-direction:column; align-items:center; gap:2px; font-size:10px; font-weight:500;
  }}
  .bottom-tab.active {{ color:#fff; }}
  .bottom-tab .ico {{ font-size:14px; line-height:1; }}

  .empty {{ margin:auto; text-align:center; color:var(--muted); padding:32px 16px; font-size:13px; line-height:1.55; max-width:320px; }}
  .lightbox {{
    position:fixed; inset:0; background:rgba(0,0,0,0.88); backdrop-filter:blur(10px);
    display:none; place-items:center; z-index:99; padding:18px;
  }}
  .lightbox img {{ max-width:95vw; max-height:90vh; border-radius:14px; }}
  #toast {{
    position:fixed; top:64px; left:50%; z-index:50; padding:8px 15px; border-radius:999px;
    font-size:12px; color:#fff; white-space:nowrap;
    transition:transform 0.34s var(--spring), opacity 0.24s ease;
  }}
  #toast.hide {{ opacity:0; transform:translate(-50%, -14px) scale(0.92); pointer-events:none; }}
  #toast.show {{ opacity:1; transform:translate(-50%, 0) scale(1); }}

  @media (prefers-reduced-motion: reduce) {{
    *, *::before, *::after {{ animation-duration:0.01ms !important; transition-duration:0.01ms !important; }}
  }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo glass">DT</div>
    <div style="min-width:0;">
      <div class="brand-title">
        <span>{safe_brand} Архив</span>
        <button id="liveBtn" class="live-badge pressable" title="Автообновление каждые 5 секунд">
          <span class="live-dot"></span><span>Live</span>
        </button>
      </div>
      <div class="brand-sub">ID: {viewer_id}</div>
    </div>
  </div>
  <nav class="desktop-tabs" aria-label="Навигация">
    <button onclick="switchBottomTab('chats', 0)" data-dtab="chats" class="desktop-tab pressable active">💬 Чаты</button>
    <button onclick="switchBottomTab('deleted', 1)" data-dtab="deleted" class="desktop-tab pressable">🗑 Удалённые</button>
    <button onclick="switchBottomTab('media', 2)" data-dtab="media" class="desktop-tab pressable">🖼 Медиа</button>
    <button onclick="switchBottomTab('summary', 3)" data-dtab="summary" class="desktop-tab pressable">📊 Сводка</button>
  </nav>
  <div class="hdr-right">
    <button id="openPcBtn" onclick="openInBrowser()" class="glass pressable pill-btn" style="display:none;" title="Открыть панель на весь экран в браузере ПК">↗ В браузер</button>
    {logout_link}
  </div>
</header>

<div class="stats-strip-wrap">
  <div class="stats-strip glass">
    <div class="stat-cell"><div id="statTotal" class="stat-val">0</div><div class="stat-lbl">Сообщений</div></div>
    <div class="stat-cell"><div id="statDel" class="stat-val" style="color:#fca5a5;">0</div><div class="stat-lbl">Удалено</div></div>
    <div class="stat-cell"><div id="statEd" class="stat-val" style="color:#fde68a;">0</div><div class="stat-lbl">Правок</div></div>
    <div class="stat-cell"><div id="statTtl" class="stat-val" style="color:#e9d5ff;">0</div><div class="stat-lbl">Однораз.</div></div>
  </div>
</div>

<div class="workspace">
  <!-- Chat List -->
  <aside id="chatListView" class="pane sidebar-pane pane-visible">
    <div class="controls-pad">
      <div class="search-box glass">
        <span style="color:var(--muted);font-size:12px;">🔍</span>
        <input id="searchInput" type="search" placeholder="Поиск по имени или тексту..." />
      </div>
      <div class="chips-row">
        <button data-cf="all" class="cf-btn glass pressable chip glass-lens">Все чаты</button>
        <button data-cf="deleted" class="cf-btn glass pressable chip">🗑 Удалённые</button>
        <button data-cf="edited" class="cf-btn glass pressable chip">✏️ Правки</button>
      </div>
    </div>
    <div id="chatList" class="scroll-area"></div>
  </aside>

  <!-- Chat Thread -->
  <section id="chatThreadView" class="pane main-pane pane-hidden-right">
    <div class="thread-hdr">
      <div class="thread-row">
        <div class="thread-left">
          <button id="backBtn" onclick="goBackToList()" class="back-only-mobile glass pressable pill-btn">← Назад</button>
          <div style="min-width:0;">
            <div id="activeChatTitle" class="thread-title">Выберите диалог</div>
            <div id="activeChatSub" class="thread-sub">Нажмите на чат, чтобы открыть переписку</div>
          </div>
        </div>
        <div id="exportBtns" style="display:none;gap:5px;flex-shrink:0;">
          <button onclick="exportChat('txt')" class="glass pressable pill-btn">TXT</button>
          <button onclick="exportChat('html')" class="glass pressable pill-btn">HTML</button>
        </div>
      </div>

      <div class="thread-search-row">
        <div class="search-box glass">
          <span style="color:var(--muted);font-size:11px;">🔎</span>
          <input id="msgSearchInput" type="search" placeholder="Поиск внутри диалога..." />
        </div>
        <select id="dateFilterSelect" title="Фильтр по дате">
          <option value="all">Все даты</option>
          <option value="today">Сегодня</option>
          <option value="yesterday">Вчера</option>
          <option value="7d">7 дней</option>
          <option value="30d">30 дней</option>
        </select>
      </div>

      <div class="chips-row msg-filters">
        <button data-mf="all" class="mf-btn glass pressable chip glass-lens">Все</button>
        <button data-mf="deleted" class="mf-btn glass pressable chip">🗑 Удалённые</button>
        <button data-mf="edited" class="mf-btn glass pressable chip">✏️ Изменённые</button>
        <button data-mf="ttl" class="mf-btn glass pressable chip">🔥 Одноразовые</button>
        <button data-mf="media" class="mf-btn glass pressable chip">🎥 Медиа</button>
      </div>
    </div>

    <div id="messages" class="scroll-area">
      <div class="empty">Выберите диалог, чтобы посмотреть переписку, удалённые сообщения, историю правок и медиафайлы.</div>
    </div>
  </section>

  <!-- Cross-chat Media Tab -->
  <section id="mediaTabView" class="pane overlay-tab-pane pane-hidden">
    <div id="mediaGrid" class="media-grid"></div>
  </section>

  <!-- Summary & Admin Tab -->
  <section id="summaryTabView" class="pane overlay-tab-pane pane-hidden">
    <div class="summary-scroll">
      {admin_controls_block}
      <div class="sum-card glass">
        <h3>💾 Ваше хранилище</h3>
        <div id="storageCardBody" style="display:flex;flex-direction:column;gap:8px;font-size:12px;color:var(--muted);"></div>
      </div>
      <div class="sum-card glass">
        <h3>📊 Общая сводка архива</h3>
        <div id="summaryGrid" class="sum-grid"></div>
      </div>
      <div class="sum-card glass">
        <h3>🔥 Активные диалоги по событиям</h3>
        <div id="summaryTopChats" style="display:flex;flex-direction:column;gap:8px;"></div>
      </div>
    </div>
  </section>
</div>

<!-- Floating iOS Liquid Glass Bottom Tab Bar -->
<div class="bottom-dock">
  <nav class="bottom-pill glass-pill">
    <div id="tabSlider"></div>
    <button onclick="switchBottomTab('chats', 0)" id="tab-chats" class="bottom-tab pressable active">
      <span class="ico">💬</span><span>Чаты</span>
    </button>
    <button onclick="switchBottomTab('deleted', 1)" id="tab-deleted" class="bottom-tab pressable">
      <span class="ico">🗑</span><span>Удалённые</span>
    </button>
    <button onclick="switchBottomTab('media', 2)" id="tab-media" class="bottom-tab pressable">
      <span class="ico">🖼</span><span>Медиа</span>
    </button>
    <button onclick="switchBottomTab('summary', 3)" id="tab-summary" class="bottom-tab pressable">
      <span class="ico">📊</span><span>Сводка</span>
    </button>
  </nav>
</div>

<div id="toast" class="glass-pill hide"></div>
<div id="lightbox" class="lightbox" onclick="this.style.display='none'">
  <img id="lightboxImg" src="" alt="" />
</div>

<script>
const IS_ADMIN = {"true" if is_admin else "false"};
const SESSION_TOKEN = {json.dumps(session_token)};
const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
if (tg) {{
  tg.ready();
  tg.expand();
  try {{
    if (tg.setHeaderColor) tg.setHeaderColor("#16171c");
    if (tg.setBackgroundColor) tg.setBackgroundColor("#121317");
  }} catch (_e) {{}}
  const pcBtn = document.getElementById("openPcBtn");
  if (pcBtn && SESSION_TOKEN) pcBtn.style.display = "inline-flex";
  if (tg.BackButton) {{
    tg.BackButton.onClick(() => {{
      if (currentBottomTab === "media" || currentBottomTab === "summary") {{
        switchBottomTab("chats", 0);
      }} else if (activeChat) {{
        goBackToList();
      }}
    }});
  }}
}}
if (location.search.includes("t=")) {{
  history.replaceState({{}}, "", "/");
}}

let allChats = [];
let summaryData = {{ chats_count: 0, total_messages: 0, deleted_count: 0, edited_count: 0, ttl_count: 0, media_count: 0 }};
let storageData = null;
let rawMessages = [];
let chatFilter = "all";
let msgFilter = "all";
let activeChat = null;
let currentBottomTab = "chats";
let liveEnabled = true;
let lastChatsHash = "";
let lastMsgsHash = "";
let prevStats = {{ total: 0, del: 0, ed: 0, ttl: 0 }};

function isDesktop() {{ return window.innerWidth >= 840; }}
function authHeaders() {{
  const h = {{ "X-DiaTh-Requested-With": "1" }};
  if (SESSION_TOKEN) h["X-DiaTh-Token"] = SESSION_TOKEN;
  return h;
}}
function withToken(url, extra = "") {{
  let out = url;
  if (extra) {{
    out += (out.includes("?") ? "&" : "?") + extra;
  }}
  return out;
}}
function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}
function fmtTime(ts) {{
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleTimeString("ru-RU", {{ hour:"2-digit", minute:"2-digit" }});
}}
function fmtShort(ts) {{
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleString("ru-RU", {{ day:"2-digit", month:"2-digit", hour:"2-digit", minute:"2-digit" }});
}}
function dayKey(ts) {{
  const d = new Date(ts * 1000);
  return `${{d.getFullYear()}}-${{String(d.getMonth()+1).padStart(2,"0")}}-${{String(d.getDate()).padStart(2,"0")}}`;
}}
function dayLabel(ts) {{
  const k = dayKey(ts);
  const now = new Date();
  const todayK = dayKey(Math.floor(now.getTime()/1000));
  const yestK = dayKey(Math.floor(now.getTime()/1000) - 86400);
  if (k === todayK) return "Сегодня";
  if (k === yestK) return "Вчера";
  return new Date(ts * 1000).toLocaleDateString("ru-RU", {{ day:"numeric", month:"long", year:"numeric" }});
}}

function animateStat(id, fromVal, toVal) {{
  const el = document.getElementById(id);
  if (fromVal === toVal) {{ el.textContent = toVal.toLocaleString("ru-RU"); return; }}
  const start = performance.now();
  const dur = 500;
  function step(now) {{
    const p = Math.min(1, (now - start) / dur);
    const e = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(fromVal + (toVal - fromVal) * e).toLocaleString("ru-RU");
    if (p < 1) requestAnimationFrame(step);
  }}
  requestAnimationFrame(step);
}}

function syncBackButton() {{
  if (!tg || !tg.BackButton) return;
  const needBack = currentBottomTab === "media" || currentBottomTab === "summary" || (!isDesktop() && activeChat !== null);
  if (needBack) tg.BackButton.show();
  else tg.BackButton.hide();
}}

function showToast(msg) {{
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.remove("hide");
  t.classList.add("show");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => {{
    t.classList.remove("show");
    t.classList.add("hide");
  }}, 2200);
}}

function scopeParams() {{
  const params = new URLSearchParams();
  if (IS_ADMIN) {{
    const scopeEl = document.getElementById("scopeSelect");
    const ownerEl = document.getElementById("ownerSelect");
    if (scopeEl) {{
      params.set("scope", scopeEl.value);
      if (ownerEl) {{
        ownerEl.style.display = scopeEl.value === "all" ? "inline-block" : "none";
        if (scopeEl.value === "all" && ownerEl.value) params.set("owner_id", ownerEl.value);
      }}
    }}
  }}
  return params;
}}

async function loadChats(force = false) {{
  const q = document.getElementById("searchInput").value.trim();
  const params = scopeParams();
  if (q) params.set("q", q);

  const res = await fetch("/api/chats?" + params.toString(), {{ headers: authHeaders() }});
  if (res.status === 401) {{ location.href = "/"; return; }}
  const data = await res.json();

  const sig = JSON.stringify({{ c: data.chats, s: data.summary, st: data.storage }});
  if (!force && sig === lastChatsHash) return;
  lastChatsHash = sig;

  allChats = data.chats || [];
  summaryData = data.summary || summaryData;
  storageData = data.storage || storageData;

  animateStat("statTotal", prevStats.total, summaryData.total_messages || 0);
  animateStat("statDel", prevStats.del, summaryData.deleted_count || 0);
  animateStat("statEd", prevStats.ed, summaryData.edited_count || 0);
  animateStat("statTtl", prevStats.ttl, summaryData.ttl_count || 0);
  prevStats = {{
    total: summaryData.total_messages || 0,
    del: summaryData.deleted_count || 0,
    ed: summaryData.edited_count || 0,
    ttl: summaryData.ttl_count || 0,
  }};

  if (IS_ADMIN && data.owners) {{
    const ownerSel = document.getElementById("ownerSelect");
    if (ownerSel) {{
      const prev = ownerSel.value;
      ownerSel.innerHTML = '<option value="">Все владельцы</option>' +
        data.owners.map(o => `<option value="${{o.user_id}}">Владелец ${{o.user_id}} (${{o.chats_count}} ч.)</option>`).join("");
      ownerSel.value = prev;
    }}
  }}
  renderChats();
  renderSummary();
}}

function renderChats() {{
  const list = document.getElementById("chatList");
  const filtered = allChats.filter(c => {{
    if (chatFilter === "deleted") return c.deleted_count > 0;
    if (chatFilter === "edited") return c.edited_count > 0;
    return true;
  }});

  if (!filtered.length) {{
    list.innerHTML = '<div class="empty">Диалогов пока нет</div>';
    return;
  }}

  const scopeAll = IS_ADMIN && document.getElementById("scopeSelect") && document.getElementById("scopeSelect").value === "all";
  list.innerHTML = filtered.map((c, idx) => {{
    const isAct = activeChat && activeChat.connection_id === c.connection_id && activeChat.chat_id === c.chat_id && isDesktop();
    const init = esc((c.chat_title || "?").slice(0, 2).toUpperCase());
    return `
      <div style="--i:${{idx}}" class="chat-card glass glass-sheen pressable ${{isAct ? "glass-lens" : ""}}"
           data-select-conn="${{esc(c.connection_id)}}" data-select-chat="${{c.chat_id}}">
        <div class="avatar">${{init}}</div>
        <div class="chat-meta">
          <div class="chat-top">
            <span class="chat-name">${{esc(c.chat_title)}}</span>
            <span class="chat-time">${{fmtShort(c.last_date)}}</span>
          </div>
          <div class="chat-prev">${{esc(c.last_preview)}}</div>
          <div class="badges">
            ${{c.deleted_count ? `<span class="tag tag-del">🗑 ${{c.deleted_count}}</span>` : ""}}
            ${{c.edited_count ? `<span class="tag tag-ed">✏️ ${{c.edited_count}}</span>` : ""}}
            ${{c.ttl_count ? `<span class="tag tag-ttl">🔥 ${{c.ttl_count}}</span>` : ""}}
            <span class="tag tag-cnt">${{c.total_count}}</span>
            ${{scopeAll ? `<span class="tag tag-cnt">👤 ${{c.owner_user_id}}</span>` : ""}}
          </div>
        </div>
      </div>
    `;
  }}).join("");
}}

function selectChat(connId, chatId) {{
  const meta = allChats.find(c => c.connection_id === connId && c.chat_id === chatId);
  activeChat = {{
    connection_id: connId,
    chat_id: chatId,
    chat_title: meta ? meta.chat_title : `Чат ${{chatId}}`,
  }};
  document.getElementById("activeChatTitle").textContent = activeChat.chat_title;
  document.getElementById("activeChatSub").textContent = meta
    ? `${{meta.deleted_count}} удалено · ${{meta.edited_count}} правки · ${{meta.ttl_count || 0}} однораз.`
    : "";
  document.getElementById("exportBtns").style.display = "flex";

  if (!isDesktop()) {{
    const cl = document.getElementById("chatListView");
    const tv = document.getElementById("chatThreadView");
    cl.classList.remove("pane-visible");
    cl.classList.add("pane-hidden-left");
    tv.classList.remove("pane-hidden-right");
    tv.classList.add("pane-visible");
  }}
  if (currentBottomTab === "media" || currentBottomTab === "summary") {{
    switchBottomTab("chats", 0, false);
  }}
  syncBackButton();
  renderChats();
  lastMsgsHash = "";
  loadMessages(true);
}}

function goBackToList() {{
  activeChat = null;
  document.getElementById("exportBtns").style.display = "none";
  if (!isDesktop()) {{
    const cl = document.getElementById("chatListView");
    const tv = document.getElementById("chatThreadView");
    tv.classList.remove("pane-visible");
    tv.classList.add("pane-hidden-right");
    cl.classList.remove("pane-hidden-left");
    cl.classList.add("pane-visible");
  }}
  syncBackButton();
  renderChats();
}}

async function loadMessages(scrollBottom = false) {{
  if (!activeChat) return;
  const url = `/api/chats/${{encodeURIComponent(activeChat.connection_id)}}/${{activeChat.chat_id}}/messages?filter=${{msgFilter}}`;
  const res = await fetch(url, {{ headers: authHeaders() }});
  if (res.status === 401) {{ location.href = "/"; return; }}
  if (!res.ok) return;
  const data = await res.json();
  const msgs = data.messages || [];
  const sig = JSON.stringify(msgs);
  if (!scrollBottom && sig === lastMsgsHash) return;
  lastMsgsHash = sig;
  rawMessages = msgs;
  renderMessages(scrollBottom);
}}

function passesDateFilter(ts, mode) {{
  if (mode === "all") return true;
  const nowSec = Math.floor(Date.now() / 1000);
  const k = dayKey(ts);
  if (mode === "today") return k === dayKey(nowSec);
  if (mode === "yesterday") return k === dayKey(nowSec - 86400);
  if (mode === "7d") return ts >= nowSec - 7 * 86400;
  if (mode === "30d") return ts >= nowSec - 30 * 86400;
  return true;
}}

function toggleAccordion(btn) {{
  btn.closest(".accordion").classList.toggle("open");
}}

function renderMessages(scrollBottom = false) {{
  const box = document.getElementById("messages");
  const q = document.getElementById("msgSearchInput").value.trim().toLowerCase();
  const df = document.getElementById("dateFilterSelect").value;

  const filtered = rawMessages.filter(m => {{
    if (!passesDateFilter(m.message_date, df)) return false;
    if (q) {{
      const hitText = (m.text || "").toLowerCase().includes(q) || (m.sender_name || "").toLowerCase().includes(q);
      const hitEdits = (m.edits || []).some(e => (e.old_text || "").toLowerCase().includes(q));
      if (!hitText && !hitEdits) return false;
    }}
    return true;
  }});

  if (!filtered.length) {{
    box.innerHTML = '<div class="empty">По выбранным фильтрам сообщений нет.</div>';
    return;
  }}

  let prevDay = "";
  const chunks = [];
  filtered.forEach((m, idx) => {{
    const dk = dayKey(m.message_date);
    if (dk !== prevDay) {{
      prevDay = dk;
      chunks.push(`<div class="day-sep"><span class="glass">${{esc(dayLabel(m.message_date))}}</span></div>`);
    }}

    const side = m.is_outgoing ? "out" : "in";
    const statusCls = m.deleted ? "is-deleted" : (m.edit_count ? "is-edited" : "");
    const sender = m.is_outgoing ? "Вы" : (m.sender_name || "Собеседник");

    let mediaHtml = "";
    if (m.has_media && m.media_url) {{
      const viewUrl = esc(withToken(m.media_url));
      const dlUrl = esc(withToken(m.media_url, "download=1"));
      if (m.media_type === "photo" || m.media_type === "sticker") {{
        mediaHtml = `
          <div class="media-box">
            <img src="${{viewUrl}}" data-lightbox="${{viewUrl}}" alt="" />
            <div class="media-actions"><a class="dl-btn pressable" href="${{dlUrl}}" download>⬇ Скачать</a></div>
          </div>`;
      }} else if (m.media_type === "video" || m.media_type === "animation") {{
        mediaHtml = `
          <div class="media-box">
            <video controls preload="metadata" src="${{viewUrl}}"></video>
            <div class="media-actions"><a class="dl-btn pressable" href="${{dlUrl}}" download>⬇ Скачать</a></div>
          </div>`;
      }} else if (m.media_type === "video_note") {{
        mediaHtml = `
          <div class="media-box">
            <video class="circle" controls preload="metadata" src="${{viewUrl}}"></video>
            <div class="media-actions"><a class="dl-btn pressable" href="${{dlUrl}}" download>⬇ Скачать</a></div>
          </div>`;
      }} else if (m.media_type === "voice" || m.media_type === "audio") {{
        mediaHtml = `
          <div class="media-box">
            <audio controls preload="metadata" src="${{viewUrl}}"></audio>
            <div class="media-actions"><a class="dl-btn pressable" href="${{dlUrl}}" download>⬇ Скачать</a></div>
          </div>`;
      }} else {{
        mediaHtml = `
          <div class="media-box">
            <div class="media-actions"><a class="dl-btn pressable" href="${{dlUrl}}" download>📎 Скачать файл</a></div>
          </div>`;
      }}
    }}

    let editsHtml = "";
    if (m.edits && m.edits.length) {{
      const rows = m.edits.map((e, i) => `
        <div><b>Версия #${{i+1}} (${{fmtTime(e.edited_at)}}):</b> ${{esc(e.old_text || "[без текста]")}}</div>
      `).join("");
      editsHtml = `
        <div class="accordion">
          <button type="button" class="acc-btn" onclick="toggleAccordion(this)">
            <span>История правок: было → стало (${{m.edits.length}})</span>
            <span class="acc-chev">▶</span>
          </button>
          <div class="acc-body"><div class="acc-inner"><div class="acc-list">
            ${{rows}}
            <div style="color:#fde68a;"><b>Стало:</b> ${{esc(m.text || "[без текста]")}}</div>
          </div></div></div>
        </div>`;
    }}

    chunks.push(`
      <div class="msg-wrap ${{side}}" style="--i:${{idx}}">
        <div class="bubble ${{statusCls}}">
          <div class="msg-top">
            <span class="sender">${{esc(sender)}}</span>
            ${{m.deleted ? '<span class="tag tag-del">УДАЛЕНО</span>' : ""}}
            ${{m.edit_count ? '<span class="tag tag-ed">ИЗМЕНЕНО</span>' : ""}}
            ${{m.has_protected_content ? '<span class="tag tag-ttl">ОДНОРАЗОВОЕ</span>' : ""}}
          </div>
          ${{mediaHtml}}
          ${{m.text ? `<div class="msg-text">${{esc(m.text)}}</div>` : ""}}
          ${{editsHtml}}
          <div class="msg-time">${{fmtTime(m.message_date)}}</div>
        </div>
      </div>
    `);
  }});

  box.innerHTML = chunks.join("");
  if (scrollBottom) box.scrollTop = box.scrollHeight;
}}

async function loadMediaFeed() {{
  const grid = document.getElementById("mediaGrid");
  const params = scopeParams();
  const res = await fetch("/api/media-feed?" + params.toString(), {{ headers: authHeaders() }});
  if (res.status === 401) {{ location.href = "/"; return; }}
  const data = await res.json();
  const items = data.items || [];
  if (!items.length) {{
    grid.innerHTML = '<div class="empty" style="grid-column:1/-1;">Сохранённых медиафайлов пока нет.</div>';
    return;
  }}
  grid.innerHTML = items.map((item, idx) => {{
    const viewUrl = esc(withToken(item.media_url));
    const dlUrl = esc(withToken(item.media_url, "download=1"));
    let preview = `<div class="media-thumb" style="display:grid;place-items:center;font-size:26px;">📎</div>`;
    if (item.media_type === "photo" || item.media_type === "sticker") {{
      preview = `<img class="media-thumb" src="${{viewUrl}}" data-lightbox="${{viewUrl}}" alt="" />`;
    }} else if (item.media_type === "video" || item.media_type === "video_note" || item.media_type === "animation") {{
      preview = `<video class="media-thumb" muted preload="metadata" src="${{viewUrl}}"></video>`;
    }} else if (item.media_type === "voice" || item.media_type === "audio") {{
      preview = `<div class="media-thumb" style="display:flex;flex-direction:column;justify-content:center;padding:8px;gap:6px;"><span style="font-size:20px;text-align:center;">🎙</span><audio controls preload="metadata" src="${{viewUrl}}" style="width:100%;"></audio></div>`;
    }}
    return `
      <div class="media-tile glass" style="--i:${{idx}}">
        ${{preview}}
        <div style="font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${{esc(item.chat_title)}}</div>
        <div style="font-size:10px;color:var(--muted);">${{fmtShort(item.message_date)}} ${{item.has_protected_content ? "· 🔥" : ""}} ${{item.deleted ? "· 🗑" : ""}}</div>
        <div style="display:flex;gap:5px;">
          <button class="dl-btn pressable" style="flex:1;justify-content:center;" data-select-conn="${{esc(item.connection_id)}}" data-select-chat="${{item.chat_id}}">💬 Чат</button>
          <a class="dl-btn pressable" href="${{dlUrl}}" download>⬇</a>
        </div>
      </div>
    `;
  }}).join("");
}}

function fmtBytes(n) {{
  const gb = 1024 * 1024 * 1024;
  const mb = 1024 * 1024;
  if (n >= gb) return (n / gb).toFixed(2) + " ГБ";
  if (n >= mb) return (n / mb).toFixed(1) + " МБ";
  return Math.max(0, Math.round(n / 1024)) + " КБ";
}}

async function cleanupNormalStorage() {{
  const res = await fetch("/api/storage/cleanup", {{ method: "POST", headers: authHeaders() }});
  if (res.status === 401) {{ location.href = "/"; return; }}
  const data = await res.json();
  if (data.ok) {{
    storageData = data.storage || storageData;
    renderSummary();
    showToast(`Освобождено ${{fmtBytes(data.freed_bytes || 0)}}`);
    lastChatsHash = "";
    loadChats(true);
  }}
}}

function renderSummary() {{
  const stBox = document.getElementById("storageCardBody");
  if (stBox && storageData) {{
    const used = fmtBytes(storageData.used_bytes || 0);
    const norm = fmtBytes(storageData.normal_bytes || 0);
    const imp = fmtBytes(storageData.important_bytes || 0);
    const head = storageData.is_unlimited
      ? `<div style="display:flex;justify-content:space-between;color:#fff;font-weight:600;"><span>Занято: ${{used}}</span><span>Админ (безлимит)</span></div>`
      : `<div style="display:flex;justify-content:space-between;color:#fff;font-weight:600;"><span>Занято: ${{used}}</span><span>Лимит: ${{fmtBytes(storageData.quota_bytes || 0)}} (${{storageData.percent || 0}}%)</span></div>`;
    const bar = storageData.is_unlimited
      ? ""
      : `<div style="height:8px;border-radius:999px;background:rgba(255,255,255,0.08);overflow:hidden;"><div style="height:100%;width:${{Math.min(100, storageData.percent || 0)}}%;background:linear-gradient(90deg,#9ca3af,#f3f4f6);border-radius:999px;transition:width .4s ease;"></div></div>`;
    let retLine = "";
    if (storageData.is_retention_unlimited) {{
      retLine = `<div style="font-size:11px;color:#d1d5db;">⏳ Срок хранения: <b>♾️ Анлим (Админ)</b></div>`;
    }} else if (storageData.retention_active && storageData.retention_until) {{
      const dtStr = new Date(storageData.retention_until * 1000).toLocaleDateString("ru-RU");
      retLine = `<div style="font-size:11px;color:#fde68a;">⏳ Защита от удаления до <b>${{dtStr}}</b> (макс. ${{storageData.retention_max_months || 2}} мес.)</div>`;
    }} else {{
      retLine = `<div style="font-size:11px;color:var(--muted);">⏳ Автоочистка сообщений и фото: <b>через ${{storageData.retention_days || 45}} дн.</b> (продлить на +1 мес за ${{storageData.retention_month_stars || 30}} ⭐️ в <code>/storage</code>)</div>`;
    }}
    const buyHint = storageData.is_unlimited
      ? ""
      : `<div style="font-size:11px;color:var(--muted);">Докупить <b>+1 ГБ за ${{storageData.pack_1gb_stars || 10}} ⭐️</b> можно командой <code>/storage</code> в чате бота.</div>`;
    const cleanBtn = (storageData.normal_bytes || 0) > 0
      ? `<button onclick="cleanupNormalStorage()" class="dl-btn pressable" style="justify-content:center;padding:8px 12px;">🧹 Очистить обычные медиа (${{norm}})</button>`
      : "";
    stBox.innerHTML = `
      ${{head}}
      ${{bar}}
      <div style="display:flex;justify-content:space-between;font-size:11px;">
        <span>Обычные медиа: <b style="color:#e5e7eb;">${{norm}}</b></span>
        <span>Удалённые/TTL: <b style="color:#fca5a5;">${{imp}}</b></span>
      </div>
      ${{retLine}}
      ${{cleanBtn}}
      ${{buyHint}}
    `;
  }}

  const g = document.getElementById("summaryGrid");
  const topBox = document.getElementById("summaryTopChats");
  g.innerHTML = `
    <div class="sum-kpi"><strong>${{(summaryData.chats_count || 0).toLocaleString("ru-RU")}}</strong><span>Диалогов в архиве</span></div>
    <div class="sum-kpi"><strong>${{(summaryData.total_messages || 0).toLocaleString("ru-RU")}}</strong><span>Всего сообщений</span></div>
    <div class="sum-kpi"><strong style="color:#fca5a5;">${{(summaryData.deleted_count || 0).toLocaleString("ru-RU")}}</strong><span>Удалено собеседниками</span></div>
    <div class="sum-kpi"><strong style="color:#fde68a;">${{(summaryData.edited_count || 0).toLocaleString("ru-RU")}}</strong><span>Изменено</span></div>
    <div class="sum-kpi"><strong style="color:#e9d5ff;">${{(summaryData.ttl_count || 0).toLocaleString("ru-RU")}}</strong><span>Одноразовых (TTL)</span></div>
    <div class="sum-kpi"><strong>${{(summaryData.media_count || 0).toLocaleString("ru-RU")}}</strong><span>Медиафайлов</span></div>
  `;
  const ranked = [...allChats]
    .sort((a, b) => (b.deleted_count + b.edited_count + (b.ttl_count || 0)) - (a.deleted_count + a.edited_count + (a.ttl_count || 0)))
    .slice(0, 6);
  topBox.innerHTML = ranked.length ? ranked.map(c => `
    <div class="glass pressable" style="border-radius:14px;padding:9px 11px;display:flex;justify-content:space-between;align-items:center;gap:8px;"
         data-select-conn="${{esc(c.connection_id)}}" data-select-chat="${{c.chat_id}}">
      <span style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${{esc(c.chat_title)}}</span>
      <span style="font-size:11px;color:var(--muted);flex-shrink:0;">🗑 ${{c.deleted_count}} · ✏️ ${{c.edited_count}} · 🔥 ${{c.ttl_count || 0}}</span>
    </div>
  `).join("") : '<div style="font-size:12px;color:var(--muted);">Данных пока нет</div>';
}}

async function openInBrowser() {{
  let targetUrl = location.origin + "/";
  try {{
    const res = await fetch("/api/browser-link", {{ method: "POST", headers: authHeaders() }});
    if (res.ok) {{
      const d = await res.json();
      if (d.url) targetUrl = location.origin + d.url;
    }}
  }} catch (_e) {{}}
  if (tg && tg.openLink) {{
    tg.openLink(targetUrl);
  }} else {{
    window.open(targetUrl, "_blank", "noopener");
  }}
}}

function switchBottomTab(tab, index, autoNavigate = true) {{
  currentBottomTab = tab;
  document.getElementById("tabSlider").style.transform = `translateX(${{index * 100}}%)`;
  document.querySelectorAll(".bottom-tab").forEach(el => el.classList.toggle("active", el.id === `tab-${{tab}}`));
  document.querySelectorAll(".desktop-tab").forEach(el => el.classList.toggle("active", el.dataset.dtab === tab));

  const mediaView = document.getElementById("mediaTabView");
  const sumView = document.getElementById("summaryTabView");
  mediaView.classList.toggle("pane-hidden", tab !== "media");
  sumView.classList.toggle("pane-hidden", tab !== "summary");

  if (tab === "chats") {{
    setChatFilter("all");
    if (autoNavigate && !isDesktop() && activeChat) goBackToList();
  }} else if (tab === "deleted") {{
    setChatFilter("deleted");
    if (autoNavigate && !isDesktop() && activeChat) goBackToList();
    showToast("Чаты с удалёнными сообщениями");
  }} else if (tab === "media") {{
    loadMediaFeed();
  }} else if (tab === "summary") {{
    renderSummary();
  }}
  syncBackButton();
}}

function setChatFilter(cf) {{
  chatFilter = cf;
  document.querySelectorAll(".cf-btn").forEach(b => b.classList.toggle("glass-lens", b.dataset.cf === cf));
  renderChats();
}}

async function exportChat(fmt) {{
  if (!activeChat) return;
  const exportUrl = withToken(`/api/chats/${{encodeURIComponent(activeChat.connection_id)}}/${{activeChat.chat_id}}/export?format=${{fmt}}`);
  showToast(`Подготовка экспорта (${{fmt.toUpperCase()}})...`);
  try {{
    const res = await fetch(exportUrl, {{ headers: authHeaders() }});
    if (!res.ok) {{ showToast("Ошибка экспорта"); return; }}
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = `diath_chat_${{activeChat.chat_id}}.${{fmt}}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
    showToast(`Экспорт .${{fmt}} готов`);
  }} catch (e) {{
    if (tg && tg.openLink) tg.openLink(location.origin + exportUrl);
    else showToast("Ошибка скачивания");
  }}
}}

function openLightbox(src) {{
  document.getElementById("lightboxImg").src = src;
  document.getElementById("lightbox").style.display = "grid";
}}

document.querySelectorAll(".cf-btn").forEach(btn => {{
  btn.onclick = () => setChatFilter(btn.dataset.cf);
}});
document.querySelectorAll(".mf-btn").forEach(btn => {{
  btn.onclick = () => {{
    msgFilter = btn.dataset.mf;
    document.querySelectorAll(".mf-btn").forEach(b => b.classList.toggle("glass-lens", b === btn));
    lastMsgsHash = "";
    loadMessages(true);
  }};
}});

let _searchDebounce = null;
document.getElementById("searchInput").addEventListener("input", () => {{
  clearTimeout(_searchDebounce);
  _searchDebounce = setTimeout(() => {{ lastChatsHash = ""; loadChats(true); }}, 260);
}});
document.addEventListener("click", (e) => {{
  const lbTarget = e.target.closest("[data-lightbox]");
  if (lbTarget) {{
    openLightbox(lbTarget.dataset.lightbox);
    return;
  }}
  const chatTarget = e.target.closest("[data-select-conn][data-select-chat]");
  if (chatTarget) {{
    selectChat(chatTarget.dataset.selectConn, Number(chatTarget.dataset.selectChat));
  }}
}});
document.getElementById("msgSearchInput").addEventListener("input", () => renderMessages(false));
document.getElementById("dateFilterSelect").addEventListener("change", () => renderMessages(false));

if (IS_ADMIN) {{
  const sEl = document.getElementById("scopeSelect");
  const oEl = document.getElementById("ownerSelect");
  if (sEl) sEl.addEventListener("change", () => {{ lastChatsHash = ""; loadChats(true); if (currentBottomTab === "media") loadMediaFeed(); }});
  if (oEl) oEl.addEventListener("change", () => {{ lastChatsHash = ""; loadChats(true); if (currentBottomTab === "media") loadMediaFeed(); }});
}}

document.getElementById("liveBtn").onclick = () => {{
  liveEnabled = !liveEnabled;
  document.getElementById("liveBtn").classList.toggle("off", !liveEnabled);
  showToast(liveEnabled ? "Live-обновление включено" : "Live-обновление на паузе");
}};

window.addEventListener("resize", () => {{ syncBackButton(); renderChats(); }});
window.addEventListener("keydown", (e) => {{
  if (e.key === "Escape") {{
    const lb = document.getElementById("lightbox");
    if (lb && lb.style.display === "grid") lb.style.display = "none";
  }}
}});
loadChats(true);
setInterval(() => {{
  if (!liveEnabled) return;
  loadChats(false);
  if (activeChat) loadMessages(false);
}}, 5000);
</script>
</body>
</html>"""


async def start_web_server(config: Config, db: Database) -> web.AppRunner:
    """Start the aiohttp web panel server cleanly as an async background runner."""
    app = build_web_app(config, db)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host=config.web_host, port=config.web_port)
    await site.start()
    logger.info("Web panel listening on http://%s:%s", config.web_host, config.web_port)
    return runner

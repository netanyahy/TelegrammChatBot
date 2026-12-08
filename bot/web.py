"""DiaTh Web Panel & Telegram Mini App backend (aiohttp.web)."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import io
import html
import json
import logging
import mimetypes
import re
import stat
import time
from collections import defaultdict, deque
from pathlib import Path
import urllib.parse as urlparse
from typing import Any

from aiohttp import web

from .config import Config
from .db import Database
from .media import sanitize_media_ext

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
                tail_offset = max(0, size - 524288)
                fh.seek(tail_offset, 0)
                content = fh.read().decode("utf-8", errors="ignore")
                matches = [
                    m for m in TRYCLOUDFLARE_RE.findall(content) if m != "https://api.trycloudflare.com"
                ]
                if not matches and tail_offset > 0:
                    fh.seek(0, 0)
                    head_content = fh.read(32768).decode("utf-8", errors="ignore")
                    matches = [
                        m
                        for m in TRYCLOUDFLARE_RE.findall(head_content)
                        if m != "https://api.trycloudflare.com"
                    ]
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
  body {{ margin:0; padding:24px; background:#0b0c0e; color:#eceff4; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
  .wrap {{ max-width:760px; margin:0 auto; }}
  h1 {{ font-size:20px; margin:0 0 6px; font-weight:600; }}
  .sub {{ color:#8b93a1; font-size:13px; margin-bottom:20px; }}
  .msg {{ background:#14171c; border:1px solid #252931; border-radius:8px; padding:12px 14px; margin-bottom:10px; }}
  .msg.out {{ background:#1a1e25; border-color:#2b313c; }}
  .msg.del {{ border-left:3px solid #d9534f; background:#1b1213; }}
  .msg.ed {{ border-left:3px solid #d29922; }}
  .top {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:12px; color:#c8ced8; margin-bottom:6px; }}
  .top span:last-child {{ margin-left:auto; color:#8b93a1; font-size:11px; }}
  .txt {{ white-space:pre-wrap; line-height:1.45; font-size:14px; }}
  .edits {{ margin-top:8px; padding:8px 10px; border-radius:6px; background:#0f1115; border:1px solid #252931; font-size:12px; color:#c8ced8; }}
  .b {{ font-size:10px; padding:2px 6px; border-radius:4px; font-weight:600; letter-spacing:.02em; }}
  .b-del {{ background:#281517; color:#e07a75; border:1px solid #452326; }}
  .b-ed {{ background:#261f12; color:#dfb356; border:1px solid #42351b; }}
  .b-ttl {{ background:#132620; color:#6bc4a6; border:1px solid #21453a; }}
  .b-med {{ background:#1f232a; color:#c8ced8; border:1px solid #2f3540; }}
</style></head><body><div class="wrap">
<h1>{safe_brand} · {safe_title}</h1>
<div class="sub">Экспортировано сообщений: {len(messages)}</div>
{"".join(rows)}
</div></body></html>"""


def build_web_app(config: Config, db: Database, bot: Any = None) -> web.Application:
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
        return web.json_response(
            {
                "viewer_id": uid,
                "is_admin": is_admin,
                "summary": _build_summary(chats),
                "storage": {"mode": "cloud", "unlimited": True},
                "chats": chats,
                "owners": owners,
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

    async def api_events_feed(request: web.Request) -> web.Response:
        auth = await _get_authenticated_user(request, db, config)
        if auth is None:
            return web.json_response({"error": "unauthorized"}, status=401)
        uid, is_admin, _, _ = auth

        scope = request.query.get("scope", "mine")
        owner_raw = request.query.get("owner_id", "")
        include_all = is_admin and scope == "all"
        owner_filter = _parse_int(owner_raw) if (include_all and owner_raw.strip()) else None
        kind = request.query.get("kind", "deleted").strip().lower()
        if kind not in ("deleted", "edited", "ttl", "all"):
            kind = "deleted"
        search = request.query.get("q", "")

        items = await db.web_list_events(
            viewer_user_id=uid,
            include_all_owners=include_all,
            owner_filter=owner_filter,
            kind=kind,
            search=search,
            limit=150,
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

        rec = await db.web_get_media_record(
            connection_id=conn_id,
            chat_id=chat_id,
            message_id=message_id,
            viewer_user_id=uid,
            is_admin=is_admin,
        )
        if rec is None:
            raise web.HTTPNotFound()

        base_headers = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        }

        if rec.local_path:
            path = Path(rec.local_path).resolve()
            media_root = config.media_dir.resolve()
            try:
                path.relative_to(media_root)
            except ValueError:
                raise web.HTTPForbidden()
            if path.is_file():
                ctype, _ = mimetypes.guess_type(str(path))
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", path.name) or "file.bin"
                force_dl = request.query.get("download") == "1" or ctype not in SAFE_INLINE_MIMES
                headers = dict(base_headers)
                if force_dl:
                    headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
                    headers["Content-Type"] = "application/octet-stream"
                return web.FileResponse(path=path, headers=headers)

        if not rec.file_id or bot is None:
            raise web.HTTPNotFound()

        try:
            tg_file = await bot.get_file(rec.file_id)
            if not tg_file.file_path:
                raise web.HTTPNotFound()
            if tg_file.file_size and tg_file.file_size > config.max_media_bytes:
                raise web.HTTPRequestEntityTooLarge()
            buf = io.BytesIO()
            await bot.download_file(tg_file.file_path, destination=buf)
            data_bytes = buf.getvalue()
        except web.HTTPException:
            raise
        except Exception as exc:
            logger.warning("Failed streaming cloud media %s: %s", rec.message_id, exc)
            raise web.HTTPBadGateway()

        default_exts = {
            "photo": ".jpg",
            "video": ".mp4",
            "video_note": ".mp4",
            "voice": ".ogg",
            "audio": ".mp3",
            "animation": ".mp4",
            "sticker": ".webp",
        }
        raw_ext = Path(tg_file.file_path).suffix or default_exts.get(rec.media_type, ".bin")
        safe_ext = sanitize_media_ext(raw_ext, default_exts.get(rec.media_type, ".bin"))
        ctype, _ = mimetypes.guess_type(f"media{safe_ext}")
        safe_name = f"diath_{rec.chat_id}_{rec.message_id}{safe_ext}"
        force_dl = request.query.get("download") == "1" or ctype not in SAFE_INLINE_MIMES
        headers = dict(base_headers)
        if force_dl:
            headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
            headers["Content-Type"] = "application/octet-stream"
        return web.Response(
            body=data_bytes,
            content_type=(headers.get("Content-Type") or ctype or "application/octet-stream"),
            headers=headers,
        )

    app.router.add_get("/", handle_index)
    app.router.add_get("/auth", handle_auth)
    app.router.add_get("/logout", handle_logout)
    app.router.add_post("/api/webapp-auth", api_webapp_auth)
    app.router.add_post("/api/browser-link", api_browser_link)
    app.router.add_get("/api/chats", api_chats)
    app.router.add_get("/api/media-feed", api_media_feed)
    app.router.add_get("/api/events-feed", api_events_feed)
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
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; display:grid; place-items:center; padding:16px;
    background:#0b0c0e; color:#eceff4;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  }}
  .card {{
    max-width:410px; width:100%; border-radius:10px; padding:24px;
    background:#121417; border:1px solid #252931;
  }}
  .badge {{
    display:inline-block; font-size:11px; font-weight:600; letter-spacing:.06em;
    color:#8b93a1; background:#181b20; border:1px solid #2b303a;
    padding:3px 9px; border-radius:4px; margin-bottom:14px;
  }}
  h1 {{ margin:0 0 8px; font-size:19px; font-weight:600; color:#eceff4; }}
  p {{ margin:0; line-height:1.55; color:#8b93a1; font-size:14px; }}
  .err {{
    background:#201415; border:1px solid #3e2022;
    color:#e07a75; padding:10px 12px; border-radius:6px; margin-bottom:14px; font-size:13px;
  }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">{safe_brand.upper()} · ARCHIVE</div>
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
    if (tg.setHeaderColor) tg.setHeaderColor("#121417");
    if (tg.setBackgroundColor) tg.setBackgroundColor("#0b0c0e");
  }} catch (_e) {{}}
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
      document.getElementById("msg").innerHTML = "Активируйте доступ к {safe_brand} за <b>{price_stars} Telegram Stars</b> в чате бота (/start) или попросите администратора добавить вас.";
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


_APP_CSS = r"""
  :root {
    --bg: #0b0c0e;
    --surface: #121417;
    --elevated: #181b20;
    --hover: #1f232a;
    --active: #252a33;
    --border: #252931;
    --border-strong: #343a45;
    --text: #eceff4;
    --muted: #8b93a1;
    --dim: #5f6775;
    --del-bg: #1d1213;
    --del-bd: #3f2224;
    --del-fg: #e07a75;
    --del-bar: #d9534f;
    --ed-bg: #1f1a10;
    --ed-bd: #3d311a;
    --ed-fg: #dfb356;
    --ed-bar: #d29922;
    --ttl-bg: #11221c;
    --ttl-bd: #21453a;
    --ttl-fg: #6bc4a6;
    --ttl-bar: #3fb984;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body {
    margin: 0; padding: 0; height: 100%;
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  body {
    height: 100dvh; display: flex; flex-direction: column; overflow: hidden;
  }
  button, select, input {
    font: inherit; color: var(--text); outline: none;
  }
  button {
    cursor: pointer; border: 1px solid var(--border); background: var(--elevated);
    transition: background-color 0.14s ease, border-color 0.14s ease, color 0.14s ease;
  }
  button:hover { background: var(--hover); border-color: var(--border-strong); }
  button:active { opacity: 0.88; }

  /* Header */
  header {
    background: var(--surface); border-bottom: 1px solid var(--border);
    flex-shrink: 0; z-index: 10;
  }
  .hdr-inner {
    max-width: 1440px; width: 100%; margin: 0 auto;
    padding: 8px 16px; min-height: 52px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .logo {
    width: 32px; height: 32px; border-radius: 7px; flex-shrink: 0;
    display: grid; place-items: center; font-size: 12px; font-weight: 700;
    background: var(--elevated); border: 1px solid var(--border-strong); color: var(--text);
    letter-spacing: 0.03em;
  }
  .brand-title {
    font-size: 14px; font-weight: 600; color: var(--text);
    display: flex; align-items: center; gap: 8px; white-space: nowrap;
  }
  .brand-sub { font-size: 11px; color: var(--dim); font-variant-numeric: tabular-nums; }
  .live-badge {
    display: inline-flex; align-items: center; gap: 5px;
    font-size: 11px; font-weight: 500; padding: 2px 8px; border-radius: 5px;
    background: var(--elevated); border: 1px solid var(--border); color: var(--muted);
  }
  .live-dot { width: 6px; height: 6px; border-radius: 50%; background: #47b881; }
  .live-badge.off .live-dot { background: var(--dim); }
  .live-badge.off { color: var(--dim); }

  .desktop-tabs { display: none; }
  .hdr-right { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .btn-flat {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 6px 10px; border-radius: 6px; font-size: 12px; font-weight: 500;
    background: var(--elevated); border: 1px solid var(--border); color: var(--text);
    text-decoration: none; white-space: nowrap;
  }
  .btn-flat:hover { background: var(--hover); border-color: var(--border-strong); }
  .btn-flat.active {
    background: var(--text); color: var(--bg); border-color: var(--text); font-weight: 600;
  }
  .btn-danger-soft {
    background: var(--del-bg); border-color: var(--del-bd); color: var(--del-fg);
  }
  .btn-danger-soft:hover {
    background: #291719; border-color: #542c2f;
  }
  .btn-danger-soft.active {
    background: var(--del-bar); border-color: var(--del-bar); color: #ffffff;
  }

  /* KPI Summary Bar */
  .kpi-wrap {
    background: var(--surface); border-bottom: 1px solid var(--border); flex-shrink: 0;
  }
  .kpi-bar {
    max-width: 1440px; width: 100%; margin: 0 auto;
    padding: 6px 16px; display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px;
  }
  .kpi-cell {
    display: flex; align-items: center; justify-content: space-between; gap: 6px;
    padding: 6px 10px; border-radius: 6px;
    background: var(--bg); border: 1px solid var(--border);
    text-align: left;
  }
  .kpi-cell:hover { background: var(--elevated); border-color: var(--border-strong); }
  .kpi-lbl { font-size: 11px; color: var(--muted); white-space: nowrap; }
  .kpi-val { font-size: 14px; font-weight: 600; font-variant-numeric: tabular-nums; color: var(--text); }
  .kpi-val.del { color: var(--del-fg); }
  .kpi-val.ed { color: var(--ed-fg); }
  .kpi-val.ttl { color: var(--ttl-fg); }

  /* Workspace */
  .workspace {
    flex: 1; min-height: 0; width: 100%; max-width: 1440px; margin: 0 auto;
    position: relative; display: flex; overflow: hidden; background: var(--bg);
  }
  .pane {
    display: flex; flex-direction: column; min-height: 0; width: 100%; background: var(--bg);
  }
  .sidebar-pane { background: var(--surface); }
  .pane-hidden { display: none !important; }

  .desktop-tabs .nav-badge {
    font-size: 10px; font-weight: 600; padding: 1px 5px; border-radius: 4px;
    background: var(--del-bg); color: var(--del-fg); border: 1px solid var(--del-bd);
    font-variant-numeric: tabular-nums;
  }
  .desktop-tab.active .nav-badge {
    background: var(--bg); color: var(--text); border-color: var(--bg);
  }

  @media (min-width: 860px) {
    .hdr-inner { padding: 8px 20px; }
    .kpi-bar { padding: 6px 20px; gap: 8px; }
    .workspace { border-left: 1px solid var(--border); border-right: 1px solid var(--border); }
    .sidebar-pane { width: 350px; flex-shrink: 0; border-right: 1px solid var(--border); }
    .main-pane { flex: 1; }
    .back-only-mobile { display: none !important; }
    .mobile-nav { display: none !important; }
    .desktop-tabs {
      display: flex; align-items: center; gap: 4px; padding: 3px; border-radius: 8px;
      background: var(--bg); border: 1px solid var(--border);
    }
    .desktop-tab {
      border: 1px solid transparent; background: transparent; color: var(--muted);
      padding: 5px 12px; border-radius: 6px; font-size: 12px; font-weight: 500;
      display: inline-flex; align-items: center; gap: 6px;
    }
    .desktop-tab:hover { color: var(--text); background: var(--elevated); border-color: transparent; }
    .desktop-tab.active {
      background: var(--text); color: var(--bg); border-color: var(--text); font-weight: 600;
    }
    .overlay-pane {
      position: absolute; inset: 0; z-index: 15; background: var(--bg);
    }
    .msg-wrap { max-width: 72% !important; }
    .media-grid { grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)) !important; padding: 16px 20px !important; }
    .summary-scroll { max-width: 960px; width: 100%; margin: 0 auto; padding: 16px 20px !important; }
  }

  @media (max-width: 859px) {
    .hdr-inner { padding: 7px 12px; }
    .kpi-bar { padding: 6px 12px; grid-template-columns: repeat(4, 1fr); gap: 4px; }
    .kpi-cell { flex-direction: column; align-items: flex-start; gap: 1px; padding: 5px 7px; }
    .kpi-val { font-size: 13px; }
    .kpi-lbl { font-size: 10px; }
    .pane-mobile-hide { display: none !important; }
  }

  /* Controls & Inputs */
  .controls-pad {
    padding: 10px 12px; border-bottom: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 8px; flex-shrink: 0; background: var(--surface);
  }
  .search-box {
    background: var(--bg); border: 1px solid var(--border); border-radius: 7px;
    padding: 6px 10px; display: flex; align-items: center; gap: 7px;
  }
  .search-box:focus-within { border-color: var(--border-strong); }
  .search-box svg { color: var(--dim); flex-shrink: 0; }
  .search-box input {
    background: transparent; border: none; width: 100%; font-size: 13px; color: var(--text); min-width: 0;
  }
  .search-box input::placeholder { color: var(--dim); }
  .clear-btn {
    border: none; background: transparent; color: var(--dim); padding: 0 3px; font-size: 14px; line-height: 1;
  }
  .clear-btn:hover { background: transparent; color: var(--text); border-color: transparent; }

  select {
    background: var(--elevated); border: 1px solid var(--border); border-radius: 7px;
    padding: 6px 9px; font-size: 12px; color: var(--text);
  }
  select:hover { border-color: var(--border-strong); }

  .chips-row { display: flex; gap: 5px; overflow-x: auto; scrollbar-width: none; }
  .chips-row::-webkit-scrollbar { display: none; }
  .chip {
    border-radius: 6px; padding: 4px 10px; font-size: 11.5px; font-weight: 500;
    color: var(--muted); background: var(--elevated); border: 1px solid var(--border);
    white-space: nowrap; flex-shrink: 0;
  }
  .chip:hover { color: var(--text); background: var(--hover); }
  .chip.active {
    background: var(--text); color: var(--bg); border-color: var(--text); font-weight: 600;
  }

  /* Scroll Areas */
  .scroll-area {
    flex: 1; min-height: 0; overflow-y: auto; padding: 10px 12px 18px;
    display: flex; flex-direction: column; gap: 7px;
  }
  .scroll-area > * { flex-shrink: 0; }
  .scroll-area::-webkit-scrollbar { width: 6px; }
  .scroll-area::-webkit-scrollbar-thumb { background: #2a2f39; border-radius: 3px; }
  .scroll-area::-webkit-scrollbar-thumb:hover { background: #3b4250; }

  /* Sidebar Chat Row */
  .chat-card {
    border-radius: 8px; padding: 9px 11px; display: flex; align-items: center; gap: 10px;
    background: var(--elevated); border: 1px solid var(--border); cursor: pointer;
    transition: background-color 0.14s ease, border-color 0.14s ease;
  }
  .chat-card:hover { background: var(--hover); border-color: var(--border-strong); }
  .chat-card.selected { background: var(--active); border-color: #4b5464; }
  .avatar {
    width: 38px; height: 38px; border-radius: 8px;
    background: var(--surface); border: 1px solid var(--border-strong);
    display: grid; place-items: center; font-size: 12px; font-weight: 700;
    color: var(--text); flex-shrink: 0;
  }
  .chat-meta { flex: 1; min-width: 0; }
  .chat-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
  .chat-name {
    font-size: 13.5px; font-weight: 600; color: var(--text);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .chat-time { font-size: 11px; color: var(--dim); flex-shrink: 0; font-variant-numeric: tabular-nums; }
  .chat-prev {
    font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden;
    text-overflow: ellipsis; margin-top: 2px;
  }
  .badges { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 5px; }
  .tag {
    font-size: 10px; font-weight: 600; padding: 1px 6px; border-radius: 4px;
    letter-spacing: 0.02em; font-variant-numeric: tabular-nums;
  }
  .tag-del { background: var(--del-bg); color: var(--del-fg); border: 1px solid var(--del-bd); }
  .tag-ed { background: var(--ed-bg); color: var(--ed-fg); border: 1px solid var(--ed-bd); }
  .tag-ttl { background: var(--ttl-bg); color: var(--ttl-fg); border: 1px solid var(--ttl-bd); }
  .tag-cnt { background: var(--surface); color: var(--muted); border: 1px solid var(--border); }

  /* Thread Header & Messages */
  .thread-hdr {
    padding: 10px 14px; border-bottom: 1px solid var(--border);
    background: var(--surface); display: flex; flex-direction: column; gap: 8px; flex-shrink: 0;
  }
  .thread-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .thread-left { display: flex; align-items: center; gap: 9px; min-width: 0; flex: 1; }
  .thread-title {
    font-size: 14.5px; font-weight: 600; color: var(--text);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .thread-sub {
    font-size: 11.5px; color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .thread-actions { display: flex; align-items: center; gap: 5px; flex-shrink: 0; }
  .thread-search-row { display: flex; gap: 6px; align-items: center; }
  .thread-search-row .search-box { flex: 1; padding: 5px 9px; }
  .thread-search-row .search-box input { font-size: 12.5px; }

  .day-sep { display: flex; justify-content: center; margin: 6px 0; }
  .day-sep span {
    font-size: 11px; font-weight: 500; color: var(--muted);
    background: var(--surface); border: 1px solid var(--border);
    padding: 3px 10px; border-radius: 5px;
  }

  .msg-wrap { display: flex; flex-direction: column; max-width: 88%; }
  .msg-wrap.in { align-self: flex-start; }
  .msg-wrap.out { align-self: flex-end; }
  .bubble {
    border-radius: 9px; padding: 9px 12px; word-break: break-word;
    background: var(--surface); border: 1px solid var(--border);
    transition: border-color 0.25s ease, outline-color 0.25s ease;
  }
  .msg-wrap.out .bubble { background: #161a20; border-color: #2c333f; }
  .bubble.is-ttl { border-left: 3px solid var(--ttl-bar); }
  .bubble.is-edited { border-left: 3px solid var(--ed-bar); }
  .bubble.is-deleted {
    border-left: 3px solid var(--del-bar); background: var(--del-bg); border-color: var(--del-bd);
  }
  .msg-focus .bubble {
    outline: 2px solid var(--text); outline-offset: 2px;
  }
  .msg-top { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 5px; font-size: 11.5px; }
  .sender { font-weight: 600; color: #d7dce4; }
  .copy-mini {
    margin-left: auto; border: 1px solid var(--border); background: var(--elevated);
    color: var(--muted); font-size: 10.5px; padding: 2px 7px; border-radius: 4px;
  }
  .copy-mini:hover { color: var(--text); background: var(--hover); }
  .msg-text { font-size: 13.5px; line-height: 1.48; white-space: pre-wrap; color: var(--text); }
  .msg-time {
    font-size: 10.5px; color: var(--dim); text-align: right; margin-top: 5px;
    font-variant-numeric: tabular-nums;
  }

  /* Accordion Edit History */
  .accordion {
    margin-top: 8px; border-radius: 6px; padding: 6px 9px;
    background: var(--bg); border: 1px solid var(--border); font-size: 12px;
  }
  .acc-btn {
    width: 100%; background: transparent; border: none; padding: 0;
    color: var(--ed-fg); font-size: 11.5px; font-weight: 600;
    display: flex; align-items: center; justify-content: space-between; text-align: left;
  }
  .acc-btn:hover { background: transparent; border-color: transparent; }
  .acc-chev { font-size: 10px; transition: transform 0.16s ease; }
  .accordion.open .acc-chev { transform: rotate(90deg); }
  .acc-body { display: none; }
  .accordion.open .acc-body { display: block; }
  .acc-list {
    margin-top: 7px; padding-top: 7px; border-top: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 4px; color: var(--muted); font-size: 12px;
  }
  .acc-list b { color: var(--text); font-weight: 600; }

  /* Media Elements */
  .media-box { margin: 4px 0; display: flex; flex-direction: column; gap: 6px; }
  .media-box img {
    max-width: 280px; max-height: 300px; border-radius: 7px;
    border: 1px solid var(--border); cursor: pointer; display: block;
  }
  .media-box video {
    max-width: 280px; max-height: 320px; border-radius: 7px;
    border: 1px solid var(--border); background: #000; display: block;
  }
  .media-box video.circle { width: 196px; height: 196px; border-radius: 50%; object-fit: cover; }
  .media-box audio { max-width: 260px; width: 100%; height: 34px; }
  .media-actions { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .dl-btn {
    display: inline-flex; align-items: center; gap: 5px; padding: 4px 9px; border-radius: 5px;
    font-size: 11px; font-weight: 500; color: var(--text); text-decoration: none;
    border: 1px solid var(--border); background: var(--elevated);
  }
  .dl-btn:hover { background: var(--hover); border-color: var(--border-strong); }

  /* Subbar & Cross-Chat Events Feed */
  .subbar {
    padding: 10px 14px; border-bottom: 1px solid var(--border); background: var(--surface);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    flex-shrink: 0;
  }
  .subbar-right { display: flex; align-items: center; gap: 6px; flex: 1; max-width: 380px; min-width: 200px; }
  .subbar-right .search-box { flex: 1; }
  .ev-scroll {
    flex: 1; min-height: 0; overflow-y: auto; padding: 12px 14px 20px;
  }
  .ev-scroll::-webkit-scrollbar { width: 6px; }
  .ev-scroll::-webkit-scrollbar-thumb { background: #2a2f39; border-radius: 3px; }
  .ev-list {
    max-width: 960px; width: 100%; margin: 0 auto; display: flex; flex-direction: column; gap: 9px;
  }
  .ev-card {
    border-radius: 8px; padding: 12px 14px; background: var(--surface);
    border: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px;
  }
  .ev-card.is-ttl { border-left: 3px solid var(--ttl-bar); }
  .ev-card.is-edited { border-left: 3px solid var(--ed-bar); }
  .ev-card.is-deleted { border-left: 3px solid var(--del-bar); background: var(--del-bg); border-color: var(--del-bd); }
  .ev-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .ev-who { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; min-width: 0; }
  .ev-chat { font-size: 13.5px; font-weight: 600; color: var(--text); }
  .ev-sender { font-size: 12px; color: var(--muted); }
  .ev-time { font-size: 11px; color: var(--dim); font-variant-numeric: tabular-nums; }
  .ev-diff {
    padding: 8px 10px; border-radius: 6px; background: var(--bg); border: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted);
  }
  .ev-foot { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  /* Media Grid */
  .media-grid {
    display: grid; grid-template-columns: repeat(auto-fill, minmax(155px, 1fr)); gap: 10px;
    padding: 12px 14px 20px; overflow-y: auto; flex: 1; min-height: 0; align-content: start;
  }
  .media-grid::-webkit-scrollbar { width: 6px; }
  .media-grid::-webkit-scrollbar-thumb { background: #2a2f39; border-radius: 3px; }
  .media-tile {
    border-radius: 8px; padding: 8px; background: var(--surface); border: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 6px;
  }
  .media-thumb {
    width: 100%; height: 124px; border-radius: 6px; object-fit: cover;
    background: var(--bg); border: 1px solid var(--border); cursor: pointer;
  }

  /* Summary & Admin */
  .summary-scroll {
    flex: 1; min-height: 0; overflow-y: auto; padding: 12px 14px 20px;
    display: flex; flex-direction: column; gap: 10px;
  }
  .sum-card {
    border-radius: 8px; padding: 14px; background: var(--surface); border: 1px solid var(--border);
  }
  .sum-card h3 { margin: 0 0 10px; font-size: 13.5px; font-weight: 600; color: var(--text); }
  .sum-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; }
  @media (min-width: 640px) { .sum-grid { grid-template-columns: repeat(3, 1fr); } }
  .sum-kpi {
    border-radius: 6px; padding: 10px 12px; background: var(--elevated); border: 1px solid var(--border);
  }
  .sum-kpi strong { display: block; font-size: 18px; color: var(--text); font-variant-numeric: tabular-nums; }
  .sum-kpi span { font-size: 11.5px; color: var(--muted); }
  .admin-panel {
    border-radius: 8px; padding: 12px 14px; background: var(--surface); border: 1px solid var(--border);
  }
  .admin-label { font-size: 12px; font-weight: 600; color: var(--text); margin-bottom: 8px; }
  .admin-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .top-chat-row {
    border-radius: 6px; padding: 9px 11px; background: var(--elevated); border: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center; gap: 8px; cursor: pointer;
  }
  .top-chat-row:hover { background: var(--hover); border-color: var(--border-strong); }

  /* Mobile Docked Navigation Bar */
  .mobile-nav {
    display: flex; align-items: stretch; gap: 4px; flex-shrink: 0;
    background: var(--surface); border-top: 1px solid var(--border);
    padding: 5px 8px max(6px, env(safe-area-inset-bottom)); z-index: 20;
  }
  .m-tab {
    flex: 1; border: 1px solid transparent; background: transparent; color: var(--muted);
    border-radius: 7px; padding: 6px 4px;
    display: flex; flex-direction: column; align-items: center; gap: 3px;
    font-size: 10.5px; font-weight: 500; position: relative;
  }
  .m-tab:hover { background: var(--elevated); border-color: transparent; }
  .m-tab.active {
    background: var(--elevated); border-color: var(--border-strong); color: var(--text); font-weight: 600;
  }
  .m-badge {
    position: absolute; top: 3px; right: 14%;
    font-size: 9px; font-weight: 700; padding: 0 4px; border-radius: 4px;
    background: var(--del-bg); color: var(--del-fg); border: 1px solid var(--del-bd);
    font-variant-numeric: tabular-nums;
  }

  /* Empty States, Lightbox & Toast */
  .empty {
    margin: auto; text-align: center; color: var(--muted);
    padding: 36px 18px; font-size: 13px; line-height: 1.55; max-width: 360px;
  }
  .empty-actions { margin-top: 12px; display: flex; justify-content: center; gap: 8px; flex-wrap: wrap; }
  .lightbox {
    position: fixed; inset: 0; background: rgba(8, 9, 11, 0.94);
    display: none; flex-direction: column; align-items: center; justify-content: center;
    z-index: 99; padding: 16px; gap: 12px;
  }
  .lightbox-top {
    width: 100%; max-width: 960px; display: flex; justify-content: flex-end; gap: 8px;
  }
  .lightbox img {
    max-width: 94vw; max-height: calc(100vh - 96px); border-radius: 6px;
    border: 1px solid var(--border);
  }
  #toast {
    position: fixed; bottom: 64px; left: 50%; transform: translateX(-50%);
    z-index: 80; padding: 7px 14px; border-radius: 6px;
    background: var(--elevated); border: 1px solid var(--border-strong);
    color: var(--text); font-size: 12px; font-weight: 500; white-space: nowrap;
    transition: opacity 0.16s ease;
  }
  #toast.hide { opacity: 0; pointer-events: none; }
  #toast.show { opacity: 1; }
"""


_APP_JS = r"""
const VIEWER_ID = Number(BOOT.viewerId || 0);
const IS_ADMIN = Boolean(BOOT.isAdmin);
const SESSION_TOKEN = String(BOOT.sessionToken || "");
const LOCAL_DB_NAME = `diath_archive_v1_${VIEWER_ID}`;
const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;

if (tg) {
  tg.ready();
  tg.expand();
  try {
    if (tg.setHeaderColor) tg.setHeaderColor("#121417");
    if (tg.setBackgroundColor) tg.setBackgroundColor("#0b0c0e");
  } catch (_e) {}
  const pcBtn = document.getElementById("openPcBtn");
  if (pcBtn && SESSION_TOKEN) pcBtn.style.display = "inline-flex";
  if (tg.BackButton) {
    tg.BackButton.onClick(() => {
      if (currentTab !== "chats") {
        switchTab("chats");
      } else if (activeChat) {
        goBackToList();
      }
    });
  }
}
if (location.search.includes("t=")) {
  history.replaceState({}, "", "/");
}

let allChats = [];
let summaryData = { chats_count: 0, total_messages: 0, deleted_count: 0, edited_count: 0, ttl_count: 0, media_count: 0 };
let rawMessages = [];
let eventsItems = [];
let mediaItems = [];
let copyStore = new Map();

let chatFilter = "all";
let msgFilter = "all";
let eventsKind = "deleted";
let mediaKind = "all";
let mediaOnlySpecial = false;

let activeChat = null;
let pendingFocusMsgId = null;
let currentTab = "chats";
let liveEnabled = true;

let lastChatsHash = "";
let lastMsgsHash = "";
let lastEventsHash = "";
let lastMediaHash = "";
let _bgSyncRunning = false;

/* --- On-Device IndexedDB Local Archive --- */
const LocalDB = (() => {
  let dbPromise = null;

  function open() {
    if (!window.indexedDB) return Promise.resolve(null);
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve) => {
      try {
        const req = window.indexedDB.open(LOCAL_DB_NAME, 1);
        req.onupgradeneeded = (ev) => {
          const db = ev.target.result;
          if (!db.objectStoreNames.contains("chats")) {
            db.createObjectStore("chats", { keyPath: "key" });
          }
          if (!db.objectStoreNames.contains("messages")) {
            const ms = db.createObjectStore("messages", { keyPath: "key" });
            ms.createIndex("by_chat", "chat_key", { unique: false });
          }
          if (!db.objectStoreNames.contains("events")) {
            db.createObjectStore("events", { keyPath: "key" });
          }
          if (!db.objectStoreNames.contains("media")) {
            db.createObjectStore("media", { keyPath: "key" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch (_e) {
        resolve(null);
      }
    });
    return dbPromise;
  }

  async function getAll(storeName) {
    const db = await open();
    if (!db) return [];
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(storeName, "readonly");
        const req = tx.objectStore(storeName).getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => resolve([]);
      } catch (_e) {
        resolve([]);
      }
    });
  }

  async function getMessagesByChat(chatKey) {
    const db = await open();
    if (!db) return [];
    return new Promise((resolve) => {
      try {
        const tx = db.transaction("messages", "readonly");
        const idx = tx.objectStore("messages").index("by_chat");
        const req = idx.getAll(window.IDBKeyRange.only(chatKey));
        req.onsuccess = () => {
          const arr = req.result || [];
          arr.sort((a, b) => (a.message_date - b.message_date) || (a.message_id - b.message_id));
          resolve(arr);
        };
        req.onerror = () => resolve([]);
      } catch (_e) {
        resolve([]);
      }
    });
  }

  function mergeMsg(oldRec, newRec) {
    if (!oldRec) return newRec;
    const oldEdits = Array.isArray(oldRec.edits) ? oldRec.edits : [];
    const newEdits = Array.isArray(newRec.edits) ? newRec.edits : [];
    return {
      ...oldRec,
      ...newRec,
      owner_user_id: Number(newRec.owner_user_id || oldRec.owner_user_id || VIEWER_ID),
      deleted: Boolean(newRec.deleted || oldRec.deleted),
      has_protected_content: Boolean(newRec.has_protected_content || oldRec.has_protected_content),
      edit_count: Math.max(Number(newRec.edit_count || 0), Number(oldRec.edit_count || 0)),
      edits: newEdits.length >= oldEdits.length ? newEdits : oldEdits,
      text: newRec.text || oldRec.text || "",
    };
  }

  async function putChats(chats) {
    const db = await open();
    if (!db || !chats.length) return;
    const existing = await getAll("chats");
    const exMap = new Map(existing.map(c => [c.key, c]));
    await new Promise((resolve) => {
      try {
        const tx = db.transaction("chats", "readwrite");
        const st = tx.objectStore("chats");
        for (const c of chats) {
          const key = `${c.connection_id}|${c.chat_id}`;
          const prev = exMap.get(key);
          st.put({
            ...(prev || {}),
            ...c,
            key,
            synced_sig: prev ? prev.synced_sig : "",
          });
        }
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_e) {
        resolve(false);
      }
    });
  }

  async function markChatSynced(connId, chatId, sig) {
    const db = await open();
    if (!db) return;
    const key = `${connId}|${chatId}`;
    await new Promise((resolve) => {
      try {
        const tx = db.transaction("chats", "readwrite");
        const st = tx.objectStore("chats");
        const g = st.get(key);
        g.onsuccess = () => {
          if (g.result) {
            g.result.synced_sig = sig;
            st.put(g.result);
          }
        };
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_e) {
        resolve(false);
      }
    });
  }

  async function putMessagesBundle(msgs, ownerFallback = VIEWER_ID) {
    const db = await open();
    if (!db || !msgs.length) return;
    await new Promise((resolve) => {
      try {
        const tx = db.transaction(["messages", "events", "media"], "readwrite");
        const ms = tx.objectStore("messages");
        const es = tx.objectStore("events");
        const mds = tx.objectStore("media");
        for (const raw of msgs) {
          const key = `${raw.connection_id}|${raw.chat_id}|${raw.message_id}`;
          const chat_key = `${raw.connection_id}|${raw.chat_id}`;
          const rec = {
            ...raw,
            key,
            chat_key,
            owner_user_id: Number(raw.owner_user_id || ownerFallback || VIEWER_ID),
          };
          const gReq = ms.get(key);
          gReq.onsuccess = () => {
            const merged = mergeMsg(gReq.result, rec);
            ms.put(merged);
            if (merged.deleted || Number(merged.edit_count || 0) > 0 || merged.has_protected_content) {
              es.put(merged);
            }
            if (merged.has_media && merged.media_url) {
              mds.put(merged);
            }
          };
        }
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_e) {
        resolve(false);
      }
    });
  }

  async function putMediaItems(items) {
    const db = await open();
    if (!db || !items.length) return;
    await new Promise((resolve) => {
      try {
        const tx = db.transaction("media", "readwrite");
        const st = tx.objectStore("media");
        for (const item of items) {
          const key = `${item.connection_id}|${item.chat_id}|${item.message_id}`;
          st.put({ ...item, key });
        }
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_e) {
        resolve(false);
      }
    });
  }

  async function counts() {
    const db = await open();
    if (!db) return { supported: false, chats: 0, messages: 0, events: 0, media: 0 };
    const countStore = (name) => new Promise((res) => {
      try {
        const req = db.transaction(name, "readonly").objectStore(name).count();
        req.onsuccess = () => res(Number(req.result || 0));
        req.onerror = () => res(0);
      } catch (_e) { res(0); }
    });
    const [chats, messages, events, media] = await Promise.all([
      countStore("chats"), countStore("messages"), countStore("events"), countStore("media")
    ]);
    return { supported: true, chats, messages, events, media };
  }

  async function clearAll() {
    const db = await open();
    if (!db) return;
    await new Promise((resolve) => {
      try {
        const tx = db.transaction(["chats", "messages", "events", "media"], "readwrite");
        tx.objectStore("chats").clear();
        tx.objectStore("messages").clear();
        tx.objectStore("events").clear();
        tx.objectStore("media").clear();
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_e) {
        resolve(false);
      }
    });
  }

  return { open, getAll, getMessagesByChat, putChats, markChatSynced, putMessagesBundle, putMediaItems, counts, clearAll };
})();

function matchesActiveScope(rec) {
  const ownerId = Number(rec.owner_user_id || VIEWER_ID);
  if (!IS_ADMIN) return ownerId === VIEWER_ID;
  const scopeEl = document.getElementById("scopeSelect");
  const ownerEl = document.getElementById("ownerSelect");
  const sc = scopeEl ? scopeEl.value : "mine";
  if (sc !== "all") return ownerId === VIEWER_ID;
  if (ownerEl && ownerEl.value) return ownerId === Number(ownerEl.value);
  return true;
}

function computeSummaryFromChats(chats) {
  return {
    chats_count: chats.length,
    total_messages: chats.reduce((s, c) => s + Number(c.total_count || 0), 0),
    deleted_count: chats.reduce((s, c) => s + Number(c.deleted_count || 0), 0),
    edited_count: chats.reduce((s, c) => s + Number(c.edited_count || 0), 0),
    ttl_count: chats.reduce((s, c) => s + Number(c.ttl_count || 0), 0),
    media_count: chats.reduce((s, c) => s + Number(c.media_count || 0), 0),
  };
}

function applyStatsToDom(sum) {
  document.getElementById("statTotal").textContent = (sum.total_messages || 0).toLocaleString("ru-RU");
  document.getElementById("statDel").textContent = (sum.deleted_count || 0).toLocaleString("ru-RU");
  document.getElementById("statEd").textContent = (sum.edited_count || 0).toLocaleString("ru-RU");
  document.getElementById("statTtl").textContent = (sum.ttl_count || 0).toLocaleString("ru-RU");
  updateDelBadges(sum.deleted_count || 0);
}

async function refreshLocalStatusUi(customLabel = "") {
  const st = await LocalDB.counts();
  const badge = document.getElementById("localSyncBadge");
  if (badge) {
    if (!st.supported) badge.textContent = "Онлайн";
    else if (customLabel) badge.textContent = customLabel;
    else badge.textContent = `Локально: ${st.chats} ч. · ${st.messages} сообщ.`;
  }
  const card = document.getElementById("localDeviceBody");
  if (card) {
    card.innerHTML = st.supported ? `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;color:var(--text);font-weight:600;">
        <span>База в памяти устройства</span>
        <span class="tag tag-ttl">IndexedDB · Активно</span>
      </div>
      <div style="font-size:12.5px;line-height:1.5;color:var(--muted);">
        Сохранено локально на этом устройстве: <b>${st.chats.toLocaleString("ru-RU")}</b> диалогов,
        <b>${st.messages.toLocaleString("ru-RU")}</b> сообщений,
        <b>${st.events.toLocaleString("ru-RU")}</b> перехватов (удалённые / правки / TTL) и
        <b>${st.media.toLocaleString("ru-RU")}</b> записей медиа.
        Архив открывается мгновенно с устройства и фоново догружает новые события.
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">
        <button type="button" id="syncAllDeviceBtn" class="btn-flat" onclick="syncAllChatsToDevice()">Сохранить все чаты на устройство</button>
        <button type="button" class="btn-flat" onclick="exportLocalDbJson()">Экспорт базы (.json)</button>
        <button type="button" class="btn-flat btn-danger-soft" onclick="clearLocalDeviceDb()">Очистить кэш устройства</button>
      </div>
    ` : `<div style="font-size:12px;color:var(--muted);">IndexedDB недоступен в этом браузере.</div>`;
  }
}

function isDesktop() { return window.innerWidth >= 860; }

function authHeaders() {
  const h = { "X-DiaTh-Requested-With": "1" };
  if (SESSION_TOKEN) h["X-DiaTh-Token"] = SESSION_TOKEN;
  return h;
}

function withToken(url, extra = "") {
  let out = url;
  if (extra) out += (out.includes("?") ? "&" : "?") + extra;
  return out;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function fmtTime(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
}

function fmtShort(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function fmtFull(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleString("ru-RU", {
    day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit"
  });
}

function dayKey(ts) {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function dayLabel(ts) {
  const k = dayKey(ts);
  const nowSec = Math.floor(Date.now() / 1000);
  if (k === dayKey(nowSec)) return "Сегодня";
  if (k === dayKey(nowSec - 86400)) return "Вчера";
  return new Date(ts * 1000).toLocaleDateString("ru-RU", { day: "numeric", month: "long", year: "numeric" });
}

function syncBackButton() {
  if (!tg || !tg.BackButton) return;
  const needBack = currentTab !== "chats" || (!isDesktop() && activeChat !== null);
  if (needBack) tg.BackButton.show();
  else tg.BackButton.hide();
}

function syncMobileChatPanes() {
  const cl = document.getElementById("chatListView");
  const tv = document.getElementById("chatThreadView");
  if (isDesktop()) {
    cl.classList.remove("pane-mobile-hide");
    tv.classList.remove("pane-mobile-hide");
  } else if (activeChat) {
    cl.classList.add("pane-mobile-hide");
    tv.classList.remove("pane-mobile-hide");
  } else {
    cl.classList.remove("pane-mobile-hide");
    tv.classList.add("pane-mobile-hide");
  }
}

function showToast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.remove("hide");
  t.classList.add("show");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => {
    t.classList.remove("show");
    t.classList.add("hide");
  }, 2100);
}

function scopeParams() {
  const params = new URLSearchParams();
  if (IS_ADMIN) {
    const scopeEl = document.getElementById("scopeSelect");
    const ownerEl = document.getElementById("ownerSelect");
    if (scopeEl) {
      params.set("scope", scopeEl.value);
      if (ownerEl) {
        ownerEl.style.display = scopeEl.value === "all" ? "inline-block" : "none";
        if (scopeEl.value === "all" && ownerEl.value) params.set("owner_id", ownerEl.value);
      }
    }
  }
  return params;
}

function renderMediaBlock(m) {
  if (!m.has_media || !m.media_url) return "";
  const viewUrl = esc(withToken(m.media_url));
  const dlUrl = esc(withToken(m.media_url, "download=1"));
  if (m.media_type === "photo" || m.media_type === "sticker") {
    return `
      <div class="media-box">
        <img src="${viewUrl}" data-lightbox="${viewUrl}" data-dl="${dlUrl}" loading="lazy" alt="" />
        <div class="media-actions"><a class="dl-btn" href="${dlUrl}" download>Скачать</a></div>
      </div>`;
  }
  if (m.media_type === "video" || m.media_type === "animation") {
    return `
      <div class="media-box">
        <video controls preload="metadata" src="${viewUrl}"></video>
        <div class="media-actions"><a class="dl-btn" href="${dlUrl}" download>Скачать</a></div>
      </div>`;
  }
  if (m.media_type === "video_note") {
    return `
      <div class="media-box">
        <video class="circle" controls preload="metadata" src="${viewUrl}"></video>
        <div class="media-actions"><a class="dl-btn" href="${dlUrl}" download>Скачать</a></div>
      </div>`;
  }
  if (m.media_type === "voice" || m.media_type === "audio") {
    return `
      <div class="media-box">
        <audio controls preload="metadata" src="${viewUrl}"></audio>
        <div class="media-actions"><a class="dl-btn" href="${dlUrl}" download>Скачать</a></div>
      </div>`;
  }
  return `
    <div class="media-box">
      <div class="media-actions"><a class="dl-btn" href="${dlUrl}" download>Скачать файл</a></div>
    </div>`;
}

function updateDelBadges(delCount) {
  const val = Number(delCount || 0);
  const txt = val > 999 ? "999+" : String(val);
  const hb = document.getElementById("hdrDelBadge");
  const mb = document.getElementById("mobDelBadge");
  if (hb) { hb.textContent = txt; hb.style.display = val > 0 ? "inline-block" : "none"; }
  if (mb) { mb.textContent = txt; mb.style.display = val > 0 ? "inline-block" : "none"; }
}

function filterCachedChats(chats, qLower) {
  return chats
    .filter(c => {
      if (!matchesActiveScope(c)) return false;
      if (qLower) {
        const hit = (c.chat_title || "").toLowerCase().includes(qLower) ||
                    (c.last_preview || "").toLowerCase().includes(qLower);
        if (!hit) return false;
      }
      return true;
    })
    .sort((a, b) => Number(b.last_date || 0) - Number(a.last_date || 0));
}

async function bootLocalFirst() {
  const cached = await LocalDB.getAll("chats");
  if (cached.length) {
    const qLower = document.getElementById("searchInput").value.trim().toLowerCase();
    allChats = filterCachedChats(cached, qLower);
    summaryData = computeSummaryFromChats(allChats);
    applyStatsToDom(summaryData);
    renderChats();
    renderSummary();
  }
  await refreshLocalStatusUi();
  loadChats(true);
}

function chatSyncSig(c) {
  return `${c.total_count || 0}:${c.deleted_count || 0}:${c.edited_count || 0}:${c.ttl_count || 0}:${c.last_date || 0}`;
}

async function autoSyncChangedChats(chats) {
  if (_bgSyncRunning || !chats.length) return;
  const cached = await LocalDB.getAll("chats");
  const sigMap = new Map(cached.map(c => [c.key, c.synced_sig || ""]));
  const todo = chats.filter(c => sigMap.get(`${c.connection_id}|${c.chat_id}`) !== chatSyncSig(c)).slice(0, 12);
  if (!todo.length) return;

  _bgSyncRunning = true;
  try {
    for (let i = 0; i < todo.length; i++) {
      const c = todo[i];
      await refreshLocalStatusUi(`Синхр. ${i + 1}/${todo.length}...`);
      const url = `/api/chats/${encodeURIComponent(c.connection_id)}/${c.chat_id}/messages?filter=all`;
      const res = await fetch(url, { headers: authHeaders() });
      if (res.ok) {
        const d = await res.json();
        await LocalDB.putMessagesBundle(d.messages || [], c.owner_user_id || VIEWER_ID);
        await LocalDB.markChatSynced(c.connection_id, c.chat_id, chatSyncSig(c));
      }
      await new Promise(r => setTimeout(r, 180));
    }
  } catch (_e) {
  } finally {
    _bgSyncRunning = false;
    refreshLocalStatusUi();
  }
}

async function syncAllChatsToDevice() {
  if (_bgSyncRunning) { showToast("Синхронизация уже идёт..."); return; }
  if (!allChats.length) { showToast("Нет диалогов для сохранения"); return; }
  _bgSyncRunning = true;
  showToast(`Сохранение ${allChats.length} чатов на устройство...`);
  try {
    for (let i = 0; i < allChats.length; i++) {
      const c = allChats[i];
      await refreshLocalStatusUi(`Сохранение ${i + 1}/${allChats.length}...`);
      const url = `/api/chats/${encodeURIComponent(c.connection_id)}/${c.chat_id}/messages?filter=all`;
      const res = await fetch(url, { headers: authHeaders() });
      if (res.ok) {
        const d = await res.json();
        await LocalDB.putMessagesBundle(d.messages || [], c.owner_user_id || VIEWER_ID);
        await LocalDB.markChatSynced(c.connection_id, c.chat_id, chatSyncSig(c));
      }
      await new Promise(r => setTimeout(r, 200));
    }
    const evRes = await fetch("/api/events-feed?kind=all&" + scopeParams().toString(), { headers: authHeaders() });
    if (evRes.ok) {
      const evData = await evRes.json();
      await LocalDB.putMessagesBundle(evData.items || [], VIEWER_ID);
    }
    const mRes = await fetch("/api/media-feed?" + scopeParams().toString(), { headers: authHeaders() });
    if (mRes.ok) {
      const mData = await mRes.json();
      await LocalDB.putMediaItems(mData.items || []);
    }
    showToast("Все диалоги сохранены на устройство");
  } catch (_e) {
    showToast("Ошибка во время синхронизации");
  } finally {
    _bgSyncRunning = false;
    refreshLocalStatusUi();
  }
}

async function exportLocalDbJson() {
  const [chats, messages, events, media] = await Promise.all([
    LocalDB.getAll("chats"),
    LocalDB.getAll("messages"),
    LocalDB.getAll("events"),
    LocalDB.getAll("media"),
  ]);
  const payload = JSON.stringify({
    exported_at: new Date().toISOString(),
    viewer_id: VIEWER_ID,
    chats,
    messages,
    events,
    media,
  }, null, 2);
  const blob = new Blob([payload], { type: "application/json" });
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = objUrl;
  a.download = `diath_local_${VIEWER_ID}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
  showToast("Локальная база экспортирована (.json)");
}

async function clearLocalDeviceDb() {
  await LocalDB.clearAll();
  lastChatsHash = "";
  lastMsgsHash = "";
  lastEventsHash = "";
  lastMediaHash = "";
  await refreshLocalStatusUi();
  showToast("Локальный кэш устройства очищен");
  loadChats(true);
}

async function loadChats(force = false) {
  const q = document.getElementById("searchInput").value.trim();
  const clearBtn = document.getElementById("clearSearchBtn");
  if (clearBtn) clearBtn.style.display = q ? "inline-block" : "none";

  const params = scopeParams();
  if (q) params.set("q", q);

  let data = null;
  try {
    const res = await fetch("/api/chats?" + params.toString(), { headers: authHeaders() });
    if (res.status === 401) { location.href = "/"; return; }
    if (res.ok) data = await res.json();
  } catch (_e) {
    await refreshLocalStatusUi("Офлайн · с устройства");
    return;
  }
  if (!data) return;

  await LocalDB.putChats(data.chats || []);
  let mergedChats = data.chats || [];
  if (!q) {
    const allLocal = await LocalDB.getAll("chats");
    mergedChats = filterCachedChats(allLocal, "");
  }
  const mergedSummary = q ? (data.summary || computeSummaryFromChats(mergedChats)) : computeSummaryFromChats(mergedChats);

  const sig = JSON.stringify({ c: mergedChats, s: mergedSummary });
  if (!force && sig === lastChatsHash) return;
  lastChatsHash = sig;

  allChats = mergedChats;
  summaryData = mergedSummary;
  applyStatsToDom(summaryData);

  if (IS_ADMIN && data.owners) {
    const ownerSel = document.getElementById("ownerSelect");
    if (ownerSel) {
      const prev = ownerSel.value;
      ownerSel.innerHTML = '<option value="">Все владельцы</option>' +
        data.owners.map(o => `<option value="${o.user_id}">Владелец ${o.user_id} (${o.chats_count} ч.)</option>`).join("");
      ownerSel.value = prev;
    }
  }
  renderChats();
  renderSummary();
  refreshLocalStatusUi();
  if (!q) autoSyncChangedChats(data.chats || []);
}

function renderChats() {
  const list = document.getElementById("chatList");
  const filtered = allChats.filter(c => {
    if (chatFilter === "deleted") return c.deleted_count > 0;
    if (chatFilter === "edited") return c.edited_count > 0;
    if (chatFilter === "ttl") return (c.ttl_count || 0) > 0;
    return true;
  });

  if (!filtered.length) {
    list.innerHTML = '<div class="empty">Подходящих диалогов не найдено</div>';
    return;
  }

  const scopeAll = IS_ADMIN && document.getElementById("scopeSelect") && document.getElementById("scopeSelect").value === "all";
  list.innerHTML = filtered.map(c => {
    const isSel = activeChat && activeChat.connection_id === c.connection_id && activeChat.chat_id === c.chat_id && isDesktop();
    const init = esc((c.chat_title || "?").slice(0, 2).toUpperCase());
    return `
      <div class="chat-card ${isSel ? "selected" : ""}"
           data-select-conn="${esc(c.connection_id)}" data-select-chat="${c.chat_id}">
        <div class="avatar">${init}</div>
        <div class="chat-meta">
          <div class="chat-top">
            <span class="chat-name">${esc(c.chat_title)}</span>
            <span class="chat-time">${fmtShort(c.last_date)}</span>
          </div>
          <div class="chat-prev">${esc(c.last_preview)}</div>
          <div class="badges">
            ${c.deleted_count ? `<span class="tag tag-del">Удалено: ${c.deleted_count}</span>` : ""}
            ${c.edited_count ? `<span class="tag tag-ed">Правок: ${c.edited_count}</span>` : ""}
            ${c.ttl_count ? `<span class="tag tag-ttl">Однораз.: ${c.ttl_count}</span>` : ""}
            <span class="tag tag-cnt">${c.total_count}</span>
            ${scopeAll ? `<span class="tag tag-cnt">ID ${c.owner_user_id}</span>` : ""}
          </div>
        </div>
      </div>
    `;
  }).join("");
}

function setMsgFilter(mf, reload = true) {
  msgFilter = mf;
  document.querySelectorAll(".mf-btn").forEach(b => b.classList.toggle("active", b.dataset.mf === mf));
  const qDelBtn = document.getElementById("quickOnlyDelBtn");
  if (qDelBtn) qDelBtn.classList.toggle("active", mf === "deleted");
  if (reload && activeChat) {
    lastMsgsHash = "";
    loadMessages(true);
  }
}

function selectChat(connId, chatId, focusMsgId = null) {
  const meta = allChats.find(c => c.connection_id === connId && c.chat_id === chatId);
  activeChat = {
    connection_id: connId,
    chat_id: chatId,
    chat_title: meta ? meta.chat_title : `Чат ${chatId}`,
  };
  pendingFocusMsgId = focusMsgId ? Number(focusMsgId) : null;

  document.getElementById("activeChatTitle").textContent = activeChat.chat_title;
  document.getElementById("activeChatSub").textContent = meta
    ? `${meta.deleted_count} удалено · ${meta.edited_count} правок · ${meta.ttl_count || 0} одноразовых`
    : "История переписки";
  document.getElementById("exportBtns").style.display = "flex";

  if (focusMsgId !== null) {
    document.getElementById("msgSearchInput").value = "";
    document.getElementById("dateFilterSelect").value = "all";
    setMsgFilter("all", false);
  }

  if (currentTab !== "chats") {
    switchTab("chats", false);
  }
  syncMobileChatPanes();
  syncBackButton();
  renderChats();
  lastMsgsHash = "";
  loadMessages(focusMsgId === null);
}

function goBackToList() {
  activeChat = null;
  pendingFocusMsgId = null;
  document.getElementById("exportBtns").style.display = "none";
  document.getElementById("activeChatTitle").textContent = "Выберите диалог";
  document.getElementById("activeChatSub").textContent = "Нажмите на чат слева или откройте ленту удалённых сообщений";
  document.getElementById("messages").innerHTML = `
    <div class="empty">
      Выберите диалог из списка слева или перейдите во вкладку <b>Удалённые</b>, чтобы сразу просмотреть все удалённые и изменённые сообщения.
      <div class="empty-actions">
        <button class="btn-flat btn-danger-soft" onclick="openEventsKind('deleted')">Открыть удалённые</button>
      </div>
    </div>`;
  syncMobileChatPanes();
  syncBackButton();
  renderChats();
}

function matchesMsgFilter(m, mf) {
  if (mf === "deleted") return Boolean(m.deleted);
  if (mf === "edited") return Number(m.edit_count || 0) > 0;
  if (mf === "ttl") return Boolean(m.has_protected_content);
  if (mf === "media") return Boolean(m.media_type && m.media_type !== "text");
  return true;
}

async function loadMessages(scrollBottom = false) {
  if (!activeChat) return;
  const targetConn = activeChat.connection_id;
  const targetChatId = activeChat.chat_id;
  const chatKey = `${targetConn}|${targetChatId}`;
  const chatMeta = allChats.find(c => c.connection_id === targetConn && c.chat_id === targetChatId);
  const ownerId = chatMeta ? (chatMeta.owner_user_id || VIEWER_ID) : VIEWER_ID;

  if (lastMsgsHash === "") {
    const cachedMsgs = (await LocalDB.getMessagesByChat(chatKey)).filter(m => matchesMsgFilter(m, msgFilter));
    if (cachedMsgs.length && activeChat && activeChat.connection_id === targetConn && activeChat.chat_id === targetChatId) {
      lastMsgsHash = JSON.stringify(cachedMsgs);
      rawMessages = cachedMsgs;
      renderMessages(scrollBottom);
    }
  }

  const url = `/api/chats/${encodeURIComponent(targetConn)}/${targetChatId}/messages?filter=${msgFilter}`;
  let data = null;
  try {
    const res = await fetch(url, { headers: authHeaders() });
    if (res.status === 401) { location.href = "/"; return; }
    if (res.ok) data = await res.json();
  } catch (_e) {
    return;
  }
  if (!data || !activeChat || activeChat.connection_id !== targetConn || activeChat.chat_id !== targetChatId) return;

  const netMsgs = data.messages || [];
  await LocalDB.putMessagesBundle(netMsgs, ownerId);
  const mergedLocal = (await LocalDB.getMessagesByChat(chatKey)).filter(m => matchesMsgFilter(m, msgFilter));
  const msgs = mergedLocal.length >= netMsgs.length ? mergedLocal : netMsgs;

  const sig = JSON.stringify(msgs);
  if (!pendingFocusMsgId && sig === lastMsgsHash) return;
  const firstRender = lastMsgsHash === "";
  lastMsgsHash = sig;
  rawMessages = msgs;
  renderMessages(scrollBottom && firstRender);
  refreshLocalStatusUi();
}

function passesDateFilter(ts, mode) {
  if (mode === "all") return true;
  const nowSec = Math.floor(Date.now() / 1000);
  const k = dayKey(ts);
  if (mode === "today") return k === dayKey(nowSec);
  if (mode === "yesterday") return k === dayKey(nowSec - 86400);
  if (mode === "7d") return ts >= nowSec - 7 * 86400;
  if (mode === "30d") return ts >= nowSec - 30 * 86400;
  return true;
}

function toggleAccordion(btn) {
  btn.closest(".accordion").classList.toggle("open");
}

function registerCopyText(key, text) {
  if (!text) return "";
  copyStore.set(key, text);
  return `<button type="button" class="copy-mini" data-copy-key="${esc(key)}">Копировать</button>`;
}

function renderMessages(scrollBottom = false) {
  const box = document.getElementById("messages");
  const q = document.getElementById("msgSearchInput").value.trim().toLowerCase();
  const df = document.getElementById("dateFilterSelect").value;

  const filtered = rawMessages.filter(m => {
    if (!passesDateFilter(m.message_date, df)) return false;
    if (q) {
      const hitText = (m.text || "").toLowerCase().includes(q) || (m.sender_name || "").toLowerCase().includes(q);
      const hitEdits = (m.edits || []).some(e => (e.old_text || "").toLowerCase().includes(q));
      if (!hitText && !hitEdits) return false;
    }
    return true;
  });

  if (!filtered.length) {
    box.innerHTML = '<div class="empty">По выбранным фильтрам сообщений нет.</div>';
    return;
  }

  let prevDay = "";
  const chunks = [];
  filtered.forEach(m => {
    const dk = dayKey(m.message_date);
    if (dk !== prevDay) {
      prevDay = dk;
      chunks.push(`<div class="day-sep"><span>${esc(dayLabel(m.message_date))}</span></div>`);
    }

    const side = m.is_outgoing ? "out" : "in";
    const statusCls = m.deleted ? "is-deleted" : (m.edit_count ? "is-edited" : (m.has_protected_content ? "is-ttl" : ""));
    const sender = m.is_outgoing ? "Вы" : (m.sender_name || "Собеседник");
    const copyKey = `m:${m.connection_id}:${m.chat_id}:${m.message_id}`;
    const copyBtn = m.text ? registerCopyText(copyKey, m.text) : "";

    let editsHtml = "";
    if (m.edits && m.edits.length) {
      const autoOpen = msgFilter === "edited" ? " open" : "";
      const rows = m.edits.map((e, i) => `
        <div><b>Было #${i + 1} (${fmtTime(e.edited_at)}):</b> ${esc(e.old_text || "[без текста]")}</div>
      `).join("");
      editsHtml = `
        <div class="accordion${autoOpen}">
          <button type="button" class="acc-btn" onclick="toggleAccordion(this)">
            <span>История правок (${m.edits.length})</span>
            <span class="acc-chev">▶</span>
          </button>
          <div class="acc-body">
            <div class="acc-list">
              ${rows}
              <div style="color:var(--ed-fg);"><b>Стало:</b> ${esc(m.text || "[без текста]")}</div>
            </div>
          </div>
        </div>`;
    }

    chunks.push(`
      <div id="msg-${m.message_id}" class="msg-wrap ${side}">
        <div class="bubble ${statusCls}">
          <div class="msg-top">
            <span class="sender">${esc(sender)}</span>
            ${m.deleted ? '<span class="tag tag-del">УДАЛЕНО</span>' : ""}
            ${m.edit_count ? '<span class="tag tag-ed">ИЗМЕНЕНО</span>' : ""}
            ${m.has_protected_content ? '<span class="tag tag-ttl">ОДНОРАЗОВОЕ</span>' : ""}
            ${copyBtn}
          </div>
          ${renderMediaBlock(m)}
          ${m.text ? `<div class="msg-text">${esc(m.text)}</div>` : ""}
          ${editsHtml}
          <div class="msg-time">${fmtTime(m.message_date)}</div>
        </div>
      </div>
    `);
  });

  box.innerHTML = chunks.join("");

  if (pendingFocusMsgId !== null) {
    const targetEl = document.getElementById(`msg-${pendingFocusMsgId}`);
    if (targetEl) {
      pendingFocusMsgId = null;
      targetEl.scrollIntoView({ block: "center", behavior: "auto" });
      targetEl.classList.add("msg-focus");
      setTimeout(() => targetEl.classList.remove("msg-focus"), 2200);
      return;
    }
  }
  if (scrollBottom) box.scrollTop = box.scrollHeight;
}

function filterLocalEvents(list, kind, qLower) {
  return list
    .filter(item => {
      if (!matchesActiveScope(item)) return false;
      if (kind === "deleted" && !item.deleted) return false;
      if (kind === "edited" && !(Number(item.edit_count || 0) > 0)) return false;
      if (kind === "ttl" && !item.has_protected_content) return false;
      if (kind === "all" && !item.deleted && !(Number(item.edit_count || 0) > 0) && !item.has_protected_content) return false;
      if (qLower) {
        const hit = (item.chat_title || "").toLowerCase().includes(qLower) ||
                    (item.text || "").toLowerCase().includes(qLower) ||
                    (item.sender_name || "").toLowerCase().includes(qLower) ||
                    (item.edits || []).some(e => (e.old_text || "").toLowerCase().includes(qLower));
        if (!hit) return false;
      }
      return true;
    })
    .sort((a, b) => (Number(b.message_date || 0) - Number(a.message_date || 0)) || (Number(b.message_id || 0) - Number(a.message_id || 0)));
}

async function loadEventsFeed(force = false) {
  const q = document.getElementById("eventsSearchInput").value.trim();
  const qLower = q.toLowerCase();

  if (force || lastEventsHash === "") {
    const cachedEv = filterLocalEvents(await LocalDB.getAll("events"), eventsKind, qLower);
    if (cachedEv.length) {
      const localSig = JSON.stringify({ k: eventsKind, q, items: cachedEv });
      if (localSig !== lastEventsHash) {
        lastEventsHash = localSig;
        eventsItems = cachedEv;
        renderEventsFeed();
      }
    }
  }

  const params = scopeParams();
  params.set("kind", eventsKind);
  if (q) params.set("q", q);

  let data = null;
  try {
    const res = await fetch("/api/events-feed?" + params.toString(), { headers: authHeaders() });
    if (res.status === 401) { location.href = "/"; return; }
    if (res.ok) data = await res.json();
  } catch (_e) {
    return;
  }
  if (!data) return;

  const netItems = data.items || [];
  await LocalDB.putMessagesBundle(netItems, VIEWER_ID);
  const mergedEv = filterLocalEvents(await LocalDB.getAll("events"), eventsKind, qLower);
  const items = mergedEv.length >= netItems.length ? mergedEv : netItems;

  const sig = JSON.stringify({ k: eventsKind, q, items });
  if (!force && sig === lastEventsHash) return;
  lastEventsHash = sig;
  eventsItems = items;
  renderEventsFeed();
  refreshLocalStatusUi();
}

function renderEventsFeed() {
  const box = document.getElementById("eventsFeed");
  if (!eventsItems.length) {
    const emptyMsg = {
      deleted: "Удалённых сообщений пока не зафиксировано.",
      edited: "Изменённых сообщений пока не зафиксировано.",
      ttl: "Одноразовых сообщений пока не зафиксировано.",
      all: "Перехваченных событий пока нет.",
    }[eventsKind] || "Событий пока нет.";
    box.innerHTML = `<div class="empty">${emptyMsg}</div>`;
    return;
  }

  box.innerHTML = eventsItems.map(item => {
    const statusCls = item.deleted ? "is-deleted" : (item.edit_count ? "is-edited" : (item.has_protected_content ? "is-ttl" : ""));
    const sender = item.is_outgoing ? "Вы" : (item.sender_name || "Собеседник");
    const copyKey = `ev:${item.connection_id}:${item.chat_id}:${item.message_id}`;
    const copyBtn = item.text ? registerCopyText(copyKey, item.text) : "";

    let diffHtml = "";
    if (item.edits && item.edits.length) {
      const oldLines = item.edits.map((e, i) => `
        <div><b>Было #${i + 1} (${fmtShort(e.edited_at)}):</b> ${esc(e.old_text || "[без текста]")}</div>
      `).join("");
      diffHtml = `
        <div class="ev-diff">
          ${oldLines}
          <div style="color:var(--ed-fg);"><b>Стало:</b> ${esc(item.text || "[без текста]")}</div>
        </div>`;
    }

    return `
      <div class="ev-card ${statusCls}">
        <div class="ev-head">
          <div class="ev-who">
            <span class="ev-chat">${esc(item.chat_title)}</span>
            <span class="ev-sender">· ${esc(sender)}</span>
            ${item.deleted ? '<span class="tag tag-del">УДАЛЕНО</span>' : ""}
            ${item.edit_count ? `<span class="tag tag-ed">ИЗМЕНЕНО (${item.edit_count})</span>` : ""}
            ${item.has_protected_content ? '<span class="tag tag-ttl">ОДНОРАЗОВОЕ</span>' : ""}
          </div>
          <span class="ev-time">${fmtFull(item.message_date)}</span>
        </div>
        ${renderMediaBlock(item)}
        ${item.text ? `<div class="msg-text">${esc(item.text)}</div>` : ""}
        ${diffHtml}
        <div class="ev-foot">
          <button type="button" class="btn-flat"
                  data-select-conn="${esc(item.connection_id)}"
                  data-select-chat="${item.chat_id}"
                  data-focus-msg="${item.message_id}">В диалог →</button>
          ${copyBtn}
        </div>
      </div>`;
  }).join("");
}

function openEventsKind(kind) {
  eventsKind = kind;
  document.querySelectorAll(".ev-btn").forEach(b => b.classList.toggle("active", b.dataset.ev === kind));
  switchTab("events");
}

async function loadMediaFeed(force = false) {
  if (force || lastMediaHash === "") {
    const cachedMedia = (await LocalDB.getAll("media"))
      .filter(matchesActiveScope)
      .sort((a, b) => (Number(b.message_date || 0) - Number(a.message_date || 0)) || (Number(b.message_id || 0) - Number(a.message_id || 0)));
    if (cachedMedia.length) {
      const localSig = JSON.stringify(cachedMedia);
      if (localSig !== lastMediaHash) {
        lastMediaHash = localSig;
        mediaItems = cachedMedia;
        renderMediaFeed();
      }
    }
  }

  const params = scopeParams();
  let data = null;
  try {
    const res = await fetch("/api/media-feed?" + params.toString(), { headers: authHeaders() });
    if (res.status === 401) { location.href = "/"; return; }
    if (res.ok) data = await res.json();
  } catch (_e) {
    return;
  }
  if (!data) return;

  const netItems = data.items || [];
  await LocalDB.putMediaItems(netItems);
  const mergedMedia = (await LocalDB.getAll("media"))
    .filter(matchesActiveScope)
    .sort((a, b) => (Number(b.message_date || 0) - Number(a.message_date || 0)) || (Number(b.message_id || 0) - Number(a.message_id || 0)));
  const items = mergedMedia.length >= netItems.length ? mergedMedia : netItems;

  const sig = JSON.stringify(items);
  if (!force && sig === lastMediaHash) return;
  lastMediaHash = sig;
  mediaItems = items;
  renderMediaFeed();
  refreshLocalStatusUi();
}

function matchesMediaKind(item) {
  if (mediaOnlySpecial && !item.deleted && !item.has_protected_content) return false;
  if (mediaKind === "all") return true;
  if (mediaKind === "photo") return item.media_type === "photo" || item.media_type === "sticker";
  if (mediaKind === "video") return item.media_type === "video" || item.media_type === "video_note" || item.media_type === "animation";
  if (mediaKind === "audio") return item.media_type === "voice" || item.media_type === "audio";
  if (mediaKind === "doc") return !["photo", "sticker", "video", "video_note", "animation", "voice", "audio"].includes(item.media_type);
  return true;
}

function renderMediaFeed() {
  const grid = document.getElementById("mediaGrid");
  const filtered = mediaItems.filter(matchesMediaKind);
  if (!filtered.length) {
    grid.innerHTML = '<div class="empty" style="grid-column:1/-1;">Сохранённых медиафайлов по этому фильтру нет.</div>';
    return;
  }
  grid.innerHTML = filtered.map(item => {
    const viewUrl = esc(withToken(item.media_url));
    const dlUrl = esc(withToken(item.media_url, "download=1"));
    let preview = `<div class="media-thumb" style="display:grid;place-items:center;font-size:12px;color:var(--muted);">Файл (${esc(item.media_type)})</div>`;
    if (item.media_type === "photo" || item.media_type === "sticker") {
      preview = `<img class="media-thumb" src="${viewUrl}" data-lightbox="${viewUrl}" data-dl="${dlUrl}" loading="lazy" alt="" />`;
    } else if (item.media_type === "video" || item.media_type === "video_note" || item.media_type === "animation") {
      preview = `<video class="media-thumb" muted preload="metadata" src="${viewUrl}"></video>`;
    } else if (item.media_type === "voice" || item.media_type === "audio") {
      preview = `<div class="media-thumb" style="display:flex;flex-direction:column;justify-content:center;padding:8px;gap:6px;"><span style="font-size:11px;color:var(--muted);text-align:center;">Аудио / Голос</span><audio controls preload="metadata" src="${viewUrl}" style="width:100%;"></audio></div>`;
    }
    return `
      <div class="media-tile">
        ${preview}
        <div style="font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(item.chat_title)}</div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;font-size:10.5px;color:var(--dim);">
          <span>${fmtShort(item.message_date)}</span>
          <span style="display:flex;gap:4px;">
            ${item.deleted ? '<span class="tag tag-del">Удалено</span>' : ""}
            ${item.has_protected_content ? '<span class="tag tag-ttl">TTL</span>' : ""}
          </span>
        </div>
        <div style="display:flex;gap:5px;margin-top:auto;">
          <button type="button" class="dl-btn" style="flex:1;justify-content:center;"
                  data-select-conn="${esc(item.connection_id)}"
                  data-select-chat="${item.chat_id}"
                  data-focus-msg="${item.message_id}">В диалог →</button>
          <a class="dl-btn" href="${dlUrl}" download title="Скачать">⬇</a>
        </div>
      </div>
    `;
  }).join("");
}

function renderSummary() {
  const stBox = document.getElementById("storageCardBody");
  if (stBox) {
    stBox.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;color:var(--text);font-weight:600;">
        <span>Режим хранения медиа</span>
        <span class="tag tag-ttl">Telegram Cloud · Без лимитов</span>
      </div>
      <div style="font-size:12.5px;line-height:1.5;color:var(--muted);">
        Все фото, видео, голосовые и кружки пересылаются в ваш личный чат с ботом (облако Telegram) и не занимают диск сервера. Ограничений по ГБ и дням хранения нет.
      </div>
    `;
  }

  const g = document.getElementById("summaryGrid");
  const topBox = document.getElementById("summaryTopChats");
  g.innerHTML = `
    <div class="sum-kpi"><strong>${(summaryData.chats_count || 0).toLocaleString("ru-RU")}</strong><span>Диалогов в архиве</span></div>
    <div class="sum-kpi"><strong>${(summaryData.total_messages || 0).toLocaleString("ru-RU")}</strong><span>Всего сообщений</span></div>
    <div class="sum-kpi"><strong style="color:var(--del-fg);">${(summaryData.deleted_count || 0).toLocaleString("ru-RU")}</strong><span>Удалено собеседниками</span></div>
    <div class="sum-kpi"><strong style="color:var(--ed-fg);">${(summaryData.edited_count || 0).toLocaleString("ru-RU")}</strong><span>Изменено</span></div>
    <div class="sum-kpi"><strong style="color:var(--ttl-fg);">${(summaryData.ttl_count || 0).toLocaleString("ru-RU")}</strong><span>Одноразовых (TTL)</span></div>
    <div class="sum-kpi"><strong>${(summaryData.media_count || 0).toLocaleString("ru-RU")}</strong><span>Медиафайлов</span></div>
  `;
  const ranked = [...allChats]
    .sort((a, b) => (b.deleted_count + b.edited_count + (b.ttl_count || 0)) - (a.deleted_count + a.edited_count + (a.ttl_count || 0)))
    .slice(0, 8);
  topBox.innerHTML = ranked.length ? ranked.map(c => `
    <div class="top-chat-row" data-select-conn="${esc(c.connection_id)}" data-select-chat="${c.chat_id}">
      <span style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(c.chat_title)}</span>
      <span style="font-size:11px;color:var(--muted);flex-shrink:0;font-variant-numeric:tabular-nums;">
        Удалено: ${c.deleted_count} · Правки: ${c.edited_count} · Однораз.: ${c.ttl_count || 0}
      </span>
    </div>
  `).join("") : '<div style="font-size:12px;color:var(--muted);">Данных пока нет</div>';
}

async function openInBrowser() {
  let targetUrl = location.origin + "/";
  try {
    const res = await fetch("/api/browser-link", { method: "POST", headers: authHeaders() });
    if (res.ok) {
      const d = await res.json();
      if (d.url) targetUrl = location.origin + d.url;
    }
  } catch (_e) {}
  if (tg && tg.openLink) tg.openLink(targetUrl);
  else window.open(targetUrl, "_blank", "noopener");
}

function switchTab(tab, resetMobileThread = true) {
  currentTab = tab;
  document.querySelectorAll(".m-tab").forEach(el => el.classList.toggle("active", el.dataset.tab === tab));
  document.querySelectorAll(".desktop-tab").forEach(el => el.classList.toggle("active", el.dataset.dtab === tab));

  document.getElementById("eventsTabView").classList.toggle("pane-hidden", tab !== "events");
  document.getElementById("mediaTabView").classList.toggle("pane-hidden", tab !== "media");
  document.getElementById("summaryTabView").classList.toggle("pane-hidden", tab !== "summary");

  if (tab === "chats") {
    if (resetMobileThread && !isDesktop() && activeChat) goBackToList();
  } else if (tab === "events") {
    loadEventsFeed(true);
  } else if (tab === "media") {
    loadMediaFeed(true);
  } else if (tab === "summary") {
    renderSummary();
  }
  syncMobileChatPanes();
  syncBackButton();
}

function setChatFilter(cf) {
  chatFilter = cf;
  document.querySelectorAll(".cf-btn").forEach(b => b.classList.toggle("active", b.dataset.cf === cf));
  renderChats();
}

async function exportChat(fmt) {
  if (!activeChat) return;
  const exportUrl = withToken(`/api/chats/${encodeURIComponent(activeChat.connection_id)}/${activeChat.chat_id}/export?format=${fmt}`);
  showToast(`Подготовка экспорта (.${fmt})...`);
  try {
    const res = await fetch(exportUrl, { headers: authHeaders() });
    if (!res.ok) { showToast("Ошибка экспорта"); return; }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = `diath_chat_${activeChat.chat_id}.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
    showToast(`Экспорт .${fmt} готов`);
  } catch (_e) {
    if (tg && tg.openLink) tg.openLink(location.origin + exportUrl);
    else showToast("Ошибка скачивания");
  }
}

function openLightbox(src, dlSrc = "") {
  document.getElementById("lightboxImg").src = src;
  const dlLink = document.getElementById("lightboxDl");
  if (dlLink) dlLink.href = dlSrc || withToken(src, "download=1");
  document.getElementById("lightbox").style.display = "flex";
}

function closeLightbox() {
  document.getElementById("lightbox").style.display = "none";
}

async function copyText(val) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(val);
      showToast("Текст скопирован");
      return;
    }
  } catch (_e) {}
  const ta = document.createElement("textarea");
  ta.value = val;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    showToast("Текст скопирован");
  } catch (_e) {
    showToast("Не удалось скопировать");
  } finally {
    ta.remove();
  }
}

document.querySelectorAll(".cf-btn").forEach(btn => {
  btn.onclick = () => setChatFilter(btn.dataset.cf);
});

document.querySelectorAll(".mf-btn").forEach(btn => {
  btn.onclick = () => setMsgFilter(btn.dataset.mf, true);
});

document.querySelectorAll(".ev-btn").forEach(btn => {
  btn.onclick = () => {
    eventsKind = btn.dataset.ev;
    document.querySelectorAll(".ev-btn").forEach(b => b.classList.toggle("active", b === btn));
    lastEventsHash = "";
    loadEventsFeed(true);
  };
});

document.querySelectorAll(".med-btn").forEach(btn => {
  btn.onclick = () => {
    mediaKind = btn.dataset.med;
    document.querySelectorAll(".med-btn").forEach(b => b.classList.toggle("active", b === btn));
    renderMediaFeed();
  };
});

document.getElementById("mediaOnlySpecialBtn").onclick = (e) => {
  mediaOnlySpecial = !mediaOnlySpecial;
  e.currentTarget.classList.toggle("active", mediaOnlySpecial);
  renderMediaFeed();
};

document.getElementById("quickOnlyDelBtn").onclick = () => {
  setMsgFilter(msgFilter === "deleted" ? "all" : "deleted", true);
};

document.getElementById("clearSearchBtn").onclick = () => {
  document.getElementById("searchInput").value = "";
  lastChatsHash = "";
  loadChats(true);
};

let _searchDebounce = null;
document.getElementById("searchInput").addEventListener("input", () => {
  clearTimeout(_searchDebounce);
  _searchDebounce = setTimeout(() => { lastChatsHash = ""; loadChats(true); }, 250);
});

let _evDebounce = null;
document.getElementById("eventsSearchInput").addEventListener("input", () => {
  clearTimeout(_evDebounce);
  _evDebounce = setTimeout(() => { lastEventsHash = ""; loadEventsFeed(true); }, 250);
});

document.getElementById("msgSearchInput").addEventListener("input", () => renderMessages(false));
document.getElementById("dateFilterSelect").addEventListener("change", () => renderMessages(false));

document.addEventListener("click", (e) => {
  const lbTarget = e.target.closest("[data-lightbox]");
  if (lbTarget) {
    openLightbox(lbTarget.dataset.lightbox, lbTarget.dataset.dl || "");
    return;
  }
  const copyTarget = e.target.closest("[data-copy-key]");
  if (copyTarget) {
    e.stopPropagation();
    const txt = copyStore.get(copyTarget.dataset.copyKey);
    if (txt !== undefined) copyText(txt);
    return;
  }
  const chatTarget = e.target.closest("[data-select-conn][data-select-chat]");
  if (chatTarget) {
    const focusAttr = chatTarget.dataset.focusMsg;
    selectChat(chatTarget.dataset.selectConn, Number(chatTarget.dataset.selectChat), focusAttr ? Number(focusAttr) : null);
  }
});

if (IS_ADMIN) {
  const sEl = document.getElementById("scopeSelect");
  const oEl = document.getElementById("ownerSelect");
  const onScopeChange = () => {
    lastChatsHash = "";
    lastEventsHash = "";
    lastMediaHash = "";
    loadChats(true);
    if (currentTab === "events") loadEventsFeed(true);
    if (currentTab === "media") loadMediaFeed(true);
  };
  if (sEl) sEl.addEventListener("change", onScopeChange);
  if (oEl) oEl.addEventListener("change", onScopeChange);
}

document.getElementById("liveBtn").onclick = () => {
  liveEnabled = !liveEnabled;
  const btn = document.getElementById("liveBtn");
  btn.classList.toggle("off", !liveEnabled);
  btn.querySelector(".live-lbl").textContent = liveEnabled ? "Live" : "Пауза";
  showToast(liveEnabled ? "Автообновление включено" : "Автообновление на паузе");
};

window.addEventListener("resize", () => {
  syncMobileChatPanes();
  syncBackButton();
  renderChats();
});

window.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeLightbox();
});

syncMobileChatPanes();
bootLocalFirst();
setInterval(() => {
  if (!liveEnabled) return;
  loadChats(false);
  if (activeChat && currentTab === "chats") loadMessages(false);
  if (currentTab === "events") loadEventsFeed(false);
}, 5000);
"""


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
        else '<a href="/logout" class="btn-flat">Выйти</a>'
    )
    admin_controls_block = (
        f"""
        <div class="admin-panel">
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
    boot_json = json.dumps({"viewerId": viewer_id, "isAdmin": is_admin, "sessionToken": session_token})

    ico_chat = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>'
    ico_trash = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>'
    ico_media = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>'
    ico_stats = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>'
    ico_search = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>'

    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<title>{safe_brand} · Архив диалогов</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>{_APP_CSS}</style>
</head>
<body>
<header>
  <div class="hdr-inner">
    <div class="brand">
      <div class="logo">DT</div>
      <div style="min-width:0;">
        <div class="brand-title">
          <span>{safe_brand} Архив</span>
          <button id="liveBtn" class="live-badge" title="Автообновление каждые 5 секунд">
            <span class="live-dot"></span><span class="live-lbl">Live</span>
          </button>
        </div>
        <div class="brand-sub">ID: {viewer_id} · <span id="localSyncBadge">Локальная база</span></div>
      </div>
    </div>

    <nav class="desktop-tabs" aria-label="Навигация">
      <button onclick="switchTab('chats')" data-dtab="chats" class="desktop-tab active">{ico_chat}<span>Чаты</span></button>
      <button onclick="switchTab('events')" data-dtab="events" class="desktop-tab">{ico_trash}<span>Удалённые</span><span id="hdrDelBadge" class="nav-badge" style="display:none;">0</span></button>
      <button onclick="switchTab('media')" data-dtab="media" class="desktop-tab">{ico_media}<span>Медиа</span></button>
      <button onclick="switchTab('summary')" data-dtab="summary" class="desktop-tab">{ico_stats}<span>Сводка</span></button>
    </nav>

    <div class="hdr-right">
      <button id="openPcBtn" onclick="openInBrowser()" class="btn-flat" style="display:none;" title="Открыть панель на весь экран в браузере">↗ В браузер</button>
      {logout_link}
    </div>
  </div>
</header>

<div class="kpi-wrap">
  <div class="kpi-bar">
    <button type="button" class="kpi-cell" onclick="switchTab('chats')" title="Открыть все чаты">
      <span class="kpi-lbl">Сообщений</span>
      <span id="statTotal" class="kpi-val">0</span>
    </button>
    <button type="button" class="kpi-cell" onclick="openEventsKind('deleted')" title="Открыть все удалённые сообщения">
      <span class="kpi-lbl">Удалено</span>
      <span id="statDel" class="kpi-val del">0</span>
    </button>
    <button type="button" class="kpi-cell" onclick="openEventsKind('edited')" title="Открыть все изменённые сообщения">
      <span class="kpi-lbl">Правок</span>
      <span id="statEd" class="kpi-val ed">0</span>
    </button>
    <button type="button" class="kpi-cell" onclick="openEventsKind('ttl')" title="Открыть одноразовые сообщения">
      <span class="kpi-lbl">Однораз.</span>
      <span id="statTtl" class="kpi-val ttl">0</span>
    </button>
  </div>
</div>

<div class="workspace">
  <!-- Chat List -->
  <aside id="chatListView" class="pane sidebar-pane">
    <div class="controls-pad">
      <div class="search-box">
        {ico_search}
        <input id="searchInput" type="search" placeholder="Поиск по имени или тексту..." />
        <button id="clearSearchBtn" type="button" class="clear-btn" style="display:none;" title="Очистить">×</button>
      </div>
      <div class="chips-row">
        <button data-cf="all" class="cf-btn chip active">Все</button>
        <button data-cf="deleted" class="cf-btn chip">Удалённые</button>
        <button data-cf="edited" class="cf-btn chip">Правки</button>
        <button data-cf="ttl" class="cf-btn chip">Однораз.</button>
      </div>
    </div>
    <div id="chatList" class="scroll-area"></div>
  </aside>

  <!-- Chat Thread -->
  <section id="chatThreadView" class="pane main-pane">
    <div class="thread-hdr">
      <div class="thread-row">
        <div class="thread-left">
          <button id="backBtn" onclick="goBackToList()" class="back-only-mobile btn-flat">← Чаты</button>
          <div style="min-width:0;">
            <div id="activeChatTitle" class="thread-title">Выберите диалог</div>
            <div id="activeChatSub" class="thread-sub">Нажмите на чат слева или откройте ленту удалённых сообщений</div>
          </div>
        </div>
        <div id="exportBtns" class="thread-actions" style="display:none;">
          <button id="quickOnlyDelBtn" type="button" class="btn-flat btn-danger-soft" title="Показать только удалённые в этом чате">Удалённые</button>
          <button type="button" onclick="exportChat('txt')" class="btn-flat">TXT</button>
          <button type="button" onclick="exportChat('html')" class="btn-flat">HTML</button>
        </div>
      </div>

      <div class="thread-search-row">
        <div class="search-box">
          {ico_search}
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

      <div class="chips-row">
        <button data-mf="all" class="mf-btn chip active">Все</button>
        <button data-mf="deleted" class="mf-btn chip">Удалённые</button>
        <button data-mf="edited" class="mf-btn chip">Изменённые</button>
        <button data-mf="ttl" class="mf-btn chip">Одноразовые</button>
        <button data-mf="media" class="mf-btn chip">Медиа</button>
      </div>
    </div>

    <div id="messages" class="scroll-area">
      <div class="empty">
        Выберите диалог из списка слева или перейдите во вкладку <b>Удалённые</b>, чтобы сразу просмотреть все удалённые и изменённые сообщения.
        <div class="empty-actions">
          <button class="btn-flat btn-danger-soft" onclick="openEventsKind('deleted')">Открыть удалённые</button>
        </div>
      </div>
    </div>
  </section>

  <!-- Cross-chat Deleted & Intercepted Events Feed -->
  <section id="eventsTabView" class="pane overlay-pane pane-hidden">
    <div class="subbar">
      <div class="chips-row">
        <button data-ev="deleted" class="ev-btn chip active">Удалённые</button>
        <button data-ev="edited" class="ev-btn chip">Изменённые</button>
        <button data-ev="ttl" class="ev-btn chip">Одноразовые</button>
        <button data-ev="all" class="ev-btn chip">Все перехваты</button>
      </div>
      <div class="subbar-right">
        <div class="search-box">
          {ico_search}
          <input id="eventsSearchInput" type="search" placeholder="Поиск по перехватам..." />
        </div>
        <button type="button" class="btn-flat" onclick="lastEventsHash='';loadEventsFeed(true)">Обновить</button>
      </div>
    </div>
    <div class="ev-scroll">
      <div id="eventsFeed" class="ev-list"></div>
    </div>
  </section>

  <!-- Cross-chat Media Tab -->
  <section id="mediaTabView" class="pane overlay-pane pane-hidden">
    <div class="subbar">
      <div class="chips-row">
        <button data-med="all" class="med-btn chip active">Все</button>
        <button data-med="photo" class="med-btn chip">Фото</button>
        <button data-med="video" class="med-btn chip">Видео и кружки</button>
        <button data-med="audio" class="med-btn chip">Аудио / Голос</button>
        <button data-med="doc" class="med-btn chip">Файлы</button>
      </div>
      <button id="mediaOnlySpecialBtn" type="button" class="chip">Только удалённые / TTL</button>
    </div>
    <div id="mediaGrid" class="media-grid"></div>
  </section>

  <!-- Summary & Admin Tab -->
  <section id="summaryTabView" class="pane overlay-pane pane-hidden">
    <div class="summary-scroll">
      {admin_controls_block}
      <div class="sum-card" id="localDeviceCard">
        <h3>Хранение на устройстве</h3>
        <div id="localDeviceBody" style="display:flex;flex-direction:column;gap:8px;font-size:12px;color:var(--muted);"></div>
      </div>
      <div class="sum-card">
        <h3>Облачное хранение медиа</h3>
        <div id="storageCardBody" style="display:flex;flex-direction:column;gap:8px;font-size:12px;color:var(--muted);"></div>
      </div>
      <div class="sum-card">
        <h3>Общая сводка архива</h3>
        <div id="summaryGrid" class="sum-grid"></div>
      </div>
      <div class="sum-card">
        <h3>Диалоги с наибольшим числом перехватов</h3>
        <div id="summaryTopChats" style="display:flex;flex-direction:column;gap:7px;"></div>
      </div>
    </div>
  </section>
</div>

<!-- Flat Docked Mobile Navigation -->
<nav class="mobile-nav" aria-label="Мобильная навигация">
  <button type="button" onclick="switchTab('chats')" data-tab="chats" class="m-tab active">
    {ico_chat}<span>Чаты</span>
  </button>
  <button type="button" onclick="switchTab('events')" data-tab="events" class="m-tab">
    {ico_trash}<span>Удалённые</span>
    <span id="mobDelBadge" class="m-badge" style="display:none;">0</span>
  </button>
  <button type="button" onclick="switchTab('media')" data-tab="media" class="m-tab">
    {ico_media}<span>Медиа</span>
  </button>
  <button type="button" onclick="switchTab('summary')" data-tab="summary" class="m-tab">
    {ico_stats}<span>Сводка</span>
  </button>
</nav>

<div id="toast" class="hide"></div>
<div id="lightbox" class="lightbox" onclick="if(event.target===this)closeLightbox()">
  <div class="lightbox-top">
    <a id="lightboxDl" class="btn-flat" href="#" download>⬇ Скачать</a>
    <button type="button" class="btn-flat" onclick="closeLightbox()">Закрыть (Esc)</button>
  </div>
  <img id="lightboxImg" src="" alt="" />
</div>

<script>
const BOOT = {boot_json};
{_APP_JS}
</script>
</body>
</html>"""


async def start_web_server(config: Config, db: Database, bot: Any = None) -> web.AppRunner:
    """Start the aiohttp web panel server cleanly as an async background runner."""
    app = build_web_app(config, db, bot=bot)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host=config.web_host, port=config.web_port)
    await site.start()
    logger.info("Web panel listening on http://%s:%s", config.web_host, config.web_port)
    return runner

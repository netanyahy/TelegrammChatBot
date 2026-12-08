"""Offline smoke tests for DiaTh DB, Stars allowlist, cloud media streaming, and security."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import tempfile
import time
import urllib.parse as urlparse
from dataclasses import replace as dc_replace
from pathlib import Path
from types import SimpleNamespace

from aiohttp.test_utils import TestClient, TestServer

from bot.banner import render_avatar_jpg, render_status_banner
from bot.config import Config
from bot.db import Database, StoredMessage
from bot.handlers import (
    _admin_edit_user_panel,
    _admin_panel,
    _build_unmute_keyboard,
    _build_welcome_keyboard,
    _parse_stars_payload,
    create_router,
    parse_allow_args,
    parse_mute_args,
    parse_spam_args,
)
from bot.media import MediaInfo, check_media_budget, sanitize_media_ext
from bot.web import build_web_app, create_auth_token, resolve_web_url


def _make_init_data(bot_token: str, user_dict: dict) -> str:
    pairs = {
        "auth_date": str(int(time.time())),
        "query_id": "AAHdF6IQAAAAAN0XohDhrOrc",
        "user": json.dumps(user_dict, separators=(",", ":")),
    }
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    sig = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    pairs["hash"] = sig
    return urlparse.urlencode(pairs)


class _FakeBot:
    """Minimal mock Bot for testing Telegram-cloud on-demand media streaming."""

    async def get_file(self, file_id: str) -> SimpleNamespace:
        if file_id == "cloud_fid_1":
            return SimpleNamespace(file_path="photos/cloud_1.jpg", file_size=12)
        raise FileNotFoundError(file_id)

    async def download_file(self, file_path: str, destination) -> None:
        destination.write(b"\xff\xd8\xff\xe0FAKEJPEG")


async def _run_checks() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        media_dir = root / "media"
        media_dir.mkdir(parents=True, exist_ok=True)
        sample_img = media_dir / "sample.png"
        sample_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)

        cfg = Config(
            bot_token="123456:TEST_TOKEN_FOR_HMAC",
            proxy_url=None,
            brand_name="DiaTh",
            admin_ids=frozenset({999}),
            access_price_stars=15,
            min_server_free_bytes=4 * 1024 * 1024 * 1024,
            cache_stickers=False,
            archive_media_to_cloud=True,
            web_enabled=True,
            web_host="127.0.0.1",
            web_port=8080,
            web_base_url="https://example.trycloudflare.com",
            web_secret="test-secret-key-at-least-32-chars-long",
            web_no_auth=False,
            web_tunnel_log=None,
            base_dir=root,
            db_path=root / "data" / "test.db",
            media_dir=media_dir,
            templates_dir=root / "templates",
        )

        p_off = render_status_banner(cfg.templates_dir / "off.png", cfg.brand_name, connected=False)
        p_on = render_status_banner(
            cfg.templates_dir / "on.png", cfg.brand_name, connected=True, active_connections=1
        )
        p_lock = render_status_banner(
            cfg.templates_dir / "lock.png", cfg.brand_name, connected=False, locked=True, price_stars=15
        )
        p_av = render_avatar_jpg(cfg.templates_dir / "avatar.jpg", cfg.brand_name)
        assert all(p.is_file() and p.stat().st_size > 1000 for p in (p_off, p_on, p_lock, p_av))

        db = Database(cfg.db_path)
        await db.connect()
        try:
            assert await db.has_access(999, None, cfg.admin_ids) is True
            assert await db.has_access(111, "stranger", cfg.admin_ids) is False

            await db.grant_username_access("@FriendUser", added_by=999)
            assert await db.has_access(222, "frienduser", cfg.admin_ids) is True
            assert await db.revoke_user_id(222) is True
            assert await db.has_access(222, "frienduser", cfg.admin_ids) is False

            assert await db.grant_user_access(
                user_id=333,
                username="buyer",
                source="stars",
                stars_paid=15,
                charge_id="chg_test_1",
            ) is True
            assert await db.grant_user_access(
                user_id=333,
                username="buyer",
                source="stars",
                stars_paid=15,
                charge_id="chg_test_1",
            ) is False
            assert await db.has_access(333, "buyer", cfg.admin_ids) is True
            assert await db.get_stars_revenue() == (1, 15)

            await db.upsert_connection("conn_buyer", user_id=333, user_chat_id=333, is_enabled=True, can_reply=True)
            await db.upsert_connection("conn_admin", user_id=999, user_chat_id=999, is_enabled=True, can_reply=True)
            await db.save_message(
                StoredMessage(
                    business_connection_id="conn_buyer",
                    chat_id=202,
                    message_id=1,
                    chat_title="Alice",
                    sender_id=202,
                    sender_name="Alice",
                    sender_username="alice",
                    is_outgoing=False,
                    media_type="photo",
                    text="original caption",
                    file_id="fid_1",
                    file_unique_id="fuid_1",
                    local_path=str(sample_img),
                    has_protected_content=True,
                    message_date=1700000000,
                    media_bytes=sample_img.stat().st_size,
                )
            )
            assert await db.record_edit("conn_buyer", 202, 1, "edited caption", 1700000010) == "original caption"
            assert len(await db.mark_deleted("conn_buyer", 202, [1])) == 1

            # Cloud-offloaded message (no local file, only Telegram cloud file_id)
            await db.save_message(
                StoredMessage(
                    business_connection_id="conn_buyer",
                    chat_id=202,
                    message_id=2,
                    chat_title="Alice",
                    sender_id=202,
                    sender_name="Alice",
                    sender_username="alice",
                    is_outgoing=False,
                    media_type="photo",
                    text="cloud photo",
                    file_id="orig_fid_2",
                    file_unique_id="fuid_2",
                    local_path=None,
                    has_protected_content=False,
                    message_date=1700000100,
                    media_bytes=0,
                )
            )
            await db.update_message_cloud_backup("conn_buyer", 202, 2, "cloud_fid_1", clear_local_path=True)

            # Unsafe .html attachment test
            evil_html = media_dir / "xss.html"
            evil_html.write_text("<script>alert(1)</script>", encoding="utf-8")
            await db.save_message(
                StoredMessage(
                    business_connection_id="conn_buyer",
                    chat_id=202,
                    message_id=9,
                    chat_title="Alice",
                    sender_id=202,
                    sender_name="Alice",
                    sender_username="alice",
                    is_outgoing=False,
                    media_type="document",
                    text="xss.html",
                    file_id="fid_x",
                    file_unique_id="fuid_x",
                    local_path=str(evil_html),
                    has_protected_content=False,
                    message_date=1700000200,
                    media_bytes=evil_html.stat().st_size,
                )
            )

            app = build_web_app(cfg, db, bot=_FakeBot())
            async with TestClient(TestServer(app)) as client:
                r_gate = await client.get("/")
                assert r_gate.status == 200
                gate_html = await r_gate.text()
                assert "LIQUID GLASS" not in gate_html
                assert "backdrop-filter" not in gate_html
                assert (await client.get("/api/chats")).status == 401

                r_bad = await client.post("/api/webapp-auth", json={"init_data": "hash=deadbeef&auth_date=9999999999"})
                assert r_bad.status == 401

                stranger_init = _make_init_data(cfg.bot_token, {"id": 111, "username": "stranger"})
                assert (await client.post("/api/webapp-auth", json={"init_data": stranger_init})).status == 403

                buyer_init = _make_init_data(cfg.bot_token, {"id": 333, "username": "buyer"})
                r_buyer = await client.post("/api/webapp-auth", json={"init_data": buyer_init})
                assert r_buyer.status == 200
                tok = (await r_buyer.json())["token"]

                r_app = await client.get("/", headers={"X-DiaTh-Token": tok})
                assert r_app.status == 200
                app_html = await r_app.text()
                assert "LIQUID GLASS" not in app_html
                assert "backdrop-filter" not in app_html
                assert "#e9d5ff" not in app_html.lower()
                assert "192,132,252" not in app_html.replace(" ", "")
                assert "diath_archive_v1_" in app_html
                assert "indexedDB" in app_html

                cf_log = root / "cf_tunnel.log"
                cf_log.write_text(
                    "INF Requesting https://api.trycloudflare.com/tunnel\n"
                    "INF |  https://boulevard-jelsoft-searches-ties.trycloudflare.com  |\n"
                    + ("INF Registered tunnel connection location=dme05\n" * 13000),
                    encoding="utf-8",
                )
                cf_log.chmod(0o600)
                cf_cfg = dc_replace(cfg, web_base_url="http://127.0.0.1:8080", web_tunnel_log=cf_log)
                assert resolve_web_url(cf_cfg) == "https://boulevard-jelsoft-searches-ties.trycloudflare.com"

                r_chats = await client.get("/api/chats", headers={"X-DiaTh-Token": tok})
                assert r_chats.status == 200
                cjson = await r_chats.json()
                assert len(cjson["chats"]) == 1
                assert cjson["storage"]["unlimited"] is True

                r_mfeed = await client.get("/api/media-feed", headers={"X-DiaTh-Token": tok})
                assert r_mfeed.status == 200
                assert len((await r_mfeed.json())["items"]) == 3

                r_ev = await client.get("/api/events-feed?kind=deleted", headers={"X-DiaTh-Token": tok})
                assert r_ev.status == 200
                ev_items = (await r_ev.json())["items"]
                assert len(ev_items) == 1
                assert ev_items[0]["message_id"] == 1
                assert ev_items[0]["deleted"] is True
                assert len(ev_items[0]["edits"]) == 1

                # Local media download
                r_media = await client.get(f"/api/media/conn_buyer/202/1?t={tok}&download=1")
                assert r_media.status == 200
                assert "attachment" in r_media.headers.get("Content-Disposition", "")
                assert (await r_media.read()).startswith(b"\x89PNG")

                # Telegram-cloud streamed media (zero disk storage)
                r_cloud = await client.get(f"/api/media/conn_buyer/202/2?t={tok}")
                assert r_cloud.status == 200
                assert (await r_cloud.read()).startswith(b"\xff\xd8\xff\xe0FAKEJPEG")

                # HTML file forced to attachment + octet-stream + nosniff
                r_xss = await client.get(f"/api/media/conn_buyer/202/9?t={tok}")
                assert r_xss.status == 200
                assert "attachment" in r_xss.headers.get("Content-Disposition", "")
                assert r_xss.headers.get("Content-Type", "").startswith("application/octet-stream")
                assert r_xss.headers.get("X-Content-Type-Options") == "nosniff"

                # Export TXT / HTML
                r_exp = await client.get("/api/chats/conn_buyer/202/export?format=txt", headers={"X-DiaTh-Token": tok})
                assert r_exp.status == 200
                assert "УДАЛЕНО" in (await r_exp.text())

                # Non-owner isolation
                await db.grant_user_access(user_id=444, username="other", source="manual")
                other_tok = create_auth_token(444, cfg.web_secret)
                assert (await client.get("/api/chats/conn_buyer/202/export", headers={"X-DiaTh-Token": other_tok})).status == 404
                assert (await client.get("/api/media/conn_buyer/202/2", headers={"X-DiaTh-Token": other_tok})).status == 404
                r_other_ev = await client.get("/api/events-feed?kind=deleted", headers={"X-DiaTh-Token": other_tok})
                assert r_other_ev.status == 200
                assert (await r_other_ev.json())["items"] == []

                # Admin sees all chats and malformed owner_id "--123" doesn't 500
                admin_tok = create_auth_token(999, cfg.web_secret)
                r_admin = await client.get("/api/chats?scope=all&owner_id=--123", headers={"X-DiaTh-Token": admin_tok})
                assert r_admin.status == 200
                assert len((await r_admin.json())["chats"]) == 1

                # CSRF on POST /api/browser-link without X-DiaTh-Token
                assert (await client.post("/api/browser-link", cookies={"diath_session": tok})).status == 403

                # /logout invalidates token
                r_lo = await client.get("/logout", headers={"X-DiaTh-Token": tok}, allow_redirects=False)
                assert r_lo.status in (302, 303)
                assert (await client.get("/api/chats", headers={"X-DiaTh-Token": tok})).status == 401

            assert sanitize_media_ext(".html") == ".bin"
            assert sanitize_media_ext(".svg") == ".bin"
            assert check_media_budget(MediaInfo("sticker", "f", "u", 500, ".webp"), 20_000_000, None, 20_000_000_000, 4_000_000_000, cache_stickers=False) == "sticker"
            assert check_media_budget(MediaInfo("photo", "f", "u", 5000, ".jpg"), 20_000_000, None, 3_000_000_000, 4_000_000_000, cache_stickers=False) == "disk_full"
            assert check_media_budget(MediaInfo("photo", "f", "u", 5000, ".jpg"), 20_000_000, None, 20_000_000_000, 4_000_000_000, cache_stickers=False) is None

            assert _parse_stars_payload("diath_access:333", 333) == ("access", 1)
            assert _parse_stars_payload("diath_storage:333:1", 333) is None

            wk = _build_welcome_keyboard("ExampleDiaThBot", is_admin=True, web_url="https://example.app.lhr.life", source_url=cfg.source_url)
            flat_texts = [btn.text for row in wk.inline_keyboard for btn in row]
            assert "💻 Сурсы" in flat_texts
            assert "💾 Память" not in flat_texts
            assert "👑 Админ-панель" not in flat_texts

            router = create_router(cfg, db, {"username": "ExampleDiaThBot"})
            assert router is not None
            assert parse_spam_args(".spam 5 привет мир") == (5, "привет мир")
            assert parse_mute_args(".mute") == (None, None)
            assert parse_mute_args(".mute 5") == (5 * 86400, "5 дн.")
            assert parse_mute_args(".mute 12h") == (12 * 3600, "12 ч.")
            assert parse_mute_args(".mute 30m") == (30 * 60, "30 мин.")
            assert parse_mute_args(".mute 0") is None
            assert parse_mute_args(".mute abc") is None
            assert parse_mute_args(".mutea") is None

            ukb = _build_unmute_keyboard(333, 202, "conn_very_long_business_connection_identifier_1234567890")
            ubtn = ukb.inline_keyboard[0][0]
            assert ubtn.style == "danger"
            assert ubtn.callback_data and len(ubtn.callback_data.encode("utf-8")) <= 64

            await db.upsert_connection("conn_mute_test", 333, 333, True, True, can_delete_all_messages=True)
            c_rec = await db.get_connection("conn_mute_test")
            assert c_rec is not None and c_rec.can_delete_all_messages is True

            await db.set_mute("conn_mute_test", 555, 333, expires_at=int(time.time()) + 3600)
            m_rec = await db.get_active_mute("conn_mute_test", 555)
            assert m_rec is not None

            await db.set_mute("conn_mute_test", 556, 333, expires_at=int(time.time()) - 5)
            assert await db.get_active_mute("conn_mute_test", 556) is None
            assert await db.clear_mute("conn_mute_test", 555) is True
            assert await db.clear_mute("conn_mute_test", 555) is False

            # End-to-end handler flow for .mute / .unmute / Размутить button
            class _FakeMuteBot:
                def __init__(self) -> None:
                    self.deleted: list[tuple[str, list[int]]] = []
                    self.sent: list[dict] = []
                    self.edited: list[dict] = []

                async def delete_business_messages(self, business_connection_id: str, message_ids: list[int]) -> bool:
                    self.deleted.append((business_connection_id, list(message_ids)))
                    return True

                async def send_message(self, chat_id: int, text: str, **kwargs) -> SimpleNamespace:
                    self.sent.append({"chat_id": chat_id, "text": text, **kwargs})
                    return SimpleNamespace(message_id=900 + len(self.sent))

                async def edit_message_text(self, text: str, **kwargs) -> bool:
                    self.edited.append({"text": text, **kwargs})
                    return True

            fake_bot = _FakeMuteBot()
            bm_handler = next(h.callback for h in router.business_message.handlers)
            unmute_cb_handler = router.callback_query.handlers[-1].callback

            from datetime import datetime as _dt
            now_dt = _dt.fromtimestamp(int(time.time()))

            def _fake_msg(conn: str, chat_id: int, mid: int, uid: int, uname: str, msg_text: str) -> SimpleNamespace:
                return SimpleNamespace(
                    business_connection_id=conn,
                    chat=SimpleNamespace(id=chat_id, title=None, first_name="Peer", last_name=None, username=uname),
                    message_id=mid,
                    from_user=SimpleNamespace(id=uid, first_name=uname, last_name=None, username=uname),
                    text=msg_text,
                    caption=None,
                    reply_to_message=None,
                    has_protected_content=False,
                    edit_date=now_dt,
                    date=now_dt,
                    photo=None,
                    video=None,
                    video_note=None,
                    voice=None,
                    audio=None,
                    animation=None,
                    document=None,
                    sticker=None,
                )

            # 1) Owner sends .mute in chat 777 -> command deleted, card with Размутить posted
            await bm_handler(_fake_msg("conn_mute_test", 777, 101, 333, "buyer", ".mute"), fake_bot)
            assert ("conn_mute_test", [101]) in fake_bot.deleted
            assert any("в муте бессрочно" in s["text"] and s.get("reply_markup") for s in fake_bot.sent)

            # 2) Incoming message from muted chat 777 is deleted immediately (even across reconnected conn_id)
            await bm_handler(_fake_msg("conn_mute_test", 777, 102, 777, "peeruser", "привет"), fake_bot)
            assert ("conn_mute_test", [102]) in fake_bot.deleted
            await db.upsert_connection("conn_mute_reconn", 333, 333, True, True, can_delete_all_messages=True)
            await bm_handler(_fake_msg("conn_mute_reconn", 777, 103, 777, "peeruser", "еще раз"), fake_bot)
            assert ("conn_mute_reconn", [103]) in fake_bot.deleted

            # 3) Unmute button rejects non-owner (777) and succeeds for owner (333)
            unmute_cb_data = _build_unmute_keyboard(333, 777, "conn_mute_test").inline_keyboard[0][0].callback_data
            cb_alerts: list[str] = []

            async def _fake_cb_answer(text: str = "", show_alert: bool = False) -> None:
                cb_alerts.append(f"{show_alert}:{text}")

            await unmute_cb_handler(
                SimpleNamespace(
                    from_user=SimpleNamespace(id=777, username="peeruser"),
                    data=unmute_cb_data,
                    message=None,
                    answer=_fake_cb_answer,
                ),
                fake_bot,
            )
            assert await db.get_active_mute("conn_mute_test", 777, owner_user_id=333) is not None
            assert cb_alerts[-1].startswith("True:")

            await unmute_cb_handler(
                SimpleNamespace(
                    from_user=SimpleNamespace(id=333, username="buyer"),
                    data=unmute_cb_data,
                    message=None,
                    answer=_fake_cb_answer,
                ),
                fake_bot,
            )
            assert await db.get_active_mute("conn_mute_test", 777, owner_user_id=333) is None

            # 4) Timed /allow & admin panel expiry editing
            assert parse_allow_args("@friend") == ("@friend", None, None)
            assert parse_allow_args("@friend 7") == ("@friend", 7 * 86400, "7 дн.")
            assert parse_allow_args("12345 12h") == ("12345", 12 * 3600, "12 ч.")
            assert parse_allow_args("@friend 2w") == ("@friend", 14 * 86400, "2 нед.")
            assert parse_allow_args("@friend навсегда") == ("@friend", None, "навсегда")
            assert parse_allow_args("@friend 0") is None

            exp_1h = int(time.time()) + 3600
            await db.grant_username_access("@tempuser", added_by=999, expires_at=exp_1h, set_expiry=True)
            p_entry = await db.get_allowed_entry("name", "tempuser")
            assert p_entry is not None and p_entry.expires_at == exp_1h
            assert await db.has_access(888, "tempuser", cfg.admin_ids) is True
            u_entry = await db.get_allowed_entry("id", 888)
            assert u_entry is not None and u_entry.expires_at == exp_1h

            assert await db.update_access_expiry("id", 888, extend_seconds=86400) is True
            u_ext = await db.get_allowed_entry("id", 888)
            assert u_ext is not None and u_ext.expires_at is not None and u_ext.expires_at >= exp_1h + 86400

            adm_txt, adm_kb = await _admin_panel(db, cfg)
            assert "⏳ до" in adm_txt
            assert any(
                btn.callback_data == "adm:edit:id:888"
                for row in adm_kb.inline_keyboard
                for btn in row
            )
            edit_card = await _admin_edit_user_panel(db, "id", "888")
            assert edit_card is not None and "Доступ пользователя" in edit_card[0]

            adm_cb_handler = next(
                h.callback for h in router.callback_query.handlers if h.callback.__name__ == "cb_admin_edit"
            )
            await adm_cb_handler(
                SimpleNamespace(
                    from_user=SimpleNamespace(id=444, username="other"),
                    data="adm:set:id:888:perm",
                    message=None,
                    answer=_fake_cb_answer,
                )
            )
            assert (await db.get_allowed_entry("id", 888)).expires_at is not None  # non-admin rejected
            await adm_cb_handler(
                SimpleNamespace(
                    from_user=SimpleNamespace(id=999, username="admin"),
                    data="adm:set:id:888:perm",
                    message=None,
                    answer=_fake_cb_answer,
                )
            )
            assert (await db.get_allowed_entry("id", 888)).expires_at is None

            # Expired access automatically revokes & bumps token_version
            v_before = await db.get_token_version(888)
            await db.update_access_expiry("id", 888, expires_at=int(time.time()) - 10)
            assert await db.has_access(888, "tempuser", cfg.admin_ids) is False
            assert await db.get_token_version(888) > v_before
            assert await db.get_allowed_entry("id", 888) is None
        finally:
            await db.close()

    print("ALL_SMOKE_TESTS_PASSED")


if __name__ == "__main__":
    asyncio.run(_run_checks())

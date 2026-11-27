"""Offline smoke tests for DiaTh DB, Stars allowlist, Mini App initData auth, and router."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import tempfile
import time
import urllib.parse as urlparse
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from bot.banner import render_avatar_jpg, render_status_banner
from bot.config import Config, load_config
from bot.db import Database, StoredMessage
from bot.handlers import _build_terms_screen, _build_welcome_keyboard, _parse_stars_payload, _usage_screen, create_router, parse_spam_args
from bot.media import MediaInfo, check_media_budget, sanitize_media_ext
from bot.web import build_web_app, create_auth_token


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
            base_storage_bytes=1024 * 1024 * 1024,
            storage_pack_1gb_stars=10,
            min_server_free_bytes=6 * 1024 * 1024 * 1024,
            admin_unlimited_storage=True,
            cache_stickers=False,
            default_retention_days=45,
            retention_month_days=30,
            retention_month_stars=30,
            retention_max_months=2,
            admin_unlimited_retention=True,
            web_enabled=True,
            web_host="127.0.0.1",
            web_port=8080,
            web_base_url="https://example.trycloudflare.com",
            web_secret="test-secret-key",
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

            await db.grant_user_access(
                user_id=333,
                username="buyer",
                source="stars",
                stars_paid=15,
                charge_id="chg_test_1",
            )
            assert await db.has_access(333, "buyer", cfg.admin_ids) is True
            buyers, revenue = await db.get_stars_revenue()
            assert (buyers, revenue) == (1, 15)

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

            app = build_web_app(cfg, db)
            async with TestClient(TestServer(app)) as client:
                # Gate page loads 200 (zero leaked data), /api/chats blocks unauthenticated (401)
                r_gate = await client.get("/")
                assert r_gate.status == 200
                assert "telegram-web-app.js" in (await r_gate.text())
                assert (await client.get("/api/chats")).status == 401

                # Invalid initData rejected (401)
                r_bad = await client.post("/api/webapp-auth", json={"init_data": "hash=deadbeef&auth_date=9999999999"})
                assert r_bad.status == 401

                # Stranger valid initData rejected as no_access (403)
                stranger_init = _make_init_data(cfg.bot_token, {"id": 111, "username": "stranger"})
                r_stranger = await client.post("/api/webapp-auth", json={"init_data": stranger_init})
                assert r_stranger.status == 403

                # Buyer valid initData succeeds and grants token + chat + media access
                buyer_init = _make_init_data(cfg.bot_token, {"id": 333, "username": "buyer"})
                r_buyer = await client.post("/api/webapp-auth", json={"init_data": buyer_init})
                assert r_buyer.status == 200
                buyer_data = await r_buyer.json()
                assert buyer_data["ok"] is True
                tok = buyer_data["token"]

                r_app = await client.get(f"/?t={tok}")
                assert r_app.status == 200
                app_html = await r_app.text()
                assert "tabSlider" in app_html and "bottom-pill" in app_html

                r_chats = await client.get("/api/chats", headers={"X-DiaTh-Token": tok})
                assert r_chats.status == 200
                chats_json = await r_chats.json()
                assert len(chats_json["chats"]) == 1
                assert chats_json["summary"]["ttl_count"] == 1
                assert chats_json["summary"]["deleted_count"] == 1
                assert chats_json["summary"]["edited_count"] == 1

                r_mfeed = await client.get("/api/media-feed", headers={"X-DiaTh-Token": tok})
                assert r_mfeed.status == 200
                assert len((await r_mfeed.json())["items"]) == 1

                r_media = await client.get(f"/api/media/conn_buyer/202/1?t={tok}&download=1")
                assert r_media.status == 200
                assert "attachment" in r_media.headers.get("Content-Disposition", "")
                assert (await r_media.read()).startswith(b"\x89PNG")

                r_exp_txt = await client.get("/api/chats/conn_buyer/202/export?format=txt", headers={"X-DiaTh-Token": tok})
                assert r_exp_txt.status == 200
                txt_body = await r_exp_txt.text()
                assert "УДАЛЕНО" in txt_body and "original caption" in txt_body

                r_exp_html = await client.get("/api/chats/conn_buyer/202/export?format=html", headers={"X-DiaTh-Token": tok})
                assert r_exp_html.status == 200
                assert "edited caption" in (await r_exp_html.text())

                # Non-owner allowed user cannot export buyer's chat
                await db.grant_user_access(user_id=444, username="other", source="manual")
                other_tok = create_auth_token(444, cfg.web_secret)
                assert (await client.get("/api/chats/conn_buyer/202/export", headers={"X-DiaTh-Token": other_tok})).status == 404

                # Admin sees all chats in scope=all
                admin_tok = create_auth_token(999, cfg.web_secret)
                r_admin = await client.get("/api/chats?scope=all", headers={"X-DiaTh-Token": admin_tok})
                assert r_admin.status == 200
                assert len((await r_admin.json())["chats"]) == 1

            # Storage quota, idempotent Stars expansion, budget guard, and cleanup tests
            normal_img = media_dir / "normal.png"
            normal_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x01" * 100)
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
                    text="normal photo",
                    file_id="fid_2",
                    file_unique_id="fuid_2",
                    local_path=str(normal_img),
                    has_protected_content=False,
                    message_date=1700000100,
                    media_bytes=normal_img.stat().st_size,
                )
            )
            st0 = await db.get_storage_status(333, cfg.base_storage_bytes, is_unlimited=False)
            assert st0["used_bytes"] == sample_img.stat().st_size + normal_img.stat().st_size
            assert st0["quota_bytes"] == cfg.base_storage_bytes
            assert await db.add_storage_quota(333, 1024**3, stars_paid=10, charge_id="stg_1") is True
            assert await db.add_storage_quota(333, 1024**3, stars_paid=10, charge_id="stg_1") is False
            st1 = await db.get_storage_status(333, cfg.base_storage_bytes, is_unlimited=False)
            assert st1["quota_bytes"] == 2 * 1024**3
            assert await db.get_storage_revenue() == (1, 10)

            assert check_media_budget(MediaInfo("sticker", "f", "u", 500, ".webp"), 20_000_000, 100_000, 20_000_000_000, 6_000_000_000, cache_stickers=False) == "sticker"
            assert check_media_budget(MediaInfo("photo", "f", "u", 5000, ".jpg"), 20_000_000, 1000, 20_000_000_000, 6_000_000_000, cache_stickers=False) == "quota_exceeded"
            assert check_media_budget(MediaInfo("photo", "f", "u", 5000, ".jpg"), 20_000_000, 100_000, 5_000_000_000, 6_000_000_000, cache_stickers=False) == "disk_full"
            assert check_media_budget(MediaInfo("photo", "f", "u", 5000, ".jpg"), 20_000_000, 100_000, 20_000_000_000, 6_000_000_000, cache_stickers=False) is None

            async with TestClient(TestServer(app)) as client2:
                r_c2 = await client2.get("/api/chats", headers={"X-DiaTh-Token": tok})
                assert r_c2.status == 200
                j2 = await r_c2.json()
                assert j2["storage"]["quota_bytes"] == 2 * 1024**3
                r_cl = await client2.post("/api/storage/cleanup", headers={"X-DiaTh-Token": tok})
                assert r_cl.status == 200
                jcl = await r_cl.json()
                assert jcl["removed"] == 1
                assert not normal_img.exists()
                assert sample_img.exists()

            # 45-day retention + 2-month max Stars extension + admin exemption tests
            st_r0 = await db.get_storage_status(333, cfg.base_storage_bytes)
            assert st_r0["retention_days"] == 45
            assert st_r0["can_extend_retention"] is True

            # 1st month (+30d)
            u1 = await db.extend_retention(333, add_days=30, max_days=60, stars_paid=30, charge_id="ret_1")
            assert u1 is not None
            # Duplicate charge_id rejected
            assert await db.extend_retention(333, add_days=30, max_days=60, stars_paid=30, charge_id="ret_1") is None
            # 2nd month (+30d -> ~60d total), then 3rd month blocked by 2-month cap
            st_r1 = await db.get_storage_status(333, cfg.base_storage_bytes)
            assert st_r1["can_extend_retention"] is True
            u2 = await db.extend_retention(333, add_days=30, max_days=60, stars_paid=30, charge_id="ret_2")
            assert u2 is not None
            st_r2 = await db.get_storage_status(333, cfg.base_storage_bytes)
            assert st_r2["can_extend_retention"] is False
            assert await db.extend_retention(333, add_days=30, max_days=60, stars_paid=30, charge_id="ret_3") is None

            # Verify purge skips admin (999) and active retention user (333), but purges expired user (555)
            await db.grant_user_access(user_id=555, username="expuser", source="manual")
            await db.upsert_connection("conn_exp", user_id=555, user_chat_id=555, is_enabled=True, can_reply=True)
            old_img = media_dir / "old_555.png"
            old_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x02" * 64)
            old_ts = int(time.time()) - 50 * 86400
            fresh_ts = int(time.time()) - 5 * 86400
            await db.save_message(
                StoredMessage("conn_exp", 700, 1, "OldChat", 700, "Bob", "bob", False, "photo", "old", "f1", "u1", str(old_img), False, old_ts, media_bytes=old_img.stat().st_size)
            )
            await db.record_edit("conn_exp", 700, 1, "old v2", old_ts + 10)
            await db.save_message(
                StoredMessage("conn_exp", 700, 2, "OldChat", 700, "Bob", "bob", False, "text", "fresh", None, None, None, False, fresh_ts)
            )
            await db.save_message(
                StoredMessage("conn_admin", 800, 1, "AdminOld", 800, "Boss", None, False, "text", "admin old", None, None, None, False, old_ts)
            )
            purged_msgs, purged_files, _ = await db.purge_expired_messages(45, exempt_user_ids=cfg.admin_ids)
            assert purged_msgs == 1 and purged_files == 1
            assert not old_img.exists()
            assert await db.get_message("conn_exp", 700, 1) is None
            assert await db.get_message("conn_exp", 700, 2) is not None
            assert await db.get_message("conn_admin", 800, 1) is not None
            assert await db.get_message("conn_buyer", 202, 1) is not None

            # Security regression checks: extension sanitization, Stars payload validation, HTML media safety, CSRF, token revocation
            assert sanitize_media_ext(".html") == ".bin"
            assert sanitize_media_ext(".svg") == ".bin"
            assert sanitize_media_ext(".jpg") == ".jpg"

            assert _parse_stars_payload("diath_access:333", 333) == ("access", 1)
            assert _parse_stars_payload("diath_access:999", 333) is None
            assert _parse_stars_payload("diath_storage:333:99", 333) is None
            assert _parse_stars_payload("weird_payload", 333) is None

            # Idempotent access grant per charge_id
            assert await db.grant_user_access(333, "buyer", source="stars", stars_paid=15, charge_id="chg_test_1") is False

            # HTML file in media_dir must be forced attachment + application/octet-stream + nosniff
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
            async with TestClient(TestServer(app)) as sec_client:
                r_xss = await sec_client.get(f"/api/media/conn_buyer/202/9?t={tok}")
                assert r_xss.status == 200
                assert "attachment" in r_xss.headers.get("Content-Disposition", "")
                assert r_xss.headers.get("Content-Type", "").startswith("application/octet-stream")
                assert r_xss.headers.get("X-Content-Type-Options") == "nosniff"
                assert "sandbox" in r_xss.headers.get("Content-Security-Policy", "")

                # Cookie-only CSRF on POST /api/storage/cleanup must return 403
                r_csrf = await sec_client.post(
                    "/api/storage/cleanup",
                    cookies={"diath_session": tok},
                )
                assert r_csrf.status == 403

                # Malformed owner_id "--123" must not 500
                r_own = await sec_client.get("/api/chats?scope=all&owner_id=--123", headers={"X-DiaTh-Token": admin_tok})
                assert r_own.status == 200

                # /logout invalidates active token immediately
                r_lo = await sec_client.get("/logout", headers={"X-DiaTh-Token": tok}, allow_redirects=False)
                assert r_lo.status in (302, 303)
                r_after_lo = await sec_client.get("/api/chats", headers={"X-DiaTh-Token": tok})
                assert r_after_lo.status == 401

            assert st_r0["oldest_message_date"] > 0
            u_text, u_kb = await _usage_screen(db, 333, cfg)
            assert "Использование DiaTh" in u_text
            assert len(u_kb.inline_keyboard) == 3
            assert u_kb.inline_keyboard[0][0].style == "success"
            assert u_kb.inline_keyboard[1][0].style == "primary"
            assert u_kb.inline_keyboard[2][0].style is None
            assert u_kb.inline_keyboard[2][0].callback_data == "usage:close"

            assert await db.has_accepted_terms(333) is False
            await db.accept_terms(333)
            assert await db.has_accepted_terms(333) is True
            t_msg, t_kb = _build_terms_screen(cfg)
            assert "Open Source" in t_msg and "бургеры" in t_msg and "автобусе" in t_msg
            assert t_kb.inline_keyboard[0][0].callback_data == "terms:accept"

            wk = _build_welcome_keyboard("ExampleDiaThBot", is_admin=True, web_url="https://example.app.lhr.life", source_url=cfg.source_url)
            flat_texts = [btn.text for row in wk.inline_keyboard for btn in row]
            assert "💻 Сурсы" in flat_texts
            assert "👑 Админ-панель" not in flat_texts
            assert wk.inline_keyboard[-1] == [btn for btn in wk.inline_keyboard[-1] if btn.text == "📱 Открыть архив в Telegram"]

            router = create_router(cfg, db, {"username": "ExampleDiaThBot"})
            assert router is not None
            assert parse_spam_args(".spam 5 привет мир") == (5, "привет мир")
        finally:
            await db.close()

    print("ALL_SMOKE_TESTS_PASSED")


if __name__ == "__main__":
    asyncio.run(_run_checks())
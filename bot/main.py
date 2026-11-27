"""Entrypoint for the DiaTh Telegram Business bot and web panel."""

from __future__ import annotations

import asyncio
import datetime as dt
import html
import logging
import sys

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.enums import ParseMode
from aiogram.types import (
    BotCommand,
    BotCommandScopeChat,
    FSInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InputProfilePhotoStatic,
    MenuButtonWebApp,
    WebAppInfo,
)
from aiohttp import web

from .banner import render_avatar_jpg
from .config import Config, load_config
from .db import Database
from .handlers import create_router
from .web import resolve_web_url, start_web_server

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

ALLOWED_UPDATES = [
    "message",
    "callback_query",
    "pre_checkout_query",
    "business_connection",
    "business_message",
    "edited_business_message",
    "deleted_business_messages",
]


async def _sync_bot_profile(bot: Bot, config: Config) -> None:
    """Update bot display name, descriptions, commands, and avatar via Bot API."""
    try:
        current_name = await bot.get_my_name()
        if current_name.name != config.brand_name:
            await bot.set_my_name(name=config.brand_name)
            logger.info("Updated bot display name to %r", config.brand_name)
    except Exception as exc:
        logger.warning("Could not update bot name: %s", exc)

    try:
        await bot.set_my_short_description(
            short_description=f"{config.brand_name} — защита диалогов, удалённых и одноразовых сообщений."
        )
        await bot.set_my_description(
            description=(
                f"{config.brand_name} перехватывает удалённые и изменённые сообщения, "
                "сохраняет одноразовые фото/видео, кружки, голосовые и файлы в Telegram Business."
            )
        )
    except Exception as exc:
        logger.warning("Could not update bot descriptions: %s", exc)

    avatar_marker = config.templates_dir / ".avatar_synced_v1"
    if not avatar_marker.exists():
        try:
            avatar_path = render_avatar_jpg(config.templates_dir / "avatar.jpg", config.brand_name)
            await bot.set_my_profile_photo(
                photo=InputProfilePhotoStatic(photo=FSInputFile(avatar_path))
            )
            avatar_marker.write_text(config.brand_name, encoding="utf-8")
            logger.info("Updated bot profile photo.")
        except Exception as exc:
            logger.warning("Could not update bot profile photo: %s", exc)

    user_commands = [
        BotCommand(command="start", description="Главный экран и статус"),
        BotCommand(command="web", description="Веб-панель с архивом чатов"),
        BotCommand(command="command", description="Список команд DiaTh"),
        BotCommand(command="status", description="Статус Telegram Business"),
        BotCommand(command="stats", description="Статистика диалогов"),
        BotCommand(command="usage", description="Использование ГБ и дни до удаления"),
        BotCommand(command="storage", description="Хранилище и покупка +1 ГБ"),
        BotCommand(command="settings", description="Настройки перехвата"),
    ]
    await bot.set_my_commands(user_commands)

    admin_commands = [
        *user_commands,
        BotCommand(command="admin", description="Админ-панель и список доступа"),
        BotCommand(command="allow", description="Выдать доступ: /allow ID или @user"),
        BotCommand(command="deny", description="Забрать доступ: /deny ID или @user"),
        BotCommand(command="addgb", description="Выдать ГБ: /addgb ID GB"),
        BotCommand(command="adddays", description="Продлить срок: /adddays ID дн"),
    ]
    for admin_id in config.admin_ids:
        try:
            await bot.set_my_commands(
                admin_commands,
                scope=BotCommandScopeChat(chat_id=admin_id),
            )
        except Exception as exc:
            logger.warning("Could not set admin commands for %s: %s", admin_id, exc)

async def _sync_menu_button(bot: Bot, config: Config, last_url: str = "") -> str:
    """Update Telegram Mini App menu button when an HTTPS tunnel URL appears or changes."""
    if not (config.web_enabled and not config.web_no_auth):
        return last_url
    web_url = resolve_web_url(config)
    if not web_url.startswith("https://") or web_url == last_url:
        return last_url
    try:
        await bot.set_chat_menu_button(
            menu_button=MenuButtonWebApp(
                text="Архив",
                web_app=WebAppInfo(url=web_url),
            )
        )
        logger.info("Set Telegram Mini App menu button to %s", web_url)
        return web_url
    except Exception as exc:
        logger.warning("Could not set MenuButtonWebApp: %s", exc)
        return last_url


async def _watch_menu_button_url(bot: Bot, config: Config, initial_url: str) -> None:
    """Keep MenuButtonWebApp aligned with rotating tunnel URLs."""
    last_url = initial_url
    while True:
        await asyncio.sleep(5)
        last_url = await _sync_menu_button(bot, config, last_url)


async def _retention_cleanup_loop(bot: Bot, db: Database, config: Config) -> None:
    """Periodically purge messages/media older than default_retention_days and warn expiring passes."""
    await asyncio.sleep(30)
    exempt = config.admin_ids if config.admin_unlimited_retention else frozenset()
    while True:
        try:
            del_msgs, del_files, freed = await db.purge_expired_messages(
                retention_days=config.default_retention_days,
                exempt_user_ids=exempt,
                media_dir=config.media_dir,
            )
            if del_msgs or del_files:
                logger.info(
                    "Retention cleanup (>%sd): removed %s messages, %s files (%s bytes)",
                    config.default_retention_days,
                    del_msgs,
                    del_files,
                    freed,
                )

            expiring = await db.list_expiring_retention_passes(within_sec=3 * 86400)
            for item in expiring:
                until_str = dt.datetime.fromtimestamp(item["retention_until"]).strftime("%d.%m.%Y")
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text=f"⏳ Продлить +1 мес · {config.retention_month_stars} ⭐️",
                                style="primary",
                                callback_data="buy_retention:1",
                            )
                        ]
                    ]
                )
                try:
                    await bot.send_message(
                        item["user_chat_id"],
                        f"⏳ <b>Срок защиты архива {html.escape(config.brand_name)} истекает {until_str}</b>\n\n"
                        f"<blockquote>После окончания срока сообщения и фото старше <b>{config.default_retention_days} дней</b> "
                        f"будут удалены автоматически. Продлите защиту на +1 месяц за {config.retention_month_stars} ⭐️.</blockquote>",
                        parse_mode=ParseMode.HTML,
                        reply_markup=kb,
                    )
                except Exception as exc:
                    logger.warning("Failed sending retention reminder to %s: %s", item["user_id"], exc)
        except Exception as exc:
            logger.warning("Retention cleanup iteration failed: %s", exc)
        await asyncio.sleep(21600)


async def run_bot() -> None:
    """Initialize DB, optional web server, bot session, profile, and start polling."""
    config = load_config()
    db = Database(config.db_path)
    await db.connect()

    web_runner: web.AppRunner | None = None
    if config.web_enabled:
        web_runner = await start_web_server(config, db)

    session = AiohttpSession(proxy=config.proxy_url) if config.proxy_url else AiohttpSession()
    bot = Bot(
        token=config.bot_token,
        session=session,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )

    bot_username_ref: dict[str, str] = {"username": ""}
    menu_watcher: asyncio.Task[None] | None = None
    retention_watcher: asyncio.Task[None] | None = None
    try:
        while True:
            try:
                me = await bot.get_me()
                break
            except Exception as exc:
                logger.warning(
                    "Telegram API unreachable (%s). Retrying in 15s...",
                    exc,
                )
                await asyncio.sleep(15)

        bot_username_ref["username"] = me.username or ""
        logger.info("Authenticated as @%s (id=%s)", me.username, me.id)

        await _sync_bot_profile(bot, config)

        last_menu_url = ""
        if config.web_enabled and not config.web_no_auth:
            for _ in range(8):
                last_menu_url = await _sync_menu_button(bot, config, last_menu_url)
                if last_menu_url:
                    break
                await asyncio.sleep(1)
            if not config.web_base_url.startswith("https://"):
                menu_watcher = asyncio.create_task(_watch_menu_button_url(bot, config, last_menu_url))

        retention_watcher = asyncio.create_task(_retention_cleanup_loop(bot, db, config))

        dp = Dispatcher()
        dp.include_router(create_router(config, db, bot_username_ref))

        logger.info("Starting polling (proxy=%s)...", config.proxy_url or "direct")
        await dp.start_polling(bot, allowed_updates=ALLOWED_UPDATES)
    finally:
        if menu_watcher is not None:
            menu_watcher.cancel()
            await asyncio.gather(menu_watcher, return_exceptions=True)
        if retention_watcher is not None:
            retention_watcher.cancel()
            await asyncio.gather(retention_watcher, return_exceptions=True)
        await bot.session.close()
        if web_runner is not None:
            await web_runner.cleanup()
        await db.close()


def main() -> None:
    try:
        asyncio.run(run_bot())
    except (KeyboardInterrupt, SystemExit):
        logger.info("Bot stopped.")


if __name__ == "__main__":
    main()

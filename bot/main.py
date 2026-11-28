"""Entrypoint for the DiaTh Telegram Business bot and web panel."""

from __future__ import annotations

import asyncio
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
        BotCommand(command="settings", description="Настройки перехвата"),
    ]
    await bot.set_my_commands(user_commands)

    admin_commands = [
        *user_commands,
        BotCommand(command="admin", description="Админ-панель и список доступа"),
        BotCommand(command="allow", description="Выдать доступ: /allow ID или @user"),
        BotCommand(command="deny", description="Забрать доступ: /deny ID или @user"),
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


async def run_bot() -> None:
    """Initialize DB, bot session, optional web server, profile, and start polling."""
    config = load_config()
    db = Database(config.db_path)
    await db.connect()

    session = AiohttpSession(proxy=config.proxy_url) if config.proxy_url else AiohttpSession()
    bot = Bot(
        token=config.bot_token,
        session=session,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )

    web_runner: web.AppRunner | None = None
    if config.web_enabled:
        web_runner = await start_web_server(config, db, bot=bot)

    bot_username_ref: dict[str, str] = {"username": ""}
    menu_watcher: asyncio.Task[None] | None = None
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

        dp = Dispatcher()
        dp.include_router(create_router(config, db, bot_username_ref))

        logger.info("Starting polling (proxy=%s)...", config.proxy_url or "direct")
        await dp.start_polling(bot, allowed_updates=ALLOWED_UPDATES)
    finally:
        if menu_watcher is not None:
            menu_watcher.cancel()
            await asyncio.gather(menu_watcher, return_exceptions=True)
        if web_runner is not None:
            await web_runner.cleanup()
        await bot.session.close()
        await db.close()


def main() -> None:
    try:
        asyncio.run(run_bot())
    except (KeyboardInterrupt, SystemExit):
        logger.info("Bot stopped.")


if __name__ == "__main__":
    main()

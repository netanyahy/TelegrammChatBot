"""Bot handlers for DiaTh private UI, Stars paywall, admin allowlist, and Business events."""

from __future__ import annotations

import asyncio
import hashlib
import html
import logging
import re
import shutil
import time
from datetime import datetime
from pathlib import Path

from aiogram import Bot, F, Router
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.filters import Command, CommandStart
from aiogram.types import (
    BusinessConnection,
    BusinessMessagesDeleted,
    CallbackQuery,
    CopyTextButton,
    FSInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    LabeledPrice,
    Message,
    MessageOriginUser,
    PreCheckoutQuery,
    User,
    WebAppInfo,
)

from .banner import render_status_banner
from .config import Config
from .db import Database, StoredMessage, UserSettings
from .media import DownloadResult, download_media_locally, extract_media_info, get_user_download_lock, send_saved_media
from .web import create_auth_token, resolve_web_url

logger = logging.getLogger(__name__)

MAX_SPAM_COUNT = 20
_MAX_MUTE_DAYS = 3650
_ANTIMUTE_NOTICE_COOLDOWN_SEC = 15.0
_antimute_notice_ts: dict[tuple[str, int], float] = {}
_MUTE_DUR_RE = re.compile(r"^(\d+)\s*([dhmдчм])?$", re.IGNORECASE)
_AMUTE_PM_RE = re.compile(r"^\.(?:amute)(?:\s+(?:on|off|вкл|выкл))?$", re.IGNORECASE)

MEDIA_LABELS: dict[str, str] = {
    "text": "💬 Текст",
    "photo": "🖼 Фото",
    "video": "🎬 Видео",
    "video_note": "⭕ Кружок",
    "voice": "🎤 Голосовое",
    "audio": "🎵 Аудио",
    "animation": "🎞 GIF",
    "document": "📎 Документ",
    "sticker": "🧩 Стикер",
}


def _parse_int(raw: str) -> int | None:
    try:
        return int(raw.strip())
    except (ValueError, TypeError):
        return None


def _parse_stars_payload(payload: str, expected_uid: int) -> tuple[str, int] | None:
    """Strictly validate Stars invoice payload and user binding."""
    parts = (payload or "").strip().split(":")
    if len(parts) == 2 and parts[0] == "diath_access":
        p_uid = _parse_int(parts[1])
        if p_uid == expected_uid:
            return ("access", 1)
        return None
    return None


def parse_spam_args(raw_text: str, reply_text: str | None = None) -> tuple[int, str] | None:
    """Parse '.spam <count> <message>' into (count, text), or None if invalid."""
    parts = raw_text.strip().split(maxsplit=2)
    if len(parts) < 2:
        return None
    try:
        count = int(parts[1])
    except ValueError:
        return None
    if not (1 <= count <= MAX_SPAM_COUNT):
        return None
    body = parts[2].strip() if len(parts) >= 3 else (reply_text or "").strip()
    if not body:
        return None
    return count, body[:4096]


def parse_mute_args(raw_text: str) -> tuple[bool, int | None, str | None] | None:
    """Parse '.mute [duration]' or '.mutea [duration]' into (strong, seconds, label)."""
    parts = raw_text.strip().split()
    if not parts:
        return None
    cmd = parts[0].lower()
    if cmd not in {".mute", ".mutea"}:
        return None
    strong = cmd == ".mutea"
    if len(parts) == 1:
        return strong, None, None
    if len(parts) > 2:
        return None
    m = _MUTE_DUR_RE.match(parts[1])
    if not m:
        return None
    val = int(m.group(1))
    unit = (m.group(2) or "d").lower()
    if val <= 0:
        return None
    if unit in {"d", "д"}:
        if val > _MAX_MUTE_DAYS:
            return None
        return strong, val * 86400, f"{val} дн."
    if unit in {"h", "ч"}:
        if val > _MAX_MUTE_DAYS * 24:
            return None
        return strong, val * 3600, f"{val} ч."
    if unit in {"m", "м"}:
        if val > _MAX_MUTE_DAYS * 24 * 60:
            return None
        return strong, val * 60, f"{val} мин."
    return None


def _conn_hash(conn_id: str) -> str:
    return hashlib.sha256(conn_id.encode("utf-8")).hexdigest()[:8]


def _build_unmute_keyboard(owner_user_id: int, chat_id: int, conn_id: str) -> InlineKeyboardMarkup:
    cb = f"unmute:{owner_user_id}:{chat_id}:{_conn_hash(conn_id)}"
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🔇 Размутить",
                    style="danger",
                    callback_data=cb,
                )
            ]
        ]
    )


def _build_mute_notice_html(
    strong: bool, duration_label: str | None, expires_at: int | None
) -> str:
    if strong:
        if duration_label and expires_at is not None:
            return (
                f"🛡 <b>Ваш собеседник в усиленном муте на {duration_label}.</b>\n"
                f"До {_format_dt(expires_at)} он не сможет писать (включая Анти Мут и правки), "
                "бот будет удалять его сообщения."
            )
        return (
            "🛡 <b>Ваш собеседник в усиленном муте бессрочно.</b>\n"
            "Он больше не сможет писать (включая Анти Мут и правки), бот будет удалять его сообщения."
        )
    if duration_label and expires_at is not None:
        return (
            f"🔇 <b>Ваш собеседник в муте на {duration_label}.</b>\n"
            f"До {_format_dt(expires_at)} бот будет удалять его сообщения."
        )
    return (
        "🔇 <b>Ваш собеседник в муте бессрочно.</b>\n"
        "Он больше не сможет писать, бот будет удалять его сообщения."
    )


def _format_user(user: User | None, fallback_name: str = "Неизвестный") -> tuple[str, str | None]:
    if user is None:
        return fallback_name, None
    name = " ".join(part for part in (user.first_name, user.last_name) if part).strip()
    if not name:
        name = user.username or f"ID {user.id}"
    return name, user.username


def _format_chat_title(msg: Message) -> str:
    chat = msg.chat
    if chat.title:
        return chat.title
    parts = [p for p in (chat.first_name, chat.last_name) if p]
    if parts:
        return " ".join(parts)
    if chat.username:
        return f"@{chat.username}"
    return f"Чат {chat.id}"


def _format_dt(ts: int) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M:%S")


def _sender_display(name: str, username: str | None) -> str:
    safe_name = html.escape(name)
    if username:
        return f"{safe_name} (@{html.escape(username)})"
    return safe_name


def _build_paywall_keyboard(price_stars: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"⭐️ Купить доступ — {price_stars} Stars",
                    style="primary",
                    callback_data="buy:stars",
                )
            ]
        ]
    )


def _build_welcome_keyboard(
    bot_username: str,
    is_admin: bool = False,
    web_url: str = "",
    source_url: str = "",
) -> InlineKeyboardMarkup:
    copy_target = f"@{bot_username}" if bot_username else "DiaTh"
    web_btn = (
        InlineKeyboardButton(
            text="📱 Открыть архив в Telegram",
            style="primary",
            web_app=WebAppInfo(url=web_url),
        )
        if web_url.startswith("https://")
        else InlineKeyboardButton(text="🌐 Веб-панель (архив чатов)", callback_data="menu:web")
    )
    info_row: list[InlineKeyboardButton] = [
        InlineKeyboardButton(text="⌘ Команды", callback_data="menu:commands"),
    ]
    if source_url.startswith("https://"):
        info_row.append(InlineKeyboardButton(text="💻 Сурсы", url=source_url))

    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text="📋 Скопировать @",
                style="success",
                copy_text=CopyTextButton(text=copy_target),
            ),
            InlineKeyboardButton(
                text="⚙️ Подключить",
                style="primary",
                url="tg://settings",
            ),
        ],
        [
            InlineKeyboardButton(text="📊 Статистика", callback_data="menu:stats"),
            InlineKeyboardButton(text="🎛 Настройки", callback_data="menu:settings"),
        ],
        info_row,
        [web_btn],
    ]
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _build_settings_keyboard(s: UserSettings) -> InlineKeyboardMarkup:
    def mark(val: bool) -> str:
        return "🟢" if val else "⚪️"

    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"{mark(s.notify_deleted)} Лог удалённых сообщений",
                    callback_data="toggle:notify_deleted",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{mark(s.notify_edited)} Лог изменённых сообщений",
                    callback_data="toggle:notify_edited",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{mark(s.auto_save_protected)} Автосейв одноразовых медиа",
                    callback_data="toggle:auto_save_protected",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{mark(s.ignore_own_actions)} Игнорировать свои удаления/правки",
                    callback_data="toggle:ignore_own_actions",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{mark(s.antimute_enabled)} 🔴 Анти Мут (внутри DiaTh)",
                    callback_data="toggle:antimute_enabled",
                )
            ],
            [
                InlineKeyboardButton(text="📊 Статистика", callback_data="menu:stats"),
                InlineKeyboardButton(text="⌘ Команды", callback_data="menu:commands"),
            ],
        ]
    )


def _build_panel_nav_keyboard(is_admin: bool = False) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📡 Статус", callback_data="menu:status"),
                InlineKeyboardButton(text="📊 Статистика", callback_data="menu:stats"),
            ],
            [
                InlineKeyboardButton(text="🎛 Настройки", callback_data="menu:settings"),
                InlineKeyboardButton(text="⌘ Команды", callback_data="menu:commands"),
            ],
        ]
    )


def _commands_text(brand: str) -> str:
    safe_brand = html.escape(brand)
    return (
        f"⌘ <b>Команды {safe_brand}</b>\n\n"
        "<b>Управление в этом чате:</b>\n"
        "<blockquote>"
        "/start — Главный экран и быстрая привязка\n"
        "/web — Веб-панель со всеми чатами и удалёнками\n"
        "/status — Состояние подключения Telegram Business\n"
        "/stats — Сводка по перехваченным событиям\n"
        "/settings — Переключатели логов и автосейва\n"
        "/amute — Вкл/выкл режим Анти Мут\n"
        "/command — Справка по командам"
        "</blockquote>\n\n"
        "<b>Скрытые команды в ваших диалогах:</b>\n"
        "<blockquote>"
        "<code>.save</code> <i>(ответом на сообщение)</i> — мгновенно переслать фото, видео, кружок или одноразовое медиа сюда\n"
        "<code>.info</code> — отправить карточку собеседника и Chat ID\n"
        "<code>.stats</code> — статистика переписки по конкретному диалогу\n"
        "<code>.spam &lt;N&gt; &lt;текст&gt;</code> — отправить сообщение N раз (до 20)\n"
        "<code>.mute</code> / <code>.mute &lt;дни|12h|30m&gt;</code> — мут собеседника (удаление входящих) с кнопкой «Размутить»\n"
        "<code>.mutea</code> / <code>.mutea &lt;дни&gt;</code> — усиленный мут (бьёт через Анти Мут и удаляет правки)\n"
        "<code>.unmute</code> — снять мут с собеседника\n"
        "<code>.amute</code> — вкл/выкл режим Анти Мут (защита от обычного <code>.mute</code> внутри DiaTh)"
        "</blockquote>"
    )


async def _status_text(db: Database, user_id: int) -> str:
    conns = await db.get_user_connections(user_id)
    if not conns:
        return (
            "📡 <b>Подключение не найдено</b>\n\n"
            "<blockquote>Откройте <b>Настройки → Telegram Business → Чат-боты</b> "
            "и вставьте username этого бота.</blockquote>"
        )
    lines = ["📡 <b>Статус Telegram Business</b>\n"]
    for c in conns:
        state = "🟢 Активен" if c.is_enabled else "🔴 Отключён"
        reply_perm = "разрешены" if c.can_reply else "запрещены"
        del_perm = "разрешено" if c.can_delete_all_messages else "не подтверждено"
        lines.append(
            f"<blockquote>{state}\n"
            f"ID: <code>{html.escape(c.connection_id)}</code>\n"
            f"Ответы в чатах: <b>{reply_perm}</b>\n"
            f"Удаление сообщений: <b>{del_perm}</b></blockquote>"
        )
    return "\n".join(lines)


async def _stats_text(db: Database, user_id: int, brand: str) -> str:
    st = await db.get_stats(user_id)
    return (
        f"📊 <b>Аналитика {html.escape(brand)}</b>\n\n"
        "<blockquote>"
        f"💬 Диалогов под защитой: <b>{st['chats']}</b>\n"
        f"📨 Сообщений в архиве: <b>{st['total']}</b>\n"
        f"🎥 Медиафайлов сохранено: <b>{st['media']}</b>\n"
        f"✏️ Правок зафиксировано: <b>{st['edited']}</b>\n"
        f"🗑 Удалений перехвачено: <b>{st['deleted']}</b>"
        "</blockquote>"
    )


def _fmt_bytes(num_bytes: int) -> str:
    gb = 1024 * 1024 * 1024
    mb = 1024 * 1024
    if num_bytes >= gb:
        return f"{num_bytes / gb:.2f} ГБ"
    if num_bytes >= mb:
        return f"{num_bytes / mb:.1f} МБ"
    return f"{max(0, num_bytes // 1024)} КБ"


def _progress_bar(percent: float, width: int = 10) -> str:
    filled = max(0, min(width, round(percent / 100.0 * width)))
    return "█" * filled + "░" * (width - filled)


async def _admin_panel(
    db: Database, config: Config
) -> tuple[str, InlineKeyboardMarkup]:
    users, pending_names = await db.list_allowed()
    buyers, revenue = await db.get_stars_revenue()

    admins_str = ", ".join(f"<code>{aid}</code>" for aid in sorted(config.admin_ids)) or "не заданы"
    lines = [
        f"👑 <b>Админ-панель {html.escape(config.brand_name)}</b>\n",
        "<blockquote>"
        f"🔑 Админы: {admins_str}\n"
        f"💰 Цена доступа: <b>{config.access_price_stars} ⭐️</b>\n"
        f"🧾 Оплат доступа: <b>{buyers}</b> (итого <b>{revenue} ⭐️</b>)\n"
        "☁️ Режим хранения: <b>без лимитов</b> (медиа в облаке Telegram)\n"
        f"👥 Пользователей с доступом: <b>{len(users) + len(pending_names)}</b>"
        "</blockquote>\n",
        "<b>Управление списком:</b>\n"
        "<blockquote>"
        "<code>/allow 123456789</code> или <code>/allow @username</code> — выдать доступ\n"
        "<code>/deny 123456789</code> или <code>/deny @username</code> — забрать доступ\n"
        "<i>Также можно переслать сообщение пользователя и ответить на него <code>/allow</code></i>"
        "</blockquote>",
    ]

    buttons: list[list[InlineKeyboardButton]] = []
    if users or pending_names:
        lines.append("\n<b>Разрешённые пользователи:</b>")
        for u in users[:15]:
            badge = f"⭐️ {u.stars_paid}" if u.source == "stars" else "👤 ручной"
            uname_part = f" (@{html.escape(u.username)})" if u.username else ""
            lines.append(f"• <code>{u.user_id}</code>{uname_part} — {badge}")
            btn_label = f"❌ Убрать {f'@{u.username}' if u.username else u.user_id}"
            buttons.append(
                [InlineKeyboardButton(text=btn_label[:60], callback_data=f"revoke:id:{u.user_id}")]
            )
        for p in pending_names[:10]:
            lines.append(f"• @{html.escape(p.username)} — ⏳ ожидает первого входа")
            buttons.append(
                [
                    InlineKeyboardButton(
                        text=f"❌ Убрать @{p.username}"[:60],
                        callback_data=f"revoke:name:{p.username}",
                    )
                ]
            )
    else:
        lines.append("\n<i>Список дополнительных пользователей пока пуст.</i>")

    buttons.append([InlineKeyboardButton(text="🔄 Обновить", callback_data="menu:admin")])
    return "\n".join(lines), InlineKeyboardMarkup(inline_keyboard=buttons)


async def _send_web_link(bot: Bot, chat_id: int, user_id: int, config: Config) -> None:
    """Send link / instructions for the DiaTh web panel."""
    if not config.web_enabled:
        await bot.send_message(chat_id, "🌐 Веб-панель отключена в конфигурации.", parse_mode=ParseMode.HTML)
        return

    if config.web_no_auth:
        if user_id not in config.admin_ids:
            await bot.send_message(
                chat_id,
                "🔒 Веб-панель работает локально на сервере (только для владельца сервера).",
                parse_mode=ParseMode.HTML,
            )
            return
        local_url = f"http://127.0.0.1:{config.web_port}"
        text = (
            f"🌐 <b>Локальная веб-панель {html.escape(config.brand_name)}</b>\n\n"
            "<blockquote>Панель слушает только <code>127.0.0.1</code> и открывается <b>без авторизации</b>.</blockquote>\n\n"
            f"🔗 Адрес: <code>{local_url}</code>\n"
            f"🚇 SSH-туннель с вашего ПК:\n<code>ssh -N -L {config.web_port}:127.0.0.1:{config.web_port} srv</code>"
        )
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML)
        return

    live_url = resolve_web_url(config)
    if live_url.startswith("https://") and not config.web_no_auth:
        text = (
            f"📱 <b>Архив диалогов {html.escape(config.brand_name)}</b>\n\n"
            "<blockquote>Нажмите кнопку ниже — веб-панель откроется прямо внутри Telegram "
            "и автоматически войдёт в ваш аккаунт.</blockquote>"
        )
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="📱 Открыть в Telegram",
                        style="primary",
                        web_app=WebAppInfo(url=live_url),
                    )
                ]
            ]
        )
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=kb)
        return

    token = create_auth_token(user_id, config.web_secret)
    url = f"{config.web_base_url}/auth?t={token}"
    text = (
        f"🌐 <b>Веб-панель {html.escape(config.brand_name)}</b>\n\n"
        "<blockquote>Здесь собраны все ваши диалоги, удалённые сообщения, "
        "история правок и сохранённые медиафайлы.</blockquote>\n\n"
        f"🔗 <b>Персональная ссылка:</b>\n<code>{html.escape(url)}</code>\n"
        "<i>Никому не пересылайте эту ссылку — она авторизует ваш аккаунт.</i>"
    )
    kb = InlineKeyboardMarkup(
        inline_keyboard=[[InlineKeyboardButton(text="🌐 Открыть веб-панель", style="primary", url=url)]]
    )
    try:
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=kb)
    except Exception:
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML)


async def _send_start_screen(
    target_chat_id: int,
    user_id: int,
    username: str | None,
    bot: Bot,
    config: Config,
    db: Database,
    bot_username: str,
) -> None:
    has_access = await db.has_access(user_id, username, config.admin_ids)
    brand = html.escape(config.brand_name)

    if not has_access:
        banner_path = render_status_banner(
            config.templates_dir / "banner_locked.png",
            brand_name=config.brand_name,
            connected=False,
            locked=True,
            price_stars=config.access_price_stars,
        )
        caption = (
            f"🛡 <b>{brand}</b> — приватная защита диалогов\n\n"
            "⚡ <b>Возможности после активации</b>\n"
            "<blockquote>"
            "🗑 Перехват удалённых сообщений и медиа\n"
            "✏️ История правок в формате «Было → Стало»\n"
            "⏳ Автосейв одноразовых и защищённых медиа\n"
            "⭕ Сохранение кружков, голосовых, видео и фото\n"
            "🧩 Скрытые команды в чатах: <code>.save</code>, <code>.info</code>, <code>.stats</code>, <code>.spam</code>"
            "</blockquote>\n\n"
            f"🔒 <b>Доступ закрыт</b>\n"
            f"<blockquote>Стоимость активации — <b>{config.access_price_stars} ⭐️ Telegram Stars</b> "
            "(единоразово) или по приглашению администратора.</blockquote>"
        )
        await bot.send_photo(
            chat_id=target_chat_id,
            photo=FSInputFile(banner_path),
            caption=caption,
            parse_mode=ParseMode.HTML,
            reply_markup=_build_paywall_keyboard(config.access_price_stars),
        )
        return

    conns = await db.get_user_connections(user_id)
    active = [c for c in conns if c.is_enabled]
    is_connected = len(active) > 0

    banner_name = "banner_connected.png" if is_connected else "banner_disconnected.png"
    banner_path = render_status_banner(
        config.templates_dir / banner_name,
        brand_name=config.brand_name,
        connected=is_connected,
        active_connections=len(active),
    )

    status_line = (
        f"🟢 <b>{brand} подключён</b> · диалоги под защитой"
        if is_connected
        else f"🛡 <b>{brand}</b> — твои диалоги под защитой"
    )
    caption = (
        f"{status_line}\n\n"
        "⚡ <b>Что умеет бот</b>\n"
        "<blockquote>"
        "🗑 Перехват удалённых сообщений и медиа\n"
        "✏️ История правок в формате «Было → Стало»\n"
        "⏳ Копирование одноразовых и защищённых медиа\n"
        "⭕ Сохранение кружков, голосовых, видео и фото\n"
        "🧩 Скрытые команды в чатах: <code>.save</code>, <code>.info</code>, <code>.stats</code>, <code>.spam</code>"
        "</blockquote>\n\n"
        "🔌 <b>Подключение за 4 шага</b>\n"
        "<blockquote>"
        "1️⃣ Нажмите <b>«📋 Скопировать @»</b> ниже.\n"
        "2️⃣ Нажмите <b>«⚙️ Подключить»</b>.\n"
        "3️⃣ Откройте <b>Telegram Business → Чат-боты</b>.\n"
        "4️⃣ Вставьте скопированный тег и сохраните."
        "</blockquote>"
    )
    keyboard = _build_welcome_keyboard(
        bot_username,
        is_admin=(user_id in config.admin_ids),
        web_url=resolve_web_url(config) if not config.web_no_auth else "",
        source_url=config.source_url,
    )
    await bot.send_photo(
        chat_id=target_chat_id,
        photo=FSInputFile(banner_path),
        caption=caption,
        parse_mode=ParseMode.HTML,
        reply_markup=keyboard,
    )


def create_router(config: Config, db: Database, bot_username_ref: dict[str, str]) -> Router:
    """Create and configure the Aiogram router with all private and business handlers."""
    router = Router()

    async def _require_access(message: Message, bot: Bot) -> bool:
        user = message.from_user
        uid = user.id if user else 0
        uname = user.username if user else None
        if await db.has_access(uid, uname, config.admin_ids):
            return True
        await bot.send_message(
            chat_id=message.chat.id,
            text=(
                f"🔒 <b>Доступ к {html.escape(config.brand_name)} ограничен</b>\n\n"
                f"<blockquote>Оформите доступ за <b>{config.access_price_stars} ⭐️ Telegram Stars</b> "
                "или попросите администратора добавить вас в список.</blockquote>"
            ),
            parse_mode=ParseMode.HTML,
            reply_markup=_build_paywall_keyboard(config.access_price_stars),
        )
        return False

    @router.message(CommandStart(), F.chat.type == "private")
    async def cmd_start(message: Message, bot: Bot) -> None:
        user = message.from_user
        await _send_start_screen(
            target_chat_id=message.chat.id,
            user_id=user.id if user else 0,
            username=user.username if user else None,
            bot=bot,
            config=config,
            db=db,
            bot_username=bot_username_ref.get("username", ""),
        )

    @router.callback_query(F.data == "buy:stars")
    async def cb_buy_stars(callback: CallbackQuery, bot: Bot) -> None:
        if callback.from_user is None or callback.message is None:
            return
        uid = callback.from_user.id
        if await db.has_access(uid, callback.from_user.username, config.admin_ids):
            await callback.answer("У вас уже есть доступ!", show_alert=True)
            return

        await bot.send_invoice(
            chat_id=callback.message.chat.id,
            title=f"Доступ к {config.brand_name}",
            description=(
                "Полный доступ к защите диалогов Telegram Business: "
                "удалённые и изменённые сообщения, одноразовые медиа, кружки и команды."
            ),
            payload=f"diath_access:{uid}",
            currency="XTR",
            provider_token="",
            prices=[
                LabeledPrice(
                    label=f"Доступ к {config.brand_name}",
                    amount=config.access_price_stars,
                )
            ],
        )
        await callback.answer()

    @router.pre_checkout_query()
    async def on_pre_checkout(query: PreCheckoutQuery) -> None:
        if query.currency != "XTR":
            await query.answer(ok=False, error_message="Неподдерживаемая валюта оплаты.")
            return
        parsed = _parse_stars_payload(query.invoice_payload, query.from_user.id)
        if parsed is None:
            await query.answer(ok=False, error_message="Некорректный платёжный запрос.")
            return
        if query.total_amount != config.access_price_stars:
            await query.answer(ok=False, error_message="Цена изменилась. Запросите новый счёт.")
            return
        if await db.has_access(query.from_user.id, query.from_user.username, config.admin_ids):
            await query.answer(ok=False, error_message="Доступ уже активирован.")
            return
        await query.answer(ok=True)

    @router.message(F.chat.type == "private", F.successful_payment)
    async def on_successful_payment(message: Message, bot: Bot) -> None:
        sp = message.successful_payment
        user = message.from_user
        if sp is None or user is None:
            return

        async def _refund_and_warn(reason_text: str) -> None:
            try:
                await bot.refund_star_payment(user.id, sp.telegram_payment_charge_id)
                await message.answer(
                    f"⚠️ {reason_text} Средства ({sp.total_amount} ⭐️) автоматически возвращены.",
                    parse_mode=ParseMode.HTML,
                )
            except Exception as exc:
                logger.error("Refund failed for user %s charge %s: %s", user.id, sp.telegram_payment_charge_id, exc)
                await message.answer(
                    f"⚠️ {reason_text} Обратитесь к администратору для возврата.",
                    parse_mode=ParseMode.HTML,
                )

        if sp.currency != "XTR":
            await _refund_and_warn("Некорректная валюта платежа.")
            return
        if _parse_stars_payload(sp.invoice_payload, user.id) is None:
            await _refund_and_warn("Некорректные данные платежа.")
            return
        if sp.total_amount != config.access_price_stars:
            await _refund_and_warn("Сумма доступа не совпадает с текущим тарифом.")
            return

        granted = await db.grant_user_access(
            user_id=user.id,
            username=user.username,
            source="stars",
            stars_paid=sp.total_amount,
            charge_id=sp.telegram_payment_charge_id,
        )
        if not granted:
            return
        await message.answer(
            f"🎉 <b>Оплата {sp.total_amount} ⭐️ прошла успешно!</b>\n"
            f"Доступ к {html.escape(config.brand_name)} активирован навсегда (без лимитов по ГБ и дням).",
            parse_mode=ParseMode.HTML,
        )
        await _send_start_screen(
            target_chat_id=message.chat.id,
            user_id=user.id,
            username=user.username,
            bot=bot,
            config=config,
            db=db,
            bot_username=bot_username_ref.get("username", ""),
        )

        for admin_id in config.admin_ids:
            if admin_id == user.id:
                continue
            try:
                name, uname = _format_user(user)
                await bot.send_message(
                    admin_id,
                    f"💰 <b>Новая оплата {sp.total_amount} ⭐️</b>\n"
                    f"👤 Пользователь: {_sender_display(name, uname)} (<code>{user.id}</code>)",
                    parse_mode=ParseMode.HTML,
                )
            except Exception:
                pass

    @router.message(Command("command", "commands", "help"), F.chat.type == "private")
    async def cmd_commands(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        await message.answer(
            _commands_text(config.brand_name),
            parse_mode=ParseMode.HTML,
            reply_markup=_build_panel_nav_keyboard(is_admin=(uid in config.admin_ids)),
        )

    @router.message(Command("status"), F.chat.type == "private")
    async def cmd_status(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        await message.answer(
            await _status_text(db, uid),
            parse_mode=ParseMode.HTML,
            reply_markup=_build_panel_nav_keyboard(is_admin=(uid in config.admin_ids)),
        )

    @router.message(Command("stats"), F.chat.type == "private")
    async def cmd_stats(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        await message.answer(
            await _stats_text(db, uid, config.brand_name),
            parse_mode=ParseMode.HTML,
            reply_markup=_build_panel_nav_keyboard(is_admin=(uid in config.admin_ids)),
        )

    @router.message(Command("settings"), F.chat.type == "private")
    async def cmd_settings(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        settings = await db.get_settings(uid)
        await message.answer(
            f"🎛 <b>Настройки {html.escape(config.brand_name)}</b>\n"
            "Нажмите на параметр, чтобы изменить его:",
            parse_mode=ParseMode.HTML,
            reply_markup=_build_settings_keyboard(settings),
        )

    @router.message(Command("web"), F.chat.type == "private")
    async def cmd_web(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        await _send_web_link(bot, message.chat.id, uid, config)

    async def _apply_amute_for_user(uid: int, raw_text: str) -> bool:
        parts = (raw_text or "").strip().split(maxsplit=1)
        arg = parts[1].strip().lower() if len(parts) > 1 else ""
        if arg in {"on", "вкл", "1", "true"}:
            return (await db.set_antimute(uid, True)).antimute_enabled
        if arg in {"off", "выкл", "0", "false"}:
            return (await db.set_antimute(uid, False)).antimute_enabled
        return (await db.toggle_setting(uid, "antimute_enabled")).antimute_enabled

    def _amute_status_html(enabled: bool) -> str:
        if enabled:
            return (
                "🔴 <b>Режим Анти Мут включён.</b>\n"
                "<blockquote>Внутри DiaTh обычная команда <code>.mute</code> от других пользователей не будет удалять ваши сообщения "
                "(работает даже если Telegram Business на этом аккаунте не подключён). "
                "Против усиленного <code>.mutea</code> или сторонних ботов Анти Мут не действует.</blockquote>"
            )
        return "⚪️ <b>Режим Анти Мут выключен.</b>"

    @router.message(Command("amute"), F.chat.type == "private")
    @router.message(F.chat.type == "private", F.text.regexp(_AMUTE_PM_RE))
    async def cmd_amute(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        if uid <= 0:
            return
        enabled = await _apply_amute_for_user(uid, message.text or "")
        await message.answer(_amute_status_html(enabled), parse_mode=ParseMode.HTML)

    @router.message(Command("admin", "users", "allowlist"), F.chat.type == "private")
    async def cmd_admin(message: Message) -> None:
        uid = message.from_user.id if message.from_user else 0
        if uid not in config.admin_ids:
            return
        text, markup = await _admin_panel(db, config)
        await message.answer(text, parse_mode=ParseMode.HTML, reply_markup=markup)

    @router.message(Command("allow"), F.chat.type == "private")
    async def cmd_allow(message: Message) -> None:
        uid = message.from_user.id if message.from_user else 0
        if uid not in config.admin_ids:
            return

        args = (message.text or "").split(maxsplit=1)
        if len(args) < 2 and message.reply_to_message:
            origin = message.reply_to_message.forward_origin
            if isinstance(origin, MessageOriginUser):
                target_u = origin.sender_user
                await db.grant_user_access(
                    user_id=target_u.id,
                    username=target_u.username,
                    source="manual",
                    added_by=uid,
                )
                name, uname = _format_user(target_u)
                await message.answer(
                    f"✅ Доступ выдан: {_sender_display(name, uname)} (<code>{target_u.id}</code>)",
                    parse_mode=ParseMode.HTML,
                )
                return

        if len(args) < 2:
            await message.answer(
                "ℹ️ Использование: <code>/allow 123456789</code> или <code>/allow @username</code>",
                parse_mode=ParseMode.HTML,
            )
            return

        target = args[1].strip().split()[0]
        target_id = _parse_int(target)
        if target_id is not None:
            await db.grant_user_access(user_id=target_id, source="manual", added_by=uid)
            await message.answer(
                f"✅ Доступ выдан пользователю <code>{target_id}</code>.",
                parse_mode=ParseMode.HTML,
            )
        else:
            try:
                norm = await db.grant_username_access(target, added_by=uid)
            except ValueError:
                await message.answer("⚠️ Некорректный username.")
                return
            await message.answer(
                f"✅ Доступ выдан для <b>@{html.escape(norm)}</b>.",
                parse_mode=ParseMode.HTML,
            )

    @router.message(Command("deny", "disallow"), F.chat.type == "private")
    async def cmd_deny(message: Message) -> None:
        uid = message.from_user.id if message.from_user else 0
        if uid not in config.admin_ids:
            return

        args = (message.text or "").split(maxsplit=1)
        if len(args) < 2:
            await message.answer(
                "ℹ️ Использование: <code>/deny 123456789</code> или <code>/deny @username</code>",
                parse_mode=ParseMode.HTML,
            )
            return

        target = args[1].strip().split()[0]
        target_id = _parse_int(target)
        if target_id is not None:
            if target_id in config.admin_ids:
                await message.answer("⚠️ Нельзя удалить администратора из ADMIN_IDS.")
                return
            removed = await db.revoke_user_id(target_id)
        else:
            removed = await db.revoke_username(target)

        if removed:
            await message.answer(f"🗑 Доступ отозван: <code>{html.escape(target)}</code>", parse_mode=ParseMode.HTML)
        else:
            await message.answer(f"ℹ️ Запись <code>{html.escape(target)}</code> не найдена.", parse_mode=ParseMode.HTML)

    @router.callback_query(F.data.startswith("revoke:"))
    async def cb_revoke(callback: CallbackQuery) -> None:
        if callback.from_user is None or callback.data is None:
            return
        if callback.from_user.id not in config.admin_ids:
            await callback.answer("Только для администратора", show_alert=True)
            return

        _, kind, value = callback.data.split(":", 2)
        if kind == "id" and value.isdigit():
            await db.revoke_user_id(int(value))
        elif kind == "name":
            await db.revoke_username(value)

        if callback.message and isinstance(callback.message, Message):
            text, markup = await _admin_panel(db, config)
            await callback.message.edit_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        await callback.answer("Удалено")

    @router.callback_query(F.data.startswith("menu:"))
    async def cb_menu(callback: CallbackQuery, bot: Bot) -> None:
        if callback.from_user is None or callback.data is None or callback.message is None:
            return
        section = callback.data.split(":", 1)[1]
        uid = callback.from_user.id
        is_admin = uid in config.admin_ids

        if section == "admin":
            if not is_admin:
                await callback.answer("Только для администратора", show_alert=True)
                return
            text, markup = await _admin_panel(db, config)
            await callback.message.answer(text, parse_mode=ParseMode.HTML, reply_markup=markup)
            await callback.answer()
            return

        if not await db.has_access(uid, callback.from_user.username, config.admin_ids):
            await bot.send_message(
                chat_id=callback.message.chat.id,
                text=f"🔒 Доступ к {html.escape(config.brand_name)} стоит {config.access_price_stars} ⭐️.",
                reply_markup=_build_paywall_keyboard(config.access_price_stars),
            )
            await callback.answer()
            return

        if section == "stats":
            await callback.message.answer(
                await _stats_text(db, uid, config.brand_name),
                parse_mode=ParseMode.HTML,
                reply_markup=_build_panel_nav_keyboard(is_admin=is_admin),
            )
        elif section == "status":
            await callback.message.answer(
                await _status_text(db, uid),
                parse_mode=ParseMode.HTML,
                reply_markup=_build_panel_nav_keyboard(is_admin=is_admin),
            )
        elif section == "commands":
            await callback.message.answer(
                _commands_text(config.brand_name),
                parse_mode=ParseMode.HTML,
                reply_markup=_build_panel_nav_keyboard(is_admin=is_admin),
            )
        elif section == "settings":
            settings = await db.get_settings(uid)
            await callback.message.answer(
                f"🎛 <b>Настройки {html.escape(config.brand_name)}</b>\n"
                "Нажмите на параметр, чтобы изменить его:",
                parse_mode=ParseMode.HTML,
                reply_markup=_build_settings_keyboard(settings),
            )
        elif section == "web":
            await _send_web_link(bot, callback.message.chat.id, uid, config)
        await callback.answer()

    @router.callback_query(F.data.startswith("toggle:"))
    async def cb_toggle_setting(callback: CallbackQuery) -> None:
        if callback.from_user is None or callback.data is None:
            return
        if not await db.has_access(
            callback.from_user.id, callback.from_user.username, config.admin_ids
        ):
            await callback.answer("Требуется доступ", show_alert=True)
            return

        field = callback.data.split(":", 1)[1]
        try:
            settings = await db.toggle_setting(callback.from_user.id, field)
        except ValueError:
            await callback.answer("Неизвестная настройка", show_alert=True)
            return

        if callback.message and isinstance(callback.message, Message):
            await callback.message.edit_reply_markup(
                reply_markup=_build_settings_keyboard(settings)
            )
        await callback.answer("Сохранено")

    @router.callback_query(F.data.startswith("unmute:"))
    async def cb_unmute(callback: CallbackQuery, bot: Bot) -> None:
        if callback.from_user is None or callback.data is None:
            return
        parts = callback.data.split(":", 3)
        if len(parts) != 4:
            await callback.answer("Некорректные данные", show_alert=True)
            return
        owner_uid = _parse_int(parts[1])
        chat_id = _parse_int(parts[2])
        conn_hash = parts[3]
        if owner_uid is None or chat_id is None or not conn_hash:
            await callback.answer("Некорректные данные", show_alert=True)
            return
        if callback.from_user.id != owner_uid:
            await callback.answer(
                "⛔ Снять мут может только владелец аккаунта.", show_alert=True
            )
            return

        conns = await db.get_user_connections(owner_uid)
        target_conn = next((c for c in conns if _conn_hash(c.connection_id) == conn_hash), None)
        if target_conn is None:
            await callback.answer("Подключение не найдено", show_alert=True)
            return

        removed = await db.clear_mute(
            target_conn.connection_id,
            chat_id,
            owner_user_id=owner_uid,
        )
        done_text = "🔊 <b>Собеседник размучен.</b>" if removed else "ℹ️ <b>Мут уже был снят.</b>"
        if callback.message and isinstance(callback.message, Message):
            msg_conn_id = getattr(callback.message, "business_connection_id", None)
            try:
                await bot.edit_message_text(
                    text=done_text,
                    business_connection_id=msg_conn_id or None,
                    chat_id=callback.message.chat.id,
                    message_id=callback.message.message_id,
                    parse_mode=ParseMode.HTML,
                    reply_markup=None,
                )
            except Exception as exc:
                logger.debug("Could not edit unmute message %s: %s", callback.message.message_id, exc)
        await callback.answer("🔊 Собеседник размучен")

    @router.business_connection()
    async def on_business_connection(event: BusinessConnection, bot: Bot) -> None:
        can_reply = bool(
            event.can_reply
            or (event.rights and getattr(event.rights, "can_reply", False))
        )
        can_delete_all = bool(
            event.rights and getattr(event.rights, "can_delete_all_messages", False)
        )
        await db.upsert_connection(
            connection_id=event.id,
            user_id=event.user.id,
            user_chat_id=event.user_chat_id,
            is_enabled=event.is_enabled,
            can_reply=can_reply,
            can_delete_all_messages=can_delete_all,
        )

        has_access = await db.has_access(event.user.id, event.user.username, config.admin_ids)
        brand = html.escape(config.brand_name)
        markup: InlineKeyboardMarkup | None = None

        if not event.is_enabled:
            msg = f"🔴 <b>{brand} отключён от Telegram Business.</b>"
        elif not has_access:
            msg = (
                f"🔒 <b>Подключение зафиксировано, но доступ к {brand} не активен.</b>\n\n"
                f"<blockquote>Оплатите доступ за <b>{config.access_price_stars} ⭐️ Telegram Stars</b> "
                "или запросите доступ у администратора, чтобы бот начал перехват сообщений.</blockquote>"
            )
            markup = _build_paywall_keyboard(config.access_price_stars)
        else:
            msg = (
                f"🟢 <b>{brand} подключён к Telegram Business!</b>\n\n"
                "<blockquote>Теперь удалённые, изменённые и одноразовые сообщения из ваших "
                "диалогов автоматически сохраняются сюда.</blockquote>\n"
                "Откройте /command для списка всех возможностей."
            )
        try:
            await bot.send_message(
                event.user_chat_id, msg, parse_mode=ParseMode.HTML, reply_markup=markup
            )
        except Exception as exc:
            logger.warning("Could not notify owner %s on business_connection: %s", event.user_chat_id, exc)

    @router.business_message()
    async def on_business_message(message: Message, bot: Bot) -> None:
        conn_id = message.business_connection_id
        if not conn_id:
            return

        conn = await db.get_connection(conn_id)
        if conn is None or not conn.is_enabled:
            return

        is_outgoing = bool(message.from_user and message.from_user.id == conn.user_id)
        owner_uname = message.from_user.username if (is_outgoing and message.from_user) else None
        if not await db.has_access(conn.user_id, owner_uname, config.admin_ids):
            return

        sender_name, sender_username = _format_user(message.from_user)
        text = message.text or message.caption

        if is_outgoing and text:
            cmd = text.strip().split()[0].lower()
            if cmd in {".save", ".info", ".stats", ".spam", ".mute", ".mutea", ".unmute", ".amute"}:
                await _handle_owner_dot_command(
                    bot, db, config, conn.user_chat_id, conn_id, message, cmd, conn.can_reply
                )
                return

        if not is_outgoing:
            mute = await db.get_active_mute(
                conn_id,
                message.chat.id,
                owner_user_id=conn.user_id,
            )
            if mute is not None:
                peer_uid = message.from_user.id if message.from_user else message.chat.id
                blocked_by_antimute = False
                if not mute.strong and peer_uid > 0:
                    blocked_by_antimute = await db.is_antimute_enabled(peer_uid)

                if blocked_by_antimute:
                    now_mono = time.monotonic()
                    notice_key = (conn_id, message.chat.id)
                    if now_mono - _antimute_notice_ts.get(notice_key, 0.0) >= _ANTIMUTE_NOTICE_COOLDOWN_SEC:
                        _antimute_notice_ts[notice_key] = now_mono
                        peer_conns = await db.get_user_connections(peer_uid)
                        peer_conn = next((c for c in peer_conns if c.is_enabled and c.can_reply), None)
                        try:
                            if peer_conn is not None:
                                await bot.send_message(
                                    chat_id=conn.user_id,
                                    text="🔴 Режим Анти Мут работает",
                                    business_connection_id=peer_conn.connection_id,
                                    parse_mode=None,
                                )
                            elif conn.can_reply:
                                await bot.send_message(
                                    chat_id=message.chat.id,
                                    text="🔴 Режим Анти Мут работает",
                                    business_connection_id=conn_id,
                                    parse_mode=None,
                                )
                        except Exception as exc:
                            logger.debug("Could not send antimute notice: %s", exc)
                else:
                    try:
                        await bot.delete_business_messages(conn_id, [message.message_id])
                    except Exception as exc:
                        logger.warning(
                            "Failed deleting muted message %s in chat %s: %s",
                            message.message_id,
                            message.chat.id,
                            exc,
                        )
                    return

        media_info = extract_media_info(message)
        is_sticker_skip = media_info.media_type == "sticker" and not config.cache_stickers
        local_path: str | None = None
        dl_size = 0

        if media_info.media_type != "text" and not is_sticker_skip:
            async with get_user_download_lock(conn.user_id):
                dl = await download_media_locally(
                    bot=bot,
                    info=media_info,
                    media_dir=config.media_dir,
                    connection_id=conn_id,
                    chat_id=message.chat.id,
                    message_id=message.message_id,
                    max_bytes=config.max_media_bytes,
                    remaining_quota_bytes=None,
                    min_server_free_bytes=config.min_server_free_bytes,
                    cache_stickers=config.cache_stickers,
                )
                local_path = dl.local_path
                dl_size = dl.size_bytes

        record = StoredMessage(
            business_connection_id=conn_id,
            chat_id=message.chat.id,
            message_id=message.message_id,
            chat_title=_format_chat_title(message),
            sender_id=message.from_user.id if message.from_user else None,
            sender_name=sender_name,
            sender_username=sender_username,
            is_outgoing=is_outgoing,
            media_type=media_info.media_type,
            text=text,
            file_id=media_info.file_id,
            file_unique_id=media_info.file_unique_id,
            local_path=local_path,
            has_protected_content=bool(message.has_protected_content),
            message_date=int(message.date.timestamp()),
            media_bytes=dl_size,
        )
        await db.save_message(record)

        settings = await db.get_settings(conn.user_id)
        is_protected_alert = (
            settings.auto_save_protected
            and message.has_protected_content
            and media_info.media_type != "text"
            and not is_outgoing
        )
        should_offload_to_cloud = (
            config.archive_media_to_cloud
            and media_info.media_type != "text"
            and not is_sticker_skip
            and (not message.has_protected_content or is_protected_alert)
        )
        if should_offload_to_cloud and (local_path or media_info.file_id):
            label = MEDIA_LABELS.get(media_info.media_type, media_info.media_type)
            if is_protected_alert:
                header = (
                    f"⏳ <b>Одноразовое / защищённое медиа</b>\n"
                    f"👤 От: {_sender_display(sender_name, sender_username)}\n"
                    f"💬 Диалог: {html.escape(record.chat_title)}\n"
                    f"📦 Тип: {label} · {_format_dt(record.message_date)}"
                )
            else:
                header = (
                    f"☁️ <b>Медиа в облаке</b> · {html.escape(record.chat_title)}\n"
                    f"👤 {_sender_display(sender_name, sender_username)} · {label} · {_format_dt(record.message_date)}"
                )
            if text:
                header += f"\n<blockquote>{html.escape(text)}</blockquote>"
            try:
                sent_msg = await send_saved_media(
                    bot,
                    conn.user_chat_id,
                    media_info.media_type,
                    local_path,
                    media_info.file_id,
                    header,
                    disable_notification=not is_protected_alert,
                )
                cloud_fid = extract_media_info(sent_msg).file_id if sent_msg is not None else None
                await db.update_message_cloud_backup(
                    conn_id,
                    message.chat.id,
                    message.message_id,
                    cloud_fid or media_info.file_id,
                    clear_local_path=True,
                )
                if local_path:
                    Path(local_path).unlink(missing_ok=True)
            except Exception as exc:
                logger.warning("Failed archiving media to Telegram cloud: %s", exc)

    @router.edited_business_message()
    async def on_edited_business_message(message: Message, bot: Bot) -> None:
        conn_id = message.business_connection_id
        if not conn_id:
            return
        conn = await db.get_connection(conn_id)
        if conn is None or not conn.is_enabled:
            return
        if not await db.has_access(conn.user_id, None, config.admin_ids):
            return

        settings = await db.get_settings(conn.user_id)
        is_outgoing = bool(message.from_user and message.from_user.id == conn.user_id)
        if not is_outgoing:
            mute = await db.get_active_mute(
                conn_id,
                message.chat.id,
                owner_user_id=conn.user_id,
            )
            if mute is not None and mute.strong:
                try:
                    await bot.delete_business_messages(conn_id, [message.message_id])
                except Exception as exc:
                    logger.warning("Failed deleting strong-muted edited msg %s: %s", message.message_id, exc)
                return
        if settings.ignore_own_actions and is_outgoing:
            return

        new_text = message.text or message.caption or ""
        edit_ts = int((message.edit_date or message.date).timestamp())
        old_text = await db.record_edit(
            connection_id=conn_id,
            chat_id=message.chat.id,
            message_id=message.message_id,
            new_text=new_text,
            edited_at=edit_ts,
        )

        if not settings.notify_edited or old_text == new_text:
            return

        sender_name, sender_username = _format_user(message.from_user)
        chat_title = _format_chat_title(message)
        old_safe = html.escape(old_text or "— (оригинал не сохранился) —")
        new_safe = html.escape(new_text or "— (пусто) —")

        report = (
            f"✏️ <b>Сообщение изменено</b>\n"
            f"👤 От: {_sender_display(sender_name, sender_username)}\n"
            f"💬 Диалог: {html.escape(chat_title)} · {_format_dt(edit_ts)}\n\n"
            f"<b>Было:</b>\n<blockquote>{old_safe}</blockquote>\n"
            f"<b>Стало:</b>\n<blockquote>{new_safe}</blockquote>"
        )
        await send_saved_media(bot, conn.user_chat_id, "text", None, None, report)

    @router.deleted_business_messages()
    async def on_deleted_business_messages(event: BusinessMessagesDeleted, bot: Bot) -> None:
        conn = await db.get_connection(event.business_connection_id)
        if conn is None or not conn.is_enabled:
            return
        if not await db.has_access(conn.user_id, None, config.admin_ids):
            return

        settings = await db.get_settings(conn.user_id)
        deleted_msgs = await db.mark_deleted(
            connection_id=event.business_connection_id,
            chat_id=event.chat.id,
            message_ids=list(event.message_ids),
        )
        if not settings.notify_deleted:
            return

        for rec in deleted_msgs:
            if settings.ignore_own_actions and rec.is_outgoing:
                continue
            label = MEDIA_LABELS.get(rec.media_type, rec.media_type)
            direction = (
                "Вы (исходящее)"
                if rec.is_outgoing
                else _sender_display(rec.sender_name, rec.sender_username)
            )
            caption = (
                f"🗑 <b>Перехвачено удаление</b>\n"
                f"👤 От: {direction}\n"
                f"💬 Диалог: {html.escape(rec.chat_title)}\n"
                f"📦 Тип: {label} · {_format_dt(rec.message_date)}"
            )
            if rec.text:
                caption += f"\n<blockquote>{html.escape(rec.text)}</blockquote>"
            try:
                await send_saved_media(
                    bot=bot,
                    target_chat_id=conn.user_chat_id,
                    media_type=rec.media_type,
                    local_path=rec.local_path,
                    file_id=rec.file_id,
                    caption_html=caption,
                )
            except Exception as exc:
                logger.exception("Failed delivering deleted message %s: %s", rec.message_id, exc)

    return router


async def _handle_owner_dot_command(
    bot: Bot,
    db: Database,
    config: Config,
    owner_chat_id: int,
    conn_id: str,
    message: Message,
    cmd: str,
    can_reply: bool = True,
) -> None:
    """Process owner dot-commands (.save, .info, .stats, .spam, .mute, .mutea, .unmute, .amute)."""
    if cmd == ".save":
        target = message.reply_to_message
        if target is None:
            await bot.send_message(
                owner_chat_id,
                "ℹ️ Ответьте командой <code>.save</code> на сообщение с медиа, чтобы сохранить его.",
                parse_mode=ParseMode.HTML,
            )
            return

        stored = await db.get_message(conn_id, message.chat.id, target.message_id)
        info = extract_media_info(target)
        local_path = stored.local_path if stored and stored.local_path else None
        file_id = (stored.file_id if stored and stored.file_id else None) or info.file_id
        media_type = stored.media_type if stored and stored.media_type != "text" else info.media_type

        temp_dl_path: str | None = None
        if local_path is None and info.file_id:
            conn_rec = await db.get_connection(conn_id)
            owner_id = conn_rec.user_id if conn_rec else 0
            async with get_user_download_lock(owner_id):
                dl_save = await download_media_locally(
                    bot=bot,
                    info=info,
                    media_dir=config.media_dir,
                    connection_id=conn_id,
                    chat_id=message.chat.id,
                    message_id=target.message_id,
                    max_bytes=config.max_media_bytes,
                    remaining_quota_bytes=None,
                    min_server_free_bytes=config.min_server_free_bytes,
                    cache_stickers=False,
                )
                local_path = dl_save.local_path
                temp_dl_path = local_path

        sender_name, sender_username = _format_user(target.from_user)
        text = target.text or target.caption or (stored.text if stored else None)
        label = MEDIA_LABELS.get(media_type, media_type)
        caption = (
            f"💾 <b>Сохранено по .save</b>\n"
            f"👤 От: {_sender_display(sender_name, sender_username)}\n"
            f"💬 Диалог: {html.escape(_format_chat_title(message))}\n"
            f"📦 Тип: {label} · {_format_dt(int(target.date.timestamp()))}"
        )
        if text:
            caption += f"\n<blockquote>{html.escape(text)}</blockquote>"
        try:
            await send_saved_media(bot, owner_chat_id, media_type, local_path, file_id, caption)
        except Exception as exc:
            logger.warning("Failed sending .save media: %s", exc)
        finally:
            if temp_dl_path and Path(temp_dl_path).is_file():
                try:
                    Path(temp_dl_path).unlink()
                except OSError:
                    pass

    elif cmd == ".info":
        chat = message.chat
        uname_line = f"\nUsername: @{html.escape(chat.username)}" if chat.username else ""
        info_text = (
            f"🪪 <b>Карточка диалога</b>\n"
            f"<blockquote>"
            f"Диалог: {html.escape(_format_chat_title(message))}\n"
            f"Chat ID: <code>{chat.id}</code>{uname_line}"
            f"</blockquote>"
        )
        await bot.send_message(owner_chat_id, info_text, parse_mode=ParseMode.HTML)

    elif cmd == ".stats":
        conn = await db.get_connection(conn_id)
        if conn:
            st = await db.get_stats(conn.user_id, chat_id=message.chat.id)
            stats_text = (
                f"📊 <b>Статистика по диалогу {html.escape(_format_chat_title(message))}</b>\n"
                f"<blockquote>"
                f"📨 Сообщений: <b>{st['total']}</b>\n"
                f"🎥 Медиа: <b>{st['media']}</b>\n"
                f"✏️ Правок: <b>{st['edited']}</b>\n"
                f"🗑 Удалено: <b>{st['deleted']}</b>"
                f"</blockquote>"
            )
            await bot.send_message(owner_chat_id, stats_text, parse_mode=ParseMode.HTML)

    elif cmd == ".spam":
        if not can_reply:
            await bot.send_message(
                owner_chat_id,
                "⚠️ У бота нет права отвечать в бизнес-чатах. Включите разрешение в настройках Telegram Business.",
                parse_mode=ParseMode.HTML,
            )
            return

        reply_txt = None
        if message.reply_to_message:
            reply_txt = message.reply_to_message.text or message.reply_to_message.caption
        parsed = parse_spam_args(message.text or message.caption or "", reply_txt)
        if parsed is None:
            await bot.send_message(
                owner_chat_id,
                f"ℹ️ Формат: <code>.spam &lt;1..{MAX_SPAM_COUNT}&gt; &lt;сообщение&gt;</code>",
                parse_mode=ParseMode.HTML,
            )
            return

        count, body = parsed
        try:
            await bot.delete_business_messages(conn_id, [message.message_id])
        except Exception:
            pass

        for idx in range(count):
            while True:
                try:
                    await bot.send_message(
                        chat_id=message.chat.id,
                        text=body,
                        business_connection_id=conn_id,
                        parse_mode=None,
                    )
                    break
                except TelegramRetryAfter as exc:
                    await asyncio.sleep(exc.retry_after + 0.5)
                except Exception as exc:
                    logger.warning("Failed sending .spam message %s/%s: %s", idx + 1, count, exc)
                    return
            if idx + 1 < count:
                await asyncio.sleep(0.35)

    elif cmd in {".mute", ".mutea"}:
        parsed_mute = parse_mute_args(message.text or message.caption or "")
        if parsed_mute is None:
            await bot.send_message(
                owner_chat_id,
                "ℹ️ Формат: <code>.mute</code> (навсегда) или <code>.mute 7</code> (на 7 дней, либо <code>12h</code> / <code>30m</code>). Аналогично <code>.mutea</code>.",
                parse_mode=ParseMode.HTML,
            )
            return

        strong, dur_sec, dur_label = parsed_mute
        try:
            await bot.delete_business_messages(conn_id, [message.message_id])
        except (TelegramBadRequest, TelegramForbiddenError) as exc:
            err_l = str(exc).lower()
            if any(tok in err_l for tok in ("right", "forbidden", "permission", "delete")):
                await bot.send_message(
                    owner_chat_id,
                    "⚠️ У бота нет права удалять сообщения в бизнес-чатах. Включите разрешение <b>Удаление сообщений</b> в <b>Настройки → Telegram Business → Чат-боты</b>.",
                    parse_mode=ParseMode.HTML,
                )
                return
        except Exception:
            pass

        conn = await db.get_connection(conn_id)
        if conn is None:
            return
        expires_at = (int(time.time()) + dur_sec) if dur_sec is not None else None
        await db.set_mute(
            connection_id=conn_id,
            chat_id=message.chat.id,
            owner_user_id=conn.user_id,
            strong=strong,
            expires_at=expires_at,
        )
        _antimute_notice_ts.pop((conn_id, message.chat.id), None)

        notice_html = _build_mute_notice_html(strong, dur_label, expires_at)
        unmute_kb = _build_unmute_keyboard(conn.user_id, message.chat.id, conn_id)
        if can_reply:
            try:
                await bot.send_message(
                    chat_id=message.chat.id,
                    text=notice_html,
                    business_connection_id=conn_id,
                    parse_mode=ParseMode.HTML,
                    reply_markup=unmute_kb,
                )
                return
            except Exception as exc:
                logger.warning("Failed sending mute notice in business chat %s: %s", message.chat.id, exc)

        await bot.send_message(
            chat_id=owner_chat_id,
            text=f"{notice_html}\n\n💬 Диалог: {html.escape(_format_chat_title(message))}",
            parse_mode=ParseMode.HTML,
            reply_markup=unmute_kb,
        )

    elif cmd == ".unmute":
        try:
            await bot.delete_business_messages(conn_id, [message.message_id])
        except Exception:
            pass
        conn = await db.get_connection(conn_id)
        removed = await db.clear_mute(
            conn_id,
            message.chat.id,
            owner_user_id=conn.user_id if conn else None,
        )
        _antimute_notice_ts.pop((conn_id, message.chat.id), None)
        if not removed:
            await bot.send_message(
                owner_chat_id,
                "ℹ️ Этот диалог не находится в муте.",
                parse_mode=ParseMode.HTML,
            )
            return
        if can_reply:
            try:
                await bot.send_message(
                    chat_id=message.chat.id,
                    text="🔊 <b>Собеседник размучен.</b>",
                    business_connection_id=conn_id,
                    parse_mode=ParseMode.HTML,
                )
                return
            except Exception as exc:
                logger.warning("Failed sending unmute notice in business chat %s: %s", message.chat.id, exc)
        await bot.send_message(
            owner_chat_id,
            f"🔊 Собеседник в диалоге {html.escape(_format_chat_title(message))} размучен.",
            parse_mode=ParseMode.HTML,
        )

    elif cmd == ".amute":
        try:
            await bot.delete_business_messages(conn_id, [message.message_id])
        except Exception:
            pass
        conn = await db.get_connection(conn_id)
        if conn is None:
            return
        parts = (message.text or message.caption or "").strip().split(maxsplit=1)
        arg = parts[1].strip().lower() if len(parts) > 1 else ""
        if arg in {"on", "вкл", "1", "true"}:
            settings = await db.set_antimute(conn.user_id, True)
        elif arg in {"off", "выкл", "0", "false"}:
            settings = await db.set_antimute(conn.user_id, False)
        else:
            settings = await db.toggle_setting(conn.user_id, "antimute_enabled")

        if settings.antimute_enabled:
            if can_reply:
                try:
                    await bot.send_message(
                        chat_id=message.chat.id,
                        text="🔴 Режим Анти Мут работает",
                        business_connection_id=conn_id,
                        parse_mode=None,
                    )
                except Exception as exc:
                    logger.debug("Could not send .amute chat status: %s", exc)
            await bot.send_message(
                owner_chat_id,
                "🔴 <b>Режим Анти Мут включён.</b>\n"
                "<blockquote>Внутри DiaTh обычная команда <code>.mute</code> от других пользователей не будет удалять ваши сообщения. "
                "Против усиленного <code>.mutea</code> или сторонних ботов Анти Мут не действует.</blockquote>",
                parse_mode=ParseMode.HTML,
            )
        else:
            await bot.send_message(
                owner_chat_id,
                "⚪️ <b>Режим Анти Мут выключен.</b>",
                parse_mode=ParseMode.HTML,
            )

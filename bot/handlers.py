"""Bot handlers for DiaTh private UI, Stars paywall, admin allowlist, and Business events."""

from __future__ import annotations

import asyncio
import html
import shutil
import logging
from datetime import datetime

from aiogram import Bot, F, Router
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramRetryAfter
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
    if len(parts) == 3 and parts[0] in ("diath_storage", "diath_retention"):
        p_uid = _parse_int(parts[1])
        qty = _parse_int(parts[2])
        if p_uid == expected_uid and qty == 1:
            kind = "storage" if parts[0] == "diath_storage" else "retention"
            return (kind, 1)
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
            InlineKeyboardButton(text="💾 Память", callback_data="menu:storage"),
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
                InlineKeyboardButton(text="💾 Память", callback_data="menu:storage"),
                InlineKeyboardButton(text="🎛 Настройки", callback_data="menu:settings"),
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
        "/usage — Использование ГБ и дни до удаления\n"
        "/storage — Занятое место и покупка +1 ГБ\n"
        "/settings — Переключатели логов и автосейва\n"
        "/command — Справка по командам"
        "</blockquote>\n\n"
        "<b>Скрытые команды в ваших диалогах:</b>\n"
        "<blockquote>"
        "<code>.save</code> <i>(ответом на сообщение)</i> — мгновенно переслать фото, видео, кружок или одноразовое медиа сюда\n"
        "<code>.info</code> — отправить карточку собеседника и Chat ID\n"
        "<code>.stats</code> — статистика переписки по конкретному диалогу\n"
        "<code>.spam &lt;N&gt; &lt;текст&gt;</code> — отправить сообщение N раз (до 20)"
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
        lines.append(
            f"<blockquote>{state}\n"
            f"ID: <code>{html.escape(c.connection_id)}</code>\n"
            f"Ответы в чатах: <b>{reply_perm}</b></blockquote>"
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


async def _storage_screen(
    db: Database,
    user_id: int,
    config: Config,
) -> tuple[str, InlineKeyboardMarkup]:
    import time as _time
    is_admin = user_id in config.admin_ids
    is_unlimited = is_admin and config.admin_unlimited_storage
    is_ret_unlimited = is_admin and config.admin_unlimited_retention
    st = await db.get_storage_status(
        user_id,
        config.base_storage_bytes,
        is_unlimited=is_unlimited,
        retention_days=config.default_retention_days,
        retention_month_days=config.retention_month_days,
        retention_max_months=config.retention_max_months,
        is_retention_unlimited=is_ret_unlimited,
    )
    used_str = _fmt_bytes(st["used_bytes"])
    normal_str = _fmt_bytes(st["normal_bytes"])
    imp_str = _fmt_bytes(st["important_bytes"])

    if is_unlimited:
        free_disk = shutil.disk_usage(config.media_dir).free
        head_line = f"💾 Занято вашим архивом: <b>{used_str}</b> (для админа без лимита)"
        extra_line = f"🖥 Свободно на диске сервера: <b>{_fmt_bytes(free_disk)}</b>"
    else:
        quota_str = _fmt_bytes(st["quota_bytes"])
        bar = _progress_bar(st["percent"])
        head_line = f"💾 Занято: <b>{used_str}</b> из <b>{quota_str}</b> ({st['percent']}%)"
        extra_line = f"<code>[{bar}]</code> · +докуплено: <b>{_fmt_bytes(st['extra_bytes'])}</b>"

    if is_ret_unlimited:
        ret_line = "⏳ Срок хранения: <b>♾️ Анлим (Админ)</b>"
    elif st["retention_active"]:
        until_dt = _format_dt(st["retention_until"]).split()[0]
        rem_days = max(1, (st["retention_until"] - int(_time.time()) + 86399) // 86400)
        ret_line = f"⏳ Защита от удаления: до <b>{until_dt}</b> ({rem_days} дн., макс. {config.retention_max_months} мес.)"
    else:
        ret_line = f"⏳ Автоочистка сообщений и фото: <b>через {config.default_retention_days} дн.</b>"
        if st["expiring_soon_count"] > 0:
            ret_line += f"\n⚠️ В ближайшие 7 дней удалится сообщ.: <b>{st['expiring_soon_count']}</b>"

    text = (
        f"💾 <b>Хранилище {html.escape(config.brand_name)}</b>\n\n"
        "<blockquote>"
        f"{head_line}\n"
        f"{extra_line}\n"
        f"{ret_line}\n"
        f"📁 Файлов на диске: <b>{st['files_count']}</b>\n"
        f"• Обычные медиа: <b>{normal_str}</b>\n"
        f"• Удалённые / одноразовые: <b>{imp_str}</b>"
        "</blockquote>\n\n"
        "<i>Тексты переписок не занимают квоту. Стикеры на диск не кэшируются.</i>"
    )

    buttons: list[list[InlineKeyboardButton]] = []
    if not is_unlimited:
        buttons.append(
            [
                InlineKeyboardButton(
                    text=f"➕ Купить +1 ГБ · {config.storage_pack_1gb_stars} ⭐️",
                    style="primary",
                    callback_data="buy_storage:1",
                )
            ]
        )
    if st["can_extend_retention"]:
        buttons.append(
            [
                InlineKeyboardButton(
                    text=f"⏳ +1 мес без удаления · {config.retention_month_stars} ⭐️",
                    style="primary",
                    callback_data="buy_retention:1",
                )
            ]
        )
    if st["normal_bytes"] > 0:
        buttons.append(
            [
                InlineKeyboardButton(
                    text=f"🧹 Очистить обычные медиа ({normal_str})",
                    callback_data="storage:cleanup_ask",
                )
            ]
        )
    buttons.append(
        [
            InlineKeyboardButton(text="📊 Статистика", callback_data="menu:stats"),
            InlineKeyboardButton(text="🎛 Настройки", callback_data="menu:settings"),
        ]
    )
    return text, InlineKeyboardMarkup(inline_keyboard=buttons)


async def _usage_screen(
    db: Database,
    user_id: int,
    config: Config,
) -> tuple[str, InlineKeyboardMarkup]:
    import time as _time
    now = int(_time.time())
    is_admin = user_id in config.admin_ids
    is_unlimited = is_admin and config.admin_unlimited_storage
    is_ret_unlimited = is_admin and config.admin_unlimited_retention
    st = await db.get_storage_status(
        user_id,
        config.base_storage_bytes,
        is_unlimited=is_unlimited,
        retention_days=config.default_retention_days,
        retention_month_days=config.retention_month_days,
        retention_max_months=config.retention_max_months,
        is_retention_unlimited=is_ret_unlimited,
    )

    used_str = _fmt_bytes(st["used_bytes"])
    if is_unlimited:
        gb_line = f"💾 Использовано: <b>{used_str}</b> (♾️ Анлим для админа)"
        bar_line = "🛡 Сервер под защитой резерва диска"
    else:
        quota_str = _fmt_bytes(st["quota_bytes"])
        rem_str = _fmt_bytes(st["remaining_bytes"])
        bar = _progress_bar(st["percent"])
        gb_line = f"💾 Использовано: <b>{used_str}</b> / <b>{quota_str}</b> ({st['percent']}%)"
        bar_line = f"<code>[{bar}]</code> · свободно <b>{rem_str}</b>"

    if is_ret_unlimited:
        days_line = "⏳ Дни до удаления: <b>♾️ Анлим (Админ)</b>"
    elif st["retention_active"]:
        until_dt = _format_dt(st["retention_until"]).split()[0]
        rem_days = max(1, (st["retention_until"] - now + 86399) // 86400)
        days_line = f"⏳ Защита от удаления: до <b>{until_dt}</b> (осталось <b>{rem_days} дн.</b>)"
    else:
        oldest_ts = st.get("oldest_message_date", 0)
        if oldest_ts > 0:
            expire_at = oldest_ts + config.default_retention_days * 86400
            days_left = max(0, (expire_at - now + 86399) // 86400)
            days_line = (
                f"⏳ До удаления старых записей: <b>{days_left} дн.</b> "
                f"(срок {config.default_retention_days} дн.)"
            )
        else:
            days_line = f"⏳ Срок хранения: <b>{config.default_retention_days} дн.</b> (архив пока пуст)"

    text = (
        f"📦 <b>Использование {html.escape(config.brand_name)}</b>\n\n"
        "<blockquote>"
        f"{gb_line}\n"
        f"{bar_line}\n"
        f"{days_line}"
        "</blockquote>"
    )

    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"➕ Пополнить +1 ГБ · {config.storage_pack_1gb_stars} ⭐️",
                    style="success",
                    callback_data="buy_storage:1",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"⏳ Пополнить дни (+1 мес · {config.retention_month_stars} ⭐️)",
                    style="primary",
                    callback_data="buy_retention:1",
                )
            ],
            [
                InlineKeyboardButton(
                    text="✖️ Закрыть",
                    callback_data="usage:close",
                )
            ],
        ]
    )
    return text, kb


async def _admin_panel(
    db: Database, config: Config
) -> tuple[str, InlineKeyboardMarkup]:
    users, pending_names = await db.list_allowed()
    buyers, revenue = await db.get_stars_revenue()
    st_buys, st_revenue = await db.get_storage_revenue()
    free_disk = shutil.disk_usage(config.media_dir).free

    admins_str = ", ".join(f"<code>{aid}</code>" for aid in sorted(config.admin_ids)) or "не заданы"
    lines = [
        f"👑 <b>Админ-панель {html.escape(config.brand_name)}</b>\n",
        "<blockquote>"
        f"🔑 Админы: {admins_str}\n"
        f"💰 Доступ: <b>{config.access_price_stars} ⭐️</b> · +1 ГБ: <b>{config.storage_pack_1gb_stars} ⭐️</b> · +1 мес: <b>{config.retention_month_stars} ⭐️</b>\n"
        f"🧾 Оплат доступа: <b>{buyers}</b> (<b>{revenue} ⭐️</b>) · Допы: <b>{st_buys}</b> (<b>{st_revenue} ⭐️</b>)\n"
        f"🖥 Свободно на диске: <b>{_fmt_bytes(free_disk)}</b> (резерв {_fmt_bytes(config.min_server_free_bytes)})\n"
        f"👥 Пользователей с доступом: <b>{len(users) + len(pending_names)}</b>"
        "</blockquote>\n",
        "<b>Управление списком:</b>\n"
        "<blockquote>"
        "<code>/allow 123456789</code> или <code>/allow @username</code> — выдать доступ\n"
        "<code>/deny 123456789</code> или <code>/deny @username</code> — забрать доступ\n"
        "<code>/addgb 123456789 1</code> — выдать пользователю +N ГБ\n"
        "<code>/adddays 123456789 30</code> — продлить хранение на N дн.\n"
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


def _build_terms_screen(config: Config) -> tuple[str, InlineKeyboardMarkup]:
    brand = html.escape(config.brand_name)
    text = (
        f"📜 <b>Пользовательское соглашение {brand}</b>\n\n"
        "<blockquote>"
        "• Вы подтверждаете, что подключаете только свой аккаунт Telegram Business и соблюдаете правила Telegram и закон.\n"
        "• Переписки и медиа хранятся на сервере в рамках вашей квоты ГБ и базового срока хранения "
        f"(<b>{config.default_retention_days} дн.</b>).\n"
        "• Данный проект является <b>Open Source</b> (исходный код открыт), однако сам сервис "
        "<b>не полностью бесплатный</b> — ведь основателю всё-таки надо кушать бургеры 🍔 "
        "и ездить на автобусе 🚌, а также оплачивать сервер."
        "</blockquote>\n\n"
        "Нажимая <b>«✅ Принимаю условия»</b>, вы соглашаетесь с правилами работы бота."
    )
    second_row: list[InlineKeyboardButton] = []
    if config.source_url.startswith("https://"):
        second_row.append(InlineKeyboardButton(text="💻 Сурсы", url=config.source_url))
    second_row.append(InlineKeyboardButton(text="❌ Отказаться", callback_data="terms:decline"))
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Принимаю условия",
                    style="success",
                    callback_data="terms:accept",
                )
            ],
            second_row,
        ]
    )
    return text, kb


async def _send_start_screen(
    target_chat_id: int,
    user_id: int,
    username: str | None,
    bot: Bot,
    config: Config,
    db: Database,
    bot_username: str,
) -> None:
    if not await db.has_accepted_terms(user_id):
        t_text, t_kb = _build_terms_screen(config)
        await bot.send_message(
            chat_id=target_chat_id,
            text=t_text,
            parse_mode=ParseMode.HTML,
            reply_markup=t_kb,
        )
        return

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
        if not await db.has_accepted_terms(uid):
            t_text, t_kb = _build_terms_screen(config)
            await bot.send_message(
                chat_id=message.chat.id,
                text=t_text,
                parse_mode=ParseMode.HTML,
                reply_markup=t_kb,
            )
            return False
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

    @router.callback_query(F.data.startswith("terms:"))
    async def cb_terms(callback: CallbackQuery, bot: Bot) -> None:
        if callback.from_user is None or callback.data is None or callback.message is None:
            return
        action = callback.data.split(":", 1)[1]
        uid = callback.from_user.id
        if action == "accept":
            await db.accept_terms(uid)
            if isinstance(callback.message, Message):
                try:
                    await callback.message.delete()
                except Exception:
                    pass
            await callback.answer("Соглашение принято!")
            await _send_start_screen(
                target_chat_id=callback.message.chat.id,
                user_id=uid,
                username=callback.from_user.username,
                bot=bot,
                config=config,
                db=db,
                bot_username=bot_username_ref.get("username", ""),
            )
            return

        if action == "decline":
            kb_rows = []
            if config.source_url.startswith("https://"):
                kb_rows.append([InlineKeyboardButton(text="💻 Сурсы", url=config.source_url)])
            if isinstance(callback.message, Message):
                try:
                    await callback.message.edit_text(
                        "❌ Для использования бота необходимо принять пользовательское соглашение.\n"
                        "Нажмите /start, чтобы открыть его снова, или разверните исходники самостоятельно.",
                        reply_markup=InlineKeyboardMarkup(inline_keyboard=kb_rows) if kb_rows else None,
                    )
                except Exception:
                    pass
            await callback.answer("Соглашение не принято")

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

    @router.callback_query(F.data == "buy_storage:1")
    async def cb_buy_storage(callback: CallbackQuery, bot: Bot) -> None:
        if callback.from_user is None or callback.message is None:
            return
        uid = callback.from_user.id
        if not await db.has_access(uid, callback.from_user.username, config.admin_ids):
            await callback.answer("Сначала активируйте доступ к боту", show_alert=True)
            return
        if (uid in config.admin_ids) and config.admin_unlimited_storage:
            await callback.answer("Для администратора уже действует безлимит ГБ.", show_alert=True)
            return

        free_disk = shutil.disk_usage(config.media_dir).free
        if free_disk < config.min_server_free_bytes + 1024 * 1024 * 1024:
            await callback.answer(
                "На сервере временно закончился резерв диска для новых ГБ.",
                show_alert=True,
            )
            return

        await bot.send_invoice(
            chat_id=callback.message.chat.id,
            title=f"+1 ГБ хранилища {config.brand_name}",
            description=(
                "Увеличивает ваш персональный лимит сохранения фото, видео, голосовых и кружков на +1 ГБ навсегда."
            ),
            payload=f"diath_storage:{uid}:1",
            currency="XTR",
            provider_token="",
            prices=[
                LabeledPrice(
                    label="+1 ГБ медиахранилища",
                    amount=config.storage_pack_1gb_stars,
                )
            ],
        )
        await callback.answer()

    @router.callback_query(F.data.startswith("storage:"))
    async def cb_storage_action(callback: CallbackQuery) -> None:
        if callback.from_user is None or callback.data is None or callback.message is None:
            return
        uid = callback.from_user.id
        if not await db.has_access(uid, callback.from_user.username, config.admin_ids):
            await callback.answer("Требуется доступ", show_alert=True)
            return

        action = callback.data.split(":", 1)[1]
        if action == "cleanup_ask":
            kb = InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="✅ Да, удалить кэш обычных медиа",
                            style="danger",
                            callback_data="storage:cleanup_confirm",
                        )
                    ],
                    [
                        InlineKeyboardButton(
                            text="✖️ Отмена",
                            callback_data="storage:refresh",
                        )
                    ],
                ]
            )
            if isinstance(callback.message, Message):
                await callback.message.edit_text(
                    "🧹 <b>Очистка обычных медиафайлов</b>\n\n"
                    "<blockquote>Будут удалены локальные файлы только обычных (неудалённых и неодноразовых) сообщений. "
                    "Тексты переписок, удалённые и одноразовые файлы останутся нетронутыми.</blockquote>",
                    parse_mode=ParseMode.HTML,
                    reply_markup=kb,
                )
            await callback.answer()
            return

        if action == "cleanup_confirm":
            removed, freed = await db.cleanup_user_normal_media(uid, media_dir=config.media_dir)
            text, markup = await _storage_screen(db, uid, config)
            if isinstance(callback.message, Message):
                await callback.message.edit_text(
                    f"✅ Освобождено: <b>{_fmt_bytes(freed)}</b> ({removed} файлов)\n\n{text}",
                    parse_mode=ParseMode.HTML,
                    reply_markup=markup,
                )
            await callback.answer(f"Освобождено {_fmt_bytes(freed)}")
            return

        if action == "refresh":
            text, markup = await _storage_screen(db, uid, config)
            if isinstance(callback.message, Message):
                await callback.message.edit_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
            await callback.answer()

    @router.callback_query(F.data == "buy_retention:1")
    async def cb_buy_retention(callback: CallbackQuery, bot: Bot) -> None:
        if callback.from_user is None or callback.message is None:
            return
        uid = callback.from_user.id
        if not await db.has_access(uid, callback.from_user.username, config.admin_ids):
            await callback.answer("Сначала активируйте доступ к боту", show_alert=True)
            return

        is_ret_unl = (uid in config.admin_ids) and config.admin_unlimited_retention
        st = await db.get_storage_status(
            uid,
            config.base_storage_bytes,
            retention_days=config.default_retention_days,
            retention_month_days=config.retention_month_days,
            retention_max_months=config.retention_max_months,
            is_retention_unlimited=is_ret_unl,
        )
        if is_ret_unl:
            await callback.answer("Для администратора уже действует анлим.", show_alert=True)
            return
        if not st["can_extend_retention"]:
            await callback.answer(
                f"Достигнут лимит продления — максимум {config.retention_max_months} месяца подряд.",
                show_alert=True,
            )
            return

        await bot.send_invoice(
            chat_id=callback.message.chat.id,
            title=f"+1 месяц хранения {config.brand_name}",
            description=(
                f"Отключает автоочистку сообщений и фото старше {config.default_retention_days} дней "
                f"на +{config.retention_month_days} дней (макс. до {config.retention_max_months} мес. вперёд)."
            ),
            payload=f"diath_retention:{uid}:1",
            currency="XTR",
            provider_token="",
            prices=[
                LabeledPrice(
                    label="+1 месяц защиты от автоочистки",
                    amount=config.retention_month_stars,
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

        kind, qty = parsed
        uid = query.from_user.id
        if kind == "access":
            if query.total_amount != config.access_price_stars:
                await query.answer(ok=False, error_message="Цена изменилась. Запросите новый счёт.")
                return
            if await db.has_access(uid, query.from_user.username, config.admin_ids):
                await query.answer(ok=False, error_message="Доступ уже активирован.")
                return
        elif kind == "storage":
            if query.total_amount != config.storage_pack_1gb_stars * qty:
                await query.answer(ok=False, error_message="Цена изменилась. Откройте /storage заново.")
                return
            if not await db.has_access(uid, query.from_user.username, config.admin_ids):
                await query.answer(ok=False, error_message="Сначала активируйте доступ к боту.")
                return
            free_disk = shutil.disk_usage(config.media_dir).free
            if free_disk < config.min_server_free_bytes + qty * 1024 * 1024 * 1024:
                await query.answer(
                    ok=False,
                    error_message="На сервере недостаточно свободного места для расширения.",
                )
                return
        elif kind == "retention":
            if query.total_amount != config.retention_month_stars * qty:
                await query.answer(ok=False, error_message="Цена изменилась. Откройте /storage заново.")
                return
            if not await db.has_access(uid, query.from_user.username, config.admin_ids):
                await query.answer(ok=False, error_message="Сначала активируйте доступ к боту.")
                return
            is_ret_unl = (uid in config.admin_ids) and config.admin_unlimited_retention
            st = await db.get_storage_status(
                uid,
                config.base_storage_bytes,
                retention_days=config.default_retention_days,
                retention_month_days=config.retention_month_days,
                retention_max_months=config.retention_max_months,
                is_retention_unlimited=is_ret_unl,
            )
            if not st["can_extend_retention"]:
                await query.answer(
                    ok=False,
                    error_message=f"Достигнут максимум продления ({config.retention_max_months} мес.).",
                )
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

        parsed = _parse_stars_payload(sp.invoice_payload, user.id)
        if parsed is None:
            await _refund_and_warn("Некорректные данные платежа.")
            return

        kind, qty = parsed
        if kind == "retention":
            if sp.total_amount != config.retention_month_stars * qty:
                await _refund_and_warn("Сумма не совпадает с текущим тарифом.")
                return
            new_until = await db.extend_retention(
                user_id=user.id,
                add_days=config.retention_month_days * qty,
                max_days=config.retention_max_months * config.retention_month_days,
                stars_paid=sp.total_amount,
                charge_id=sp.telegram_payment_charge_id,
                source="stars",
                enforce_max_cap=True,
            )
            if new_until is None:
                await _refund_and_warn("Продление недоступно (превышен лимит 2 месяца).")
                return
            st_text, st_markup = await _storage_screen(db, user.id, config)
            until_str = _format_dt(new_until).split()[0]
            await message.answer(
                f"🎉 <b>Оплата {sp.total_amount} ⭐️ прошла успешно!</b>\n"
                f"Защита от автоудаления продлена до <b>{until_str}</b>.\n\n{st_text}",
                parse_mode=ParseMode.HTML,
                reply_markup=st_markup,
            )
            for admin_id in config.admin_ids:
                if admin_id == user.id:
                    continue
                try:
                    name, uname = _format_user(user)
                    await bot.send_message(
                        admin_id,
                        f"⏳ <b>Продление хранения (+1 мес) за {sp.total_amount} ⭐️</b>\n"
                        f"👤 Пользователь: {_sender_display(name, uname)} (<code>{user.id}</code>)",
                        parse_mode=ParseMode.HTML,
                    )
                except Exception:
                    pass
            return

        if kind == "storage":
            if sp.total_amount != config.storage_pack_1gb_stars * qty:
                await _refund_and_warn("Сумма не совпадает с текущим тарифом.")
                return
            credited = await db.add_storage_quota(
                user_id=user.id,
                added_bytes=qty * 1024 * 1024 * 1024,
                stars_paid=sp.total_amount,
                charge_id=sp.telegram_payment_charge_id,
                source="stars",
            )
            if not credited:
                return
            st_text, st_markup = await _storage_screen(db, user.id, config)
            await message.answer(
                f"🎉 <b>Оплата {sp.total_amount} ⭐️ прошла успешно!</b>\n"
                f"Начислено <b>+{qty} ГБ</b> к вашему хранилищу.\n\n{st_text}",
                parse_mode=ParseMode.HTML,
                reply_markup=st_markup,
            )
            for admin_id in config.admin_ids:
                if admin_id == user.id:
                    continue
                try:
                    name, uname = _format_user(user)
                    await bot.send_message(
                        admin_id,
                        f"💾 <b>Покупка +{qty} ГБ за {sp.total_amount} ⭐️</b>\n"
                        f"👤 Пользователь: {_sender_display(name, uname)} (<code>{user.id}</code>)",
                        parse_mode=ParseMode.HTML,
                    )
                except Exception:
                    pass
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
        base_gb = max(1, config.base_storage_bytes // (1024 * 1024 * 1024))
        await message.answer(
            f"🎉 <b>Оплата {sp.total_amount} ⭐️ прошла успешно!</b>\n"
            f"Доступ к {html.escape(config.brand_name)} активирован навсегда (включено <b>{base_gb} ГБ</b> хранилища).",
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

    @router.message(Command("storage"), F.chat.type == "private")
    async def cmd_storage(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        text, markup = await _storage_screen(db, uid, config)
        await message.answer(text, parse_mode=ParseMode.HTML, reply_markup=markup)

    @router.message(Command("usage"), F.chat.type == "private")
    async def cmd_usage(message: Message, bot: Bot) -> None:
        if not await _require_access(message, bot):
            return
        uid = message.from_user.id if message.from_user else 0
        text, markup = await _usage_screen(db, uid, config)
        await message.answer(text, parse_mode=ParseMode.HTML, reply_markup=markup)

    @router.callback_query(F.data == "usage:close")
    async def cb_usage_close(callback: CallbackQuery) -> None:
        if callback.message and isinstance(callback.message, Message):
            try:
                await callback.message.delete()
            except Exception:
                try:
                    await callback.message.edit_reply_markup(reply_markup=None)
                except Exception:
                    pass
        await callback.answer()

    @router.message(Command("addgb"), F.chat.type == "private")
    async def cmd_addgb(message: Message) -> None:
        uid = message.from_user.id if message.from_user else 0
        if uid not in config.admin_ids:
            return
        parts = (message.text or "").split()
        if len(parts) < 3:
            await message.answer(
                "ℹ️ Использование: <code>/addgb 123456789 1</code>",
                parse_mode=ParseMode.HTML,
            )
            return
        target_id = _parse_int(parts[1])
        gb = _parse_int(parts[2])
        if target_id is None or gb is None or gb <= 0 or gb > 100:
            await message.answer("⚠️ Укажите числовой User ID и количество ГБ (от 1 до 100).")
            return
        await db.add_storage_quota(
            user_id=target_id,
            added_bytes=gb * 1024 * 1024 * 1024,
            stars_paid=0,
            source="admin",
            added_by=uid,
        )
        await message.answer(
            f"✅ Пользователю <code>{target_id}</code> начислено <b>+{gb} ГБ</b>.",
            parse_mode=ParseMode.HTML,
        )

    @router.message(Command("adddays"), F.chat.type == "private")
    async def cmd_adddays(message: Message) -> None:
        uid = message.from_user.id if message.from_user else 0
        if uid not in config.admin_ids:
            return
        parts = (message.text or "").split()
        if len(parts) < 3:
            await message.answer(
                "ℹ️ Использование: <code>/adddays 123456789 30</code>",
                parse_mode=ParseMode.HTML,
            )
            return
        target_id = _parse_int(parts[1])
        days = _parse_int(parts[2])
        if target_id is None or days is None or days <= 0 or days > 3650:
            await message.answer("⚠️ Укажите числовой User ID и число дней (от 1 до 3650).")
            return
        new_until = await db.extend_retention(
            user_id=target_id,
            add_days=days,
            max_days=config.retention_max_months * config.retention_month_days,
            stars_paid=0,
            source="admin",
            added_by=uid,
            enforce_max_cap=False,
        )
        until_str = _format_dt(new_until).split()[0] if new_until else "—"
        await message.answer(
            f"✅ Для пользователя <code>{target_id}</code> защита от автоудаления продлена на <b>+{days} дн.</b> (до <b>{until_str}</b>).",
            parse_mode=ParseMode.HTML,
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
        elif section == "storage":
            text, markup = await _storage_screen(db, uid, config)
            await callback.message.answer(text, parse_mode=ParseMode.HTML, reply_markup=markup)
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

    @router.business_connection()
    async def on_business_connection(event: BusinessConnection, bot: Bot) -> None:
        can_reply = bool(
            event.can_reply
            or (event.rights and getattr(event.rights, "can_reply", False))
        )
        await db.upsert_connection(
            connection_id=event.id,
            user_id=event.user.id,
            user_chat_id=event.user_chat_id,
            is_enabled=event.is_enabled,
            can_reply=can_reply,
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
            if cmd in {".save", ".info", ".stats", ".spam"}:
                await _handle_owner_dot_command(
                    bot, db, config, conn.user_chat_id, conn_id, message, cmd, conn.can_reply
                )
                return

        media_info = extract_media_info(message)
        is_unlimited = (conn.user_id in config.admin_ids) and config.admin_unlimited_storage
        async with get_user_download_lock(conn.user_id):
            st_quota = await db.get_storage_status(
                conn.user_id,
                config.base_storage_bytes,
                is_unlimited=is_unlimited,
            )
            dl = await download_media_locally(
                bot=bot,
                info=media_info,
                media_dir=config.media_dir,
                connection_id=conn_id,
                chat_id=message.chat.id,
                message_id=message.message_id,
                max_bytes=config.max_media_bytes,
                remaining_quota_bytes=None if is_unlimited else st_quota["remaining_bytes"],
                min_server_free_bytes=config.min_server_free_bytes,
                cache_stickers=config.cache_stickers,
            )
            local_path = dl.local_path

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
                media_bytes=dl.size_bytes,
            )
            await db.save_message(record)

        if dl.skip_reason == "quota_exceeded" and await db.can_warn_quota(conn.user_id):
            try:
                warn_kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text=f"➕ Купить +1 ГБ · {config.storage_pack_1gb_stars} ⭐️",
                                style="primary",
                                callback_data="buy_storage:1",
                            )
                        ],
                        [
                            InlineKeyboardButton(
                                text="🧹 Очистить обычные медиа",
                                callback_data="storage:cleanup_ask",
                            )
                        ],
                    ]
                )
                await bot.send_message(
                    conn.user_chat_id,
                    f"⚠️ <b>Хранилище {html.escape(config.brand_name)} заполнено</b>\n\n"
                    "<blockquote>Новые фото и видео временно не сохраняются на диск (текст переписок продолжает сохраняться). "
                    f"Докупите <b>+1 ГБ за {config.storage_pack_1gb_stars} ⭐️</b> или очистите старый кэш обычных медиа.</blockquote>",
                    parse_mode=ParseMode.HTML,
                    reply_markup=warn_kb,
                )
            except Exception:
                pass

        settings = await db.get_settings(conn.user_id)
        if (
            settings.auto_save_protected
            and message.has_protected_content
            and media_info.media_type != "text"
            and not is_outgoing
        ):
            label = MEDIA_LABELS.get(media_info.media_type, media_info.media_type)
            header = (
                f"⏳ <b>Одноразовое / защищённое медиа</b>\n"
                f"👤 От: {_sender_display(sender_name, sender_username)}\n"
                f"💬 Диалог: {html.escape(record.chat_title)}\n"
                f"📦 Тип: {label} · {_format_dt(record.message_date)}"
            )
            if text:
                header += f"\n<blockquote>{html.escape(text)}</blockquote>"
            await send_saved_media(
                bot,
                conn.user_chat_id,
                media_info.media_type,
                local_path,
                media_info.file_id,
                header,
            )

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
    """Process owner dot-commands (.save, .info, .stats, .spam) inside a business dialog."""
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
            is_unl = (owner_id in config.admin_ids) and config.admin_unlimited_storage
            async with get_user_download_lock(owner_id):
                st_q = await db.get_storage_status(owner_id, config.base_storage_bytes, is_unlimited=is_unl)
                dl_save = await download_media_locally(
                    bot=bot,
                    info=info,
                    media_dir=config.media_dir,
                    connection_id=conn_id,
                    chat_id=message.chat.id,
                    message_id=target.message_id,
                    max_bytes=config.max_media_bytes,
                    remaining_quota_bytes=None if is_unl else st_q["remaining_bytes"],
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

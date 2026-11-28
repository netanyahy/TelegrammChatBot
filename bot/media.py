"""Media extraction, quota-aware local backup download, and sending helpers."""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable

from aiogram import Bot
from aiogram.enums import ParseMode
from aiogram.types import FSInputFile, Message

logger = logging.getLogger(__name__)

CAPTIONLESS_TYPES = frozenset({"video_note", "sticker"})
ACTIVE_WEB_EXTENSIONS = frozenset(
    {".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".xsl", ".js", ".mjs", ".css", ".swf"}
)
SAFE_EXT_RE = re.compile(r"^\.[a-zA-Z0-9]{1,8}$")

_USER_LOCKS: dict[int, asyncio.Lock] = {}


def get_user_download_lock(user_id: int) -> asyncio.Lock:
    """Serialize disk-quota checks + downloads per user to prevent album quota races."""
    lock = _USER_LOCKS.get(user_id)
    if lock is None:
        if len(_USER_LOCKS) > 2048:
            _USER_LOCKS.clear()
        lock = asyncio.Lock()
        _USER_LOCKS[user_id] = lock
    return lock


def sanitize_media_ext(raw_ext: str | None, fallback: str = ".bin") -> str:
    """Allow only safe alphanumeric file extensions; map HTML/SVG/XML/JS to .bin."""
    candidate = (raw_ext or "").strip().lower()
    if not SAFE_EXT_RE.fullmatch(candidate):
        return fallback
    if candidate in ACTIVE_WEB_EXTENSIONS:
        return ".bin"
    return candidate


@dataclass(frozen=True, slots=True)
class MediaInfo:
    """Normalized media descriptor extracted from a Telegram Message."""

    media_type: str
    file_id: str | None = None
    file_unique_id: str | None = None
    file_size: int | None = None
    ext: str = ".bin"


@dataclass(frozen=True, slots=True)
class DownloadResult:
    """Result of attempting to cache a media file locally."""

    local_path: str | None = None
    size_bytes: int = 0
    skip_reason: str | None = None


def extract_media_info(message: Message) -> MediaInfo:
    """Extract media metadata from a Message, or return text descriptor."""
    if message.photo:
        photo = message.photo[-1]
        return MediaInfo("photo", photo.file_id, photo.file_unique_id, photo.file_size, ".jpg")
    if message.video:
        v = message.video
        return MediaInfo("video", v.file_id, v.file_unique_id, v.file_size, ".mp4")
    if message.video_note:
        vn = message.video_note
        return MediaInfo("video_note", vn.file_id, vn.file_unique_id, vn.file_size, ".mp4")
    if message.voice:
        vo = message.voice
        return MediaInfo("voice", vo.file_id, vo.file_unique_id, vo.file_size, ".ogg")
    if message.audio:
        au = message.audio
        ext = sanitize_media_ext(Path(au.file_name).suffix if au.file_name else ".mp3", ".mp3")
        return MediaInfo("audio", au.file_id, au.file_unique_id, au.file_size, ext)
    if message.animation:
        an = message.animation
        ext = sanitize_media_ext(Path(an.file_name).suffix if an.file_name else ".mp4", ".mp4")
        return MediaInfo("animation", an.file_id, an.file_unique_id, an.file_size, ext)
    if message.document:
        doc = message.document
        ext = sanitize_media_ext(Path(doc.file_name).suffix if doc.file_name else ".bin", ".bin")
        return MediaInfo("document", doc.file_id, doc.file_unique_id, doc.file_size, ext)
    if message.sticker:
        st = message.sticker
        ext = ".webm" if st.is_video else (".tgs" if st.is_animated else ".webp")
        return MediaInfo("sticker", st.file_id, st.file_unique_id, st.file_size, ext)
    return MediaInfo("text")


def check_media_budget(
    info: MediaInfo,
    max_bytes: int,
    remaining_quota_bytes: int | None,
    free_disk_bytes: int,
    min_server_free_bytes: int,
    cache_stickers: bool = False,
) -> str | None:
    """Return skip_reason if media must not be written to disk, else None."""
    if not info.file_id:
        return "no_file"
    if info.media_type == "sticker" and not cache_stickers:
        return "sticker"
    expected_size = int(info.file_size or 0)
    if expected_size > max_bytes:
        return "too_large"
    if free_disk_bytes - expected_size < min_server_free_bytes:
        return "disk_full"
    if remaining_quota_bytes is not None:
        if remaining_quota_bytes <= 0 or (expected_size > 0 and expected_size > remaining_quota_bytes):
            return "quota_exceeded"
    return None


async def download_media_locally(
    bot: Bot,
    info: MediaInfo,
    media_dir: Path,
    connection_id: str,
    chat_id: int,
    message_id: int,
    max_bytes: int,
    remaining_quota_bytes: int | None = None,
    min_server_free_bytes: int = 0,
    cache_stickers: bool = False,
) -> DownloadResult:
    """Download media file to disk if sticker/size/quota/server disk checks pass."""
    if not info.file_id:
        return DownloadResult()

    free_disk = shutil.disk_usage(media_dir).free
    reason = check_media_budget(
        info=info,
        max_bytes=max_bytes,
        remaining_quota_bytes=remaining_quota_bytes,
        free_disk_bytes=free_disk,
        min_server_free_bytes=min_server_free_bytes,
        cache_stickers=cache_stickers,
    )
    if reason is not None:
        logger.info("Skipping local cache (%s, type=%s, size=%s)", reason, info.media_type, info.file_size)
        return DownloadResult(skip_reason=reason)

    safe_conn = "".join(c for c in connection_id if c.isalnum() or c in "-_")[:24] or "conn"
    target_dir = media_dir / safe_conn / str(chat_id)
    target_dir.mkdir(parents=True, exist_ok=True)
    raw_uid = "".join(c for c in (info.file_unique_id or "media") if c.isalnum() or c in "-_")[:32] or "media"
    safe_ext = sanitize_media_ext(info.ext, ".bin")
    target_path = target_dir / f"{message_id}_{raw_uid}{safe_ext}"

    try:
        tg_file = await bot.get_file(info.file_id)
        if not tg_file.file_path:
            return DownloadResult(skip_reason="error")
        if tg_file.file_size and tg_file.file_size > max_bytes:
            return DownloadResult(skip_reason="too_large")
        await bot.download_file(tg_file.file_path, destination=target_path)
        actual_size = target_path.stat().st_size if target_path.is_file() else 0

        if actual_size > max_bytes:
            target_path.unlink(missing_ok=True)
            return DownloadResult(skip_reason="too_large")

        post_free = shutil.disk_usage(media_dir).free
        if post_free < min_server_free_bytes:
            target_path.unlink(missing_ok=True)
            return DownloadResult(skip_reason="disk_full")
        if remaining_quota_bytes is not None and actual_size > remaining_quota_bytes:
            target_path.unlink(missing_ok=True)
            return DownloadResult(skip_reason="quota_exceeded")

        return DownloadResult(local_path=str(target_path), size_bytes=actual_size)
    except Exception as exc:
        target_path.unlink(missing_ok=True)
        logger.warning("Failed to cache media locally (%s): %s", info.media_type, exc)
        return DownloadResult(skip_reason="error")


async def send_saved_media(
    bot: Bot,
    target_chat_id: int,
    media_type: str,
    local_path: str | None,
    file_id: str | None,
    caption_html: str,
    disable_notification: bool = False,
) -> Message | None:
    """Deliver a saved message (text or media) to the owner's private chat and return sent Message."""
    if media_type == "text" or (not local_path and not file_id):
        await _send_chunked_text(bot, target_chat_id, caption_html, disable_notification=disable_notification)
        return None

    media_ref: FSInputFile | str
    if local_path and Path(local_path).is_file():
        media_ref = FSInputFile(local_path)
    elif file_id:
        media_ref = file_id
    else:
        await _send_chunked_text(bot, target_chat_id, caption_html, disable_notification=disable_notification)
        return None

    senders: dict[str, Callable[..., Awaitable[Message]]] = {
        "photo": bot.send_photo,
        "video": bot.send_video,
        "video_note": bot.send_video_note,
        "voice": bot.send_voice,
        "audio": bot.send_audio,
        "animation": bot.send_animation,
        "document": bot.send_document,
        "sticker": bot.send_sticker,
    }
    sender = senders.get(media_type)
    if sender is None:
        await _send_chunked_text(bot, target_chat_id, caption_html, disable_notification=disable_notification)
        return None

    if media_type in CAPTIONLESS_TYPES or len(caption_html) > 950:
        await _send_chunked_text(bot, target_chat_id, caption_html, disable_notification=disable_notification)
        return await _invoke_sender_with_fallback(
            sender, target_chat_id, media_ref, file_id, None, disable_notification=disable_notification
        )
    return await _invoke_sender_with_fallback(
        sender, target_chat_id, media_ref, file_id, caption_html, disable_notification=disable_notification
    )


async def _invoke_sender_with_fallback(
    sender: Callable[..., Awaitable[Message]],
    chat_id: int,
    media_ref: FSInputFile | str,
    fallback_file_id: str | None,
    caption_html: str | None,
    disable_notification: bool = False,
) -> Message:
    kwargs: dict[str, object] = {}
    if caption_html is not None:
        kwargs["caption"] = caption_html
        kwargs["parse_mode"] = ParseMode.HTML
    if disable_notification:
        kwargs["disable_notification"] = True
    try:
        return await sender(chat_id, media_ref, **kwargs)
    except Exception:
        if isinstance(media_ref, FSInputFile) and fallback_file_id:
            return await sender(chat_id, fallback_file_id, **kwargs)
        raise


async def _send_chunked_text(
    bot: Bot, chat_id: int, text: str, disable_notification: bool = False
) -> None:
    limit = 4000
    if len(text) <= limit:
        try:
            await bot.send_message(
                chat_id, text, parse_mode=ParseMode.HTML, disable_notification=disable_notification
            )
            return
        except Exception:
            plain = re.sub(r"<[^>]+>", "", text)
            await bot.send_message(
                chat_id, plain[:limit], parse_mode=None, disable_notification=disable_notification
            )
            return

    plain = re.sub(r"<[^>]+>", "", text)
    for start in range(0, len(plain), limit):
        await bot.send_message(
            chat_id,
            plain[start : start + limit],
            parse_mode=None,
            disable_notification=disable_notification,
        )

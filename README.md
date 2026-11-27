# DiaTh — Telegram Business Archive & Mini App

Self-hosted Telegram Business бот и веб-панель (Telegram Mini App в стиле Liquid Glass) для перехвата удалённых и изменённых сообщений, сохранения одноразовых медиа, с квотами хранилища и оплатой через Telegram Stars.

> 🤖 **Живой пример бота:** [@DiaThGuardBot](https://t.me/DiaThGuardBot)

## Возможности
- Перехват удалённых сообщений, истории правок («Было → Стало») и одноразовых/защищённых медиафайлов в Telegram Business.
- Команды в чатах: `.save`, `.info`, `.stats`, `.spam`.
- Доступ по белому списку (`/allow`, `/deny`) и через **Telegram Stars**.
- Квоты хранилища на диске (`1 ГБ` базово + расширение `+1 ГБ` за Stars, неснижаемый резерв диска сервера) и автоочистка через **45 дней** (продление до 2 месяцев за Stars, безлимит для админов).
- Веб-панель / Telegram Mini App с поиском, фильтрами по дате/типу, галереей медиа и экспортом диалогов в `TXT` / `HTML`.
- Скрипт `scripts/update_vpn.py` для настройки локального `sing-box` SOCKS5/HTTP-прокси из VLESS-подписки (без хранения ключей в репозитории).

## Быстрый старт

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Заполните BOT_TOKEN, ADMIN_IDS и случайный WEB_SECRET в .env

python -m bot.main
```

## Тесты

```bash
python -m tests.smoke_test
```

## Безопасность перед деплоем
- Никогда не коммитьте `.env`, `data/`, `media/`, `templates/` и `sing-box.json`.
- Для публичного HTTPS / Telegram Mini App всегда держите `WEB_NO_AUTH=false` и задавайте длинный случайный `WEB_SECRET`.
- Для Mini App рекомендуется использовать фиксированный собственный HTTPS-домен (`WEB_BASE_URL=https://your-domain.example`) за reverse-proxy (Nginx/Caddy) на `127.0.0.1:8080`.

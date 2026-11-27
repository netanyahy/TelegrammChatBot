# DiaTh — Telegram Business Archive & Mini App

Self-hosted Telegram Business бот и веб-панель (Telegram Mini App в стиле Liquid Glass) для перехвата удалённых и изменённых сообщений, сохранения одноразовых медиа, с квотами хранилища, автоочисткой и оплатой через Telegram Stars.

> 🤖 **Живой пример бота:** [@DiaThGuardBot](https://t.me/DiaThGuardBot)

## Возможности
- Перехват удалённых сообщений, истории правок («Было → Стало») и одноразовых/защищённых медиафайлов в Telegram Business.
- Команды в личных диалогах: `.save`, `.info`, `.stats`, `.spam`.
- Доступ по белому списку (`/allow`, `/deny`) и через **Telegram Stars**.
- Квоты хранилища на диске (`1 ГБ` базово + докупка `+1 ГБ` за Stars, физический резерв диска сервера) и автоочистка через **45 дней** (продление до 2 месяцев за Stars, анлим для админов).
- Команды `/usage` (занятые ГБ, дни до удаления и быстрые кнопки пополнения) и `/storage`.
- Веб-панель / Telegram Mini App с поиском, фильтрами по дате/типу, галереей медиа, сводкой и экспортом диалогов в `TXT` / `HTML`.
- Скрипт `scripts/update_vpn.py` для настройки локального `sing-box` SOCKS5/HTTP-прокси из VLESS-подписки (без хранения ключей в репозитории).

---

## Быстрая установка (Linux и FreeBSD)

Установщик `install.sh` автоматически поставит зависимости, создаст `.venv`, интерактивно соберёт `.env` со случайным `WEB_SECRET`, прогонит автотесты и настроит автозапуск (`systemd` на Linux или `rc.d` на FreeBSD):

```sh
curl -fsSL https://raw.githubusercontent.com/netanyahy/TelegrammChatBot/main/install.sh -o install.sh
sh install.sh
```

Либо после клонирования репозитория:

```sh
git clone https://github.com/netanyahy/TelegrammChatBot.git
cd TelegrammChatBot
chmod +x install.sh
./install.sh
```

> Перед запуском проверьте, что у вас есть `BOT_TOKEN` от `@BotFather` (и включён **Business Mode** в настройках бота у `@BotFather`), а также ваш числовой Telegram User ID (узнать можно через `@userinfobot`).

---

## Ручная установка

### Linux (Ubuntu / Debian)
```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip
git clone https://github.com/netanyahy/TelegrammChatBot.git
cd TelegrammChatBot
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
# Заполните BOT_TOKEN, ADMIN_IDS и случайный WEB_SECRET (python3 -c "import secrets; print(secrets.token_hex(32))")
.venv/bin/python -m tests.smoke_test
.venv/bin/python -m bot.main
```

### FreeBSD
```sh
pkg install -y git python312 py312-sqlite3
git clone https://github.com/netanyahy/TelegrammChatBot.git
cd TelegrammChatBot
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
# Заполните BOT_TOKEN, ADMIN_IDS и случайный WEB_SECRET в .env (chmod 600 .env)
.venv/bin/python -m tests.smoke_test
.venv/bin/python -m bot.main
```

---

## Управление сервисом

- **Linux (`systemd`):**
  ```bash
  sudo systemctl status diath
  sudo systemctl restart diath
  sudo journalctl -u diath -f
  ```
- **FreeBSD (`rc.d`):**
  ```sh
  service diath status
  service diath restart
  tail -f /var/log/diath.log
  ```

---

## Прокси / VPN и Telegram Mini App

1. **Прокси для Telegram API (если на сервере блокируется `api.telegram.org`):**
   Установите `sing-box`, затем обновите конфиг из своей `https://`-подписки или `vless://`-ключа скриптом:
   ```sh
   python3 scripts/update_vpn.py
   ```
   И укажите `PROXY_URL=socks5://127.0.0.1:1080` в `.env`.

2. **HTTPS для Telegram Mini App:**
   Telegram разрешает открывать Mini App только по `https://`. В продакшене рекомендуется поставить reverse-proxy (Nginx / Caddy) на `127.0.0.1:8080` со своим доменом и прописать `WEB_BASE_URL=https://your-domain.example` в `.env`.

---

## Основные команды бота

| Команда | Описание |
|---|---|
| `/start` | Главное меню, инструкция подключения и кнопка Mini App |
| `/usage` | Занятые ГБ, дни до автоудаления и быстрое пополнение |
| `/storage` | Детальная статистика хранилища, покупка +1 ГБ / +1 мес и очистка кэша |
| `/web` | Открыть веб-панель / Mini App |
| `/status` | Статус подключения Telegram Business |
| `/stats` | Сводка по перехваченным событиям |
| `/settings` | Переключатели уведомлений и автосейва |
| `/admin`, `/allow`, `/deny`, `/addgb`, `/adddays` | Админ-управление доступом, квотами и сроками хранения |

---

## Безопасность
- Никогда не коммитьте `.env`, `data/`, `media/`, `templates/` и `sing-box.json`.
- При публикации в интернет всегда держите `WEB_NO_AUTH=false` и длинный случайный `WEB_SECRET` (`>= 32` символов).

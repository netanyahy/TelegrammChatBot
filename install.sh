#!/bin/sh
# DiaTh Installer for Linux (systemd) and FreeBSD (rc.d)
set -eu

REPO_URL="${DIATH_REPO_URL:-https://github.com/netanyahy/TelegrammChatBot.git}"
SERVICE_NAME="diath"
OS_NAME="$(uname -s)"

say() {
    printf '%s\n' "$*"
}

warn() {
    printf '⚠️  %s\n' "$*" >&2
}

die() {
    printf '❌ %s\n' "$*" >&2
    exit 1
}

prompt() {
    _label="$1"
    _default="${2:-}"
    if [ -n "$_default" ]; then
        printf '%s [%s]: ' "$_label" "$_default" >&2
    else
        printf '%s: ' "$_label" >&2
    fi
    if [ -r /dev/tty ]; then
        IFS= read -r _ans </dev/tty || _ans=""
    else
        IFS= read -r _ans || _ans=""
    fi
    if [ -z "$_ans" ]; then
        printf '%s' "$_default"
    else
        printf '%s' "$_ans"
    fi
}

run_priv() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        die "Нужны права root (или sudo) для выполнения: $*"
    fi
}

install_os_packages() {
    say "🔍 Проверка системных пакетов ($OS_NAME)..."
    case "$OS_NAME" in
        FreeBSD)
            if ! command -v pkg >/dev/null 2>&1; then
                die "Пакетный менеджер pkg не найден."
            fi
            _need=""
            command -v git >/dev/null 2>&1 || _need="$_need git"
            command -v python3 >/dev/null 2>&1 || _need="$_need python312 py312-sqlite3"
            if [ -n "$_need" ]; then
                say "📦 Устанавливаю пакеты FreeBSD:$_need"
                # shellcheck disable=SC2086
                run_priv pkg install -y $_need
            fi
            if ! python3 -c "import sqlite3" >/dev/null 2>&1; then
                _py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}{sys.version_info.minor}")')"
                run_priv pkg install -y "py${_py_ver}-sqlite3"
            fi
            ;;
        Linux)
            if command -v apt-get >/dev/null 2>&1; then
                run_priv apt-get update -y
                run_priv apt-get install -y git python3 python3-venv python3-pip
            elif command -v dnf >/dev/null 2>&1; then
                run_priv dnf install -y git python3 python3-pip
            elif command -v yum >/dev/null 2>&1; then
                run_priv yum install -y git python3 python3-pip
            elif command -v pacman >/dev/null 2>&1; then
                run_priv pacman -Sy --noconfirm git python python-pip
            else
                command -v python3 >/dev/null 2>&1 || die "Установите python3, venv и git вручную."
            fi
            ;;
        *)
            die "Неподдерживаемая ОС: $OS_NAME (поддерживаются Linux и FreeBSD)."
            ;;
    esac
}

prepare_repo() {
    if [ -f "./bot/main.py" ] && [ -f "./requirements.txt" ]; then
        INSTALL_DIR="$(pwd)"
        say "📁 Использую текущий каталог: $INSTALL_DIR"
        return
    fi

    if [ "$(id -u)" -eq 0 ]; then
        _default_dir="/opt/diath-bot"
    else
        _default_dir="$HOME/diath-bot"
    fi
    INSTALL_DIR="$(prompt "Куда установить бота" "$_default_dir")"
    if [ -d "$INSTALL_DIR/.git" ]; then
        say "🔄 Обновляю существующий репозиторий в $INSTALL_DIR..."
        git -C "$INSTALL_DIR" pull --ff-only
    else
        say "⬇️ Клонирую репозиторий в $INSTALL_DIR..."
        mkdir -p "$(dirname "$INSTALL_DIR")"
        git clone "$REPO_URL" "$INSTALL_DIR"
    fi
}

setup_venv() {
    cd "$INSTALL_DIR"
    if [ ! -d ".venv" ]; then
        say "🐍 Создаю виртуальное окружение .venv..."
        python3 -m venv .venv
    fi
    say "📦 Устанавливаю Python-зависимости..."
    .venv/bin/python -m pip install --upgrade pip >/dev/null
    .venv/bin/pip install -r requirements.txt
}

configure_env() {
    cd "$INSTALL_DIR"
    if [ -f ".env" ]; then
        _ow="$(prompt "Файл .env уже существует. Перезаписать? [y/N]" "N")"
        case "$_ow" in
            y|Y|yes|YES|д|Д|да|ДА) ;;
            *)
                say "⏭ Оставляю текущий .env без изменений."
                return
                ;;
        esac
    fi

    say ""
    say "⚙️  Настройка конфигурации (.env)"
    BOT_TOKEN=""
    while [ -z "$BOT_TOKEN" ]; do
        BOT_TOKEN="$(prompt "Введите BOT_TOKEN от @BotFather" "")"
        [ -n "$BOT_TOKEN" ] || warn "BOT_TOKEN не может быть пустым."
    done

    ADMIN_IDS=""
    while [ -z "$ADMIN_IDS" ]; do
        ADMIN_IDS="$(prompt "Ваш числовой Telegram User ID (ADMIN_IDS)" "")"
        [ -n "$ADMIN_IDS" ] || warn "Укажите хотя бы один ADMIN_ID."
    done

    BOT_BRAND="$(prompt "Название бренда бота" "DiaTh")"
    ACCESS_PRICE_STARS="$(prompt "Цена доступа в Telegram Stars" "15")"
    BASE_STORAGE_GB="$(prompt "Базовая квота диска на пользователя (ГБ)" "1")"
    STORAGE_PACK_1GB_STARS="$(prompt "Цена +1 ГБ в Stars" "10")"
    DEFAULT_RETENTION_DAYS="$(prompt "Автоочистка старых сообщений/фото (дней)" "45")"
    RETENTION_MONTH_STARS="$(prompt "Цена продления хранения на +1 мес (Stars)" "30")"
    PROXY_URL="$(prompt "SOCKS5/HTTP прокси (Enter если не нужен, например socks5://127.0.0.1:1080)" "")"
    WEB_BASE_URL="$(prompt "HTTPS-домен для Mini App (Enter если пока без домена)" "")"
    WEB_SECRET="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"

    export BOT_TOKEN ADMIN_IDS BOT_BRAND ACCESS_PRICE_STARS BASE_STORAGE_GB \
           STORAGE_PACK_1GB_STARS DEFAULT_RETENTION_DAYS RETENTION_MONTH_STARS \
           PROXY_URL WEB_BASE_URL WEB_SECRET

    .venv/bin/python - <<'PY'
import os
from pathlib import Path

lines = [
    f"BOT_TOKEN={os.environ['BOT_TOKEN']}",
    f"PROXY_URL={os.environ['PROXY_URL']}",
    f"BOT_BRAND={os.environ['BOT_BRAND']}",
    f"ADMIN_IDS={os.environ['ADMIN_IDS']}",
    f"ACCESS_PRICE_STARS={os.environ['ACCESS_PRICE_STARS']}",
    f"BASE_STORAGE_GB={os.environ['BASE_STORAGE_GB']}",
    f"STORAGE_PACK_1GB_STARS={os.environ['STORAGE_PACK_1GB_STARS']}",
    "MIN_SERVER_FREE_GB=6",
    "ADMIN_UNLIMITED_STORAGE=true",
    "CACHE_STICKERS=false",
    f"DEFAULT_RETENTION_DAYS={os.environ['DEFAULT_RETENTION_DAYS']}",
    "RETENTION_MONTH_DAYS=30",
    f"RETENTION_MONTH_STARS={os.environ['RETENTION_MONTH_STARS']}",
    "RETENTION_MAX_MONTHS=2",
    "ADMIN_UNLIMITED_RETENTION=true",
    "WEB_ENABLED=true",
    "WEB_HOST=127.0.0.1",
    "WEB_PORT=8080",
    f"WEB_BASE_URL={os.environ['WEB_BASE_URL']}",
    f"WEB_SECRET={os.environ['WEB_SECRET']}",
    "WEB_NO_AUTH=false",
    "WEB_TUNNEL_LOG=",
    "SOURCE_URL=https://github.com/netanyahy/TelegrammChatBot",
]
fd = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
PY
    say "✅ Файл .env создан (права 0600)."
}

run_smoke_tests() {
    cd "$INSTALL_DIR"
    say "🧪 Запускаю автотесты (tests.smoke_test)..."
    .venv/bin/python -m tests.smoke_test
}

install_service() {
    _ans="$(prompt "Установить и запустить сервис автозапуска ($SERVICE_NAME)? [Y/n]" "Y")"
    case "$_ans" in
        n|N|no|NO|н|Н|нет|НЕТ)
            say "⏭ Сервис пропущен. Ручной запуск: cd $INSTALL_DIR && .venv/bin/python -m bot.main"
            return
            ;;
    esac

    if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
        warn "Нет прав root/sudo — пропускаю установку системного сервиса."
        return
    fi

    case "$OS_NAME" in
        Linux)
            if ! command -v systemctl >/dev/null 2>&1; then
                warn "systemd (systemctl) не найден — запускайте бота вручную."
                return
            fi
            _run_user="$(id -un)"
            _unit_tmp="$(mktemp)"
            cat > "$_unit_tmp" <<EOF
[Unit]
Description=DiaTh Telegram Business Guard & Web Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${_run_user}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/.venv/bin/python -u -m bot.main
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
            run_priv mv "$_unit_tmp" "/etc/systemd/system/${SERVICE_NAME}.service"
            run_priv chmod 0644 "/etc/systemd/system/${SERVICE_NAME}.service"
            run_priv systemctl daemon-reload
            run_priv systemctl enable --now "$SERVICE_NAME"
            say "✅ Сервис systemd '${SERVICE_NAME}' запущен."
            say "   Статус: sudo systemctl status ${SERVICE_NAME}"
            say "   Логи:   sudo journalctl -u ${SERVICE_NAME} -f"
            ;;
        FreeBSD)
            _rc_tmp="$(mktemp)"
            cat > "$_rc_tmp" <<EOF
#!/bin/sh

# PROVIDE: ${SERVICE_NAME}
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="${SERVICE_NAME}"
rcvar="${SERVICE_NAME}_enable"
pidfile="/var/run/\${name}.pid"
procname="${INSTALL_DIR}/.venv/bin/python"
command="/usr/sbin/daemon"
command_args="-f -r -P \${pidfile} -t \${name} -o /var/log/\${name}.log ${INSTALL_DIR}/.venv/bin/python -u -m bot.main"

load_rc_config \$name
run_rc_command "\$1"
EOF
            run_priv mv "$_rc_tmp" "/usr/local/etc/rc.d/${SERVICE_NAME}"
            run_priv chmod 0755 "/usr/local/etc/rc.d/${SERVICE_NAME}"
            run_priv sysrc "${SERVICE_NAME}_enable=YES" >/dev/null
            run_priv sh -c "service ${SERVICE_NAME} restart </dev/null >/dev/null 2>&1 || service ${SERVICE_NAME} start </dev/null >/dev/null 2>&1"
            say "✅ Сервис FreeBSD '${SERVICE_NAME}' запущен."
            say "   Статус: service ${SERVICE_NAME} status"
            say "   Логи:   tail -f /var/log/${SERVICE_NAME}.log"
            ;;
    esac
}

say "🚀 Установщик DiaTh (Linux & FreeBSD)"
install_os_packages
prepare_repo
setup_venv
configure_env
run_smoke_tests
install_service

say ""
say "🎉 Готово! Бот установлен в: $INSTALL_DIR"
say "💡 Если сервер в стране с блокировкой Telegram API — настройте прокси через scripts/update_vpn.py"
say "🌐 Для Telegram Mini App нужен HTTPS-домен (WEB_BASE_URL=https://...) на 127.0.0.1:8080"

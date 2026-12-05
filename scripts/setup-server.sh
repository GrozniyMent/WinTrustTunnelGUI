#!/usr/bin/env bash
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

INSTALL_DIR="/opt/trusttunnel-docker"
CONTAINER_NAME="trusttunnel-endpoint"
IMAGE_NAME="trusttunnel-official:local"

LANG_CODE="${LANG_CODE:-}"
for arg in "$@"; do
    case "$arg" in
        --lang=en|-e|--en) LANG_CODE="en" ;;
        --lang=ru|-r|--ru) LANG_CODE="ru" ;;
    esac
done

if [[ -z "$LANG_CODE" ]]; then
    clear
    echo -e "${CYAN}${BOLD}Select language / Выберите язык:${NC}"
    echo "  1) Русский (RU)"
    echo "  2) English (EN)"
    read -rp "Choice / Выбор [1-2, default 1]: " lang_choice
    case "${lang_choice:-1}" in
        2|en|EN) LANG_CODE="en" ;;
        *)       LANG_CODE="ru" ;;
    esac
fi

msg() {
    if [[ "$LANG_CODE" == "en" ]]; then
        echo -e "$2"
    else
        echo -e "$1"
    fi
}

print_banner() {
    clear
    echo -e "${CYAN}${BOLD}=================================================================${NC}"
    echo -e "${CYAN}${BOLD}        TrustTunnel Server Docker Wizard (by GrozniyMent)        ${NC}"
    echo -e "${CYAN}${BOLD}=================================================================${NC}"
    echo ""
}

log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

if [[ $EUID -ne 0 ]]; then
   log_err "$(msg "Этот скрипт должен запускаться с правами root (используйте sudo)." "This script must be run as root (use sudo).")"
fi

print_banner
log_info "$(msg "Проверка системных пакетов и Docker..." "Checking system packages and Docker...")"

for pkg in curl git openssl jq cron ca-certificates; do
    if ! command -v "$pkg" &>/dev/null; then
        apt-get update -qq && apt-get install -y -qq "$pkg"
    fi
done

if ! command -v docker &>/dev/null; then
    log_warn "$(msg "Docker не найден. Устанавливаем официальный Docker Engine..." "Docker not found. Installing official Docker Engine...")"
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker
    log_ok "$(msg "Docker успешно установлен." "Docker installed successfully.")"
fi

PUBLIC_IP=$(curl -s -4 ifconfig.me || curl -s -4 icanhazip.com || echo "127.0.0.1")
log_ok "$(msg "Внешний IPv4 вашего сервера: ${BOLD}${PUBLIC_IP}${NC}\n" "Server public IPv4: ${BOLD}${PUBLIC_IP}${NC}\n")"

msg "${BOLD}Шаг 1: Настройка адресации и динамического DNS (DDNS)${NC}" \
    "${BOLD}Step 1: Addressing and Dynamic DNS (DDNS) Setup${NC}"
msg "  1) Свой собственный домен (A-запись уже направлена на $PUBLIC_IP)" \
    "  1) Custom domain (A-record already points to $PUBLIC_IP)"
msg "  2) DuckDNS.org      (Бесплатный DDNS + автообновление по токену)" \
    "  2) DuckDNS.org      (Free DDNS + token auto-update)"
msg "  3) No-IP.com        (Бесплатный DDNS + автообновление по логину/паролю)" \
    "  3) No-IP.com        (Free DDNS + login/password auto-update)"
msg "  4) Dynu.com         (Бесплатный DDNS + автообновление)" \
    "  4) Dynu.com         (Free DDNS + auto-update)"
msg "  5) FreeDNS Afraid   (Бесплатный DDNS + автообновление по хэшу)" \
    "  5) FreeDNS Afraid   (Free DDNS + hash auto-update)"
msg "  6) Без домена       (Работа напрямую по IP $PUBLIC_IP + Fake SNI)" \
    "  6) No domain        (Direct IP $PUBLIC_IP + Fake SNI)"

read -rp "$(msg "Выберите вариант [1-6, по умолчанию 6]: " "Select option [1-6, default 6]: ")" DOMAIN_CHOICE
DOMAIN_CHOICE=${DOMAIN_CHOICE:-6}

DDNS_CRON_CMD=""
SERVER_DOMAIN=""

case "$DOMAIN_CHOICE" in
    1)
        read -rp "$(msg "Введите ваш домен (например, vpn.mydomain.com): " "Enter your domain (e.g., vpn.mydomain.com): ")" SERVER_DOMAIN
        ;;
    2)
        read -rp "$(msg "Введите поддомен DuckDNS (без .duckdns.org): " "Enter DuckDNS subdomain (without .duckdns.org): ")" DUCK_SUB
        read -rp "$(msg "Введите токен DuckDNS: " "Enter DuckDNS token: ")" DUCK_TOKEN
        SERVER_DOMAIN="${DUCK_SUB}.duckdns.org"
        DDNS_CRON_CMD="curl -fsSL \"https://www.duckdns.org/update?domains=${DUCK_SUB}&token=${DUCK_TOKEN}&ip=\" >/dev/null 2>&1"
        ;;
    3)
        read -rp "$(msg "Введите ваш хост No-IP (например, myvpn.ddns.net): " "Enter your No-IP hostname (e.g., myvpn.ddns.net): ")" SERVER_DOMAIN
        read -rp "$(msg "Введите логин (email) No-IP: " "Enter No-IP username (email): ")" NOIP_USER
        read -rsp "$(msg "Введите пароль No-IP: " "Enter No-IP password: ")" NOIP_PASS; echo ""
        DDNS_CRON_CMD="curl -fsSL --user \"${NOIP_USER}:${NOIP_PASS}\" \"https://dynupdate.no-ip.com/nic/update?hostname=${SERVER_DOMAIN}\" >/dev/null 2>&1"
        ;;
    4)
        read -rp "$(msg "Введите ваш хост Dynu (например, myvpn.dynu.net): " "Enter your Dynu hostname (e.g., myvpn.dynu.net): ")" SERVER_DOMAIN
        read -rp "$(msg "Введите логин Dynu: " "Enter Dynu username: ")" DYNU_USER
        read -rsp "$(msg "Введите пароль (или IP Update Password) Dynu: " "Enter Dynu password (or IP Update Password): ")" DYNU_PASS; echo ""
        DDNS_CRON_CMD="curl -fsSL \"https://api.dynu.com/nic/update?hostname=${SERVER_DOMAIN}&username=${DYNU_USER}&password=${DYNU_PASS}\" >/dev/null 2>&1"
        ;;
    5)
        read -rp "$(msg "Введите ваш домен из FreeDNS (Afraid.org): " "Enter your FreeDNS (Afraid.org) domain: ")" SERVER_DOMAIN
        read -rp "$(msg "Введите Direct Update URL или Hash-ключ FreeDNS: " "Enter FreeDNS Direct Update URL or Hash key: ")" FREEDNS_KEY
        if [[ "$FREEDNS_KEY" == http* ]]; then
            DDNS_CRON_CMD="curl -fsSL \"${FREEDNS_KEY}\" >/dev/null 2>&1"
        else
            DDNS_CRON_CMD="curl -fsSL \"https://freedns.afraid.org/dynamic/update.php?${FREEDNS_KEY}\" >/dev/null 2>&1"
        fi
        ;;
    6)
        SERVER_DOMAIN="$PUBLIC_IP"
        ;;
    *)
        log_err "$(msg "Неверный выбор." "Invalid choice.")"
        ;;
esac

if [[ -n "$DDNS_CRON_CMD" ]]; then
    log_info "$(msg "Обновляем IP у DDNS-провайдера и добавляем задачу в cron..." "Updating IP with DDNS provider and adding cron job...")"
    eval "$DDNS_CRON_CMD" || log_warn "$(msg "Не удалось выполнить первичный запрос к DDNS, проверьте данные." "Initial DDNS update failed, please verify credentials.")"
    cat <<EOF > /etc/cron.d/trusttunnel-ddns
*/5 * * * * root $DDNS_CRON_CMD
EOF
    chmod 644 /etc/cron.d/trusttunnel-ddns
    log_ok "$(msg "DDNS настроен на домен: ${BOLD}${SERVER_DOMAIN}${NC}" "DDNS configured for domain: ${BOLD}${SERVER_DOMAIN}${NC}")"
fi

echo ""
msg "${BOLD}Шаг 2: Настройка Fake SNI (Маскировка TLS под разрешенные ресурсы)${NC}" \
    "${BOLD}Step 2: Fake SNI Setup (Masking TLS traffic as allowed services)${NC}"
msg "Выберите домен для маскировки трафика (SNI):" \
    "Select a domain to mask traffic (SNI):"
echo "  1) www.microsoft.com"
echo "  2) dl.google.com"
echo "  3) st.ozone.ru"
echo "  4) vk.com"
msg "  5) Ввести свой Fake SNI вручную" \
    "  5) Enter custom Fake SNI manually"
read -rp "$(msg "Выберите вариант [1-5, по умолчанию 1]: " "Select option [1-5, default 1]: ")" SNI_CHOICE
SNI_CHOICE=${SNI_CHOICE:-1}

case "$SNI_CHOICE" in
    1) FAKE_SNI="www.microsoft.com" ;;
    2) FAKE_SNI="dl.google.com" ;;
    3) FAKE_SNI="st.ozone.ru" ;;
    4) FAKE_SNI="vk.com" ;;
    5) read -rp "$(msg "Введите домен для Fake SNI: " "Enter custom Fake SNI domain: ")" FAKE_SNI ;;
    *) FAKE_SNI="www.microsoft.com" ;;
esac
log_ok "$(msg "Выбран Fake SNI: ${BOLD}${FAKE_SNI}${NC}" "Selected Fake SNI: ${BOLD}${FAKE_SNI}${NC}")"

echo ""
msg "${BOLD}Шаг 3: Режим работы TLS-сертификатов${NC}" \
    "${BOLD}Step 3: TLS Certificate Mode${NC}"
if [[ "$DOMAIN_CHOICE" == "6" ]]; then
    CERT_MODE=1
    log_info "$(msg "Так как выбран режим без домена (по IP), используется самоподписанный сертификат под Fake SNI ($FAKE_SNI)." "Direct IP mode selected; using self-signed certificate for Fake SNI ($FAKE_SNI).")"
else
    msg "  1) Только Fake SNI (Stealth-режим: самоподписанный сертификат сразу на $FAKE_SNI)" \
        "  1) Fake SNI only (Stealth mode: self-signed certificate directly for $FAKE_SNI)"
    msg "  2) Let's Encrypt на $SERVER_DOMAIN + дополнительный хост с Fake SNI ($FAKE_SNI)" \
        "  2) Let's Encrypt for $SERVER_DOMAIN + additional Fake SNI host ($FAKE_SNI)"
    read -rp "$(msg "Выберите режим [1-2, по умолчанию 1]: " "Select mode [1-2, default 1]: ")" CERT_MODE
    CERT_MODE=${CERT_MODE:-1}
fi

ACME_EMAIL=""
if [[ "$CERT_MODE" == "2" ]]; then
    read -rp "$(msg "Введите ваш Email для уведомлений Let's Encrypt: " "Enter your Email for Let's Encrypt notifications: ")" ACME_EMAIL
fi

echo ""
msg "${BOLD}Шаг 4: Параметры безопасности и доступа${NC}" \
    "${BOLD}Step 4: Security and Access Parameters${NC}"
read -rp "$(msg "Введите внешний порт сервера (TCP/UDP) [по умолчанию 443]: " "Enter external server port (TCP/UDP) [default 443]: ")" LISTEN_PORT
LISTEN_PORT=${LISTEN_PORT:-443}

read -rp "$(msg "Введите имя пользователя VPN [по умолчанию admin]: " "Enter VPN username [default admin]: ")" VPN_USER
VPN_USER=${VPN_USER:-admin}

DEFAULT_PASS=$(openssl rand -base64 12 | tr -dc 'a-zA-Z0-9')
read -rp "$(msg "Введите пароль пользователя [по умолчанию $DEFAULT_PASS]: " "Enter VPN password [default $DEFAULT_PASS]: ")" VPN_PASS
VPN_PASS=${VPN_PASS:-$DEFAULT_PASS}

read -rp "$(msg "Сгенерировать фильтр TLS Client Random Prefix для защиты от активного зондирования? (y/n) [y]: " "Generate TLS Client Random Prefix filter for active probing protection? (y/n) [y]: ")" USE_CRP
USE_CRP=${USE_CRP:-y}

echo ""
msg "${BOLD}Шаг 5: Способ создания официального Docker-образа${NC}" \
    "${BOLD}Step 5: Official Docker Image Build Method${NC}"
msg "  1) Быстрый (~15 сек): Официальный релиз из GitHub (TrustTunnel/TrustTunnel) поверх debian:bookworm-slim" \
    "  1) Fast (~15 sec): Official GitHub release (TrustTunnel/TrustTunnel) on debian:bookworm-slim"
msg "  2) Полная компиляция (~10 мин): git clone официального репо AdGuard и сборка Rust-исходников на сервере" \
    "  2) Full compilation (~10 min): git clone official AdGuard repo and build Rust sources on server"
read -rp "$(msg "Выберите способ [1-2, по умолчанию 1]: " "Select method [1-2, default 1]: ")" BUILD_METHOD
BUILD_METHOD=${BUILD_METHOD:-1}

mkdir -p "$INSTALL_DIR/data/certs"
cd "$INSTALL_DIR"

if [[ "$BUILD_METHOD" == "1" ]]; then
    log_info "$(msg "Получение актуальной версии TrustTunnel с GitHub..." "Fetching latest TrustTunnel version from GitHub...")"
    LATEST_VER=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
        https://github.com/TrustTunnel/TrustTunnel/releases/latest \
        | sed -n 's|.*/releases/tag/v\{0,1\}||p')
    if [[ -z "$LATEST_VER" || "$LATEST_VER" == "null" ]]; then
        log_err "$(msg "Не удалось определить последнюю версию TrustTunnel." "Failed to detect latest TrustTunnel version.")"
    fi
    log_ok "$(msg "Найдена версия: v${LATEST_VER}" "Found version: v${LATEST_VER}")"

    log_info "$(msg "Формирование чистого Dockerfile с официальным инсталлятором TrustTunnel..." "Creating clean Dockerfile with official TrustTunnel installer...")"
    cat <<EOF > "$INSTALL_DIR/Dockerfile"
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl iproute2 openssl tar && \
    rm -rf /var/lib/apt/lists/*

ENV USER=root

RUN curl -fsSL https://raw.githubusercontent.com/TrustTunnel/TrustTunnel/refs/heads/master/scripts/install.sh | sh -s - -V ${LATEST_VER} && \
    cp /opt/trusttunnel/trusttunnel_endpoint /bin/

WORKDIR /trusttunnel_endpoint
VOLUME /trusttunnel_endpoint
ENTRYPOINT ["/bin/trusttunnel_endpoint", "vpn.toml", "hosts.toml"]
EOF
    docker build -t "$IMAGE_NAME" "$INSTALL_DIR"
else
    log_info "$(msg "Клонирование официального репозитория https://github.com/TrustTunnel/TrustTunnel.git..." "Cloning official repository https://github.com/TrustTunnel/TrustTunnel.git...")"
    rm -rf "$INSTALL_DIR/src"
    git clone --depth 1 https://github.com/TrustTunnel/TrustTunnel.git "$INSTALL_DIR/src"
    log_info "$(msg "Компиляция Docker-образа из исходного кода Rust (это займет несколько минут)..." "Building Docker image from Rust source code (this will take a few minutes)...")"
    docker build -t "$IMAGE_NAME" "$INSTALL_DIR/src"
fi

log_ok "$(msg "Официальный образ $IMAGE_NAME успешно собран." "Official image $IMAGE_NAME built successfully.")"

log_info "$(msg "Генерация базовой конфигурации через штатный setup_wizard..." "Generating base configuration via official setup_wizard...")"

PRIMARY_HOST="$FAKE_SNI"
WIZARD_ARGS=(
    "-m" "non-interactive"
    "-a" "0.0.0.0:8443"
    "-c" "${VPN_USER}:${VPN_PASS}"
    "-n" "${PRIMARY_HOST}"
    "--lib-settings" "vpn.toml"
    "--hosts-settings" "hosts.toml"
)

if [[ "$CERT_MODE" == "2" ]]; then
    PRIMARY_HOST="$SERVER_DOMAIN"
    WIZARD_ARGS=(
        "-m" "non-interactive"
        "-a" "0.0.0.0:8443"
        "-c" "${VPN_USER}:${VPN_PASS}"
        "-n" "${SERVER_DOMAIN}"
        "--lib-settings" "vpn.toml"
        "--hosts-settings" "hosts.toml"
        "--cert-type" "letsencrypt"
        "--acme-email" "${ACME_EMAIL}"
    )
else
    WIZARD_ARGS+=("--cert-type" "self-signed")
fi

docker run --rm \
    -p 80:80 \
    -v "$INSTALL_DIR/data:/trusttunnel_endpoint" \
    --entrypoint /bin/trusttunnel_endpoint \
    "$IMAGE_NAME" --setup-wizard "${WIZARD_ARGS[@]}"

if [[ "$CERT_MODE" == "2" && "$FAKE_SNI" != "$SERVER_DOMAIN" ]]; then
    log_info "$(msg "Добавление дополнительного TLS-хоста для Fake SNI ($FAKE_SNI)..." "Adding additional TLS host for Fake SNI ($FAKE_SNI)...")"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -days 3650 -nodes \
        -keyout "$INSTALL_DIR/data/certs/fakesni_key.pem" \
        -out "$INSTALL_DIR/data/certs/fakesni_cert.pem" \
        -subj "/CN=${FAKE_SNI}" \
        -addext "subjectAltName=DNS:${FAKE_SNI}" 2>/dev/null

    cat <<EOF >> "$INSTALL_DIR/data/hosts.toml"

[[main_hosts]]
hostname = "${FAKE_SNI}"
cert_chain_path = "certs/fakesni_cert.pem"
private_key_path = "certs/fakesni_key.pem"
EOF
fi

log_info "$(msg "Оптимизация сетевого стека ядра (IP Forwarding + BBR)..." "Optimizing kernel network stack (IP Forwarding + BBR)...")"
cat <<EOF > /etc/sysctl.d/99-trusttunnel.conf
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null 2>&1 || true

log_info "$(msg "Запуск контейнера $CONTAINER_NAME..." "Starting container $CONTAINER_NAME...")"
docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true

docker run -d \
    --name "$CONTAINER_NAME" \
    --restart unless-stopped \
    --cap-add NET_ADMIN \
    -p "${LISTEN_PORT}:8443/tcp" \
    -p "${LISTEN_PORT}:8443/udp" \
    -v "$INSTALL_DIR/data:/trusttunnel_endpoint" \
    --entrypoint /bin/trusttunnel_endpoint \
    "$IMAGE_NAME" vpn.toml hosts.toml

sleep 2

CONNECT_TARGET="${SERVER_DOMAIN}:${LISTEN_PORT}"
EXPORT_FLAGS=("-c" "$VPN_USER" "-a" "$CONNECT_TARGET")

if [[ "${USE_CRP,,}" == "y" ]]; then
    EXPORT_FLAGS+=("--generate-client-random-prefix")
fi

log_info "$(msg "Экспорт клиентской конфигурации и Deep-Link (tt://)..." "Exporting client configuration and Deep-Link (tt://)...")"

CLIENT_TOML="$INSTALL_DIR/client_${VPN_USER}.toml"

docker exec "$CONTAINER_NAME" /bin/trusttunnel_endpoint vpn.toml hosts.toml \
    "${EXPORT_FLAGS[@]}" --format toml > "$CLIENT_TOML" 2>/dev/null || \
docker exec "$CONTAINER_NAME" /bin/trusttunnel_endpoint vpn.toml hosts.toml \
    -c "$VPN_USER" -a "$CONNECT_TARGET" > "$CLIENT_TOML"

if [[ "$CERT_MODE" == "2" && "$FAKE_SNI" != "$SERVER_DOMAIN" ]]; then
    sed -i "s/hostname = \".*\"/hostname = \"${FAKE_SNI}\"/" "$CLIENT_TOML"
fi

CRP_VALUE=$(grep -E '^[[:space:]]*client_random(_prefix)?[[:space:]]*=' "$CLIENT_TOML" "$INSTALL_DIR/data/vpn.toml" 2>/dev/null \
    | head -n 1 | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/' || true)

docker kill -s HUP "$CONTAINER_NAME" >/dev/null 2>&1 || docker restart "$CONTAINER_NAME" >/dev/null 2>&1

DEEPLINK_FLAGS=("-c" "$VPN_USER" "-a" "$CONNECT_TARGET")
RAW_DEEPLINK=""
if [[ -n "$CRP_VALUE" ]]; then
    RAW_DEEPLINK=$(docker exec "$CONTAINER_NAME" /bin/trusttunnel_endpoint vpn.toml hosts.toml \
        "${DEEPLINK_FLAGS[@]}" --client-random-prefix "${CRP_VALUE%%/*}" 2>/dev/null | grep -E "^tt://" | tr -d '\r\n' || true)
fi
if [[ -z "$RAW_DEEPLINK" ]]; then
    RAW_DEEPLINK=$(docker exec "$CONTAINER_NAME" /bin/trusttunnel_endpoint vpn.toml hosts.toml \
        "${DEEPLINK_FLAGS[@]}" 2>/dev/null | grep -E "^tt://" | tr -d '\r\n' || true)
fi

if [[ -n "$RAW_DEEPLINK" ]]; then
    DEEPLINK="$RAW_DEEPLINK"
else
    DEEPLINK="$(msg "См. файл $CLIENT_TOML" "See file $CLIENT_TOML")"
fi

echo ""
echo -e "${GREEN}${BOLD}================================================================${NC}"
msg "${GREEN}${BOLD}          TrustTunnel Server успешно развернут в Docker!        ${NC}" \
    "${GREEN}${BOLD}        TrustTunnel Server successfully deployed in Docker!     ${NC}"
echo -e "${GREEN}${BOLD}================================================================${NC}"
msg " • Статус контейнера : $(docker inspect -f '{{.State.Status}}' $CONTAINER_NAME)" \
    " • Container status  : $(docker inspect -f '{{.State.Status}}' $CONTAINER_NAME)"
msg " • Адрес подключения : ${BOLD}${CONNECT_TARGET}${NC}" \
    " • Connection address: ${BOLD}${CONNECT_TARGET}${NC}"
msg " • Маскировка (SNI)  : ${BOLD}${FAKE_SNI}${NC}" \
    " • Masking (SNI)     : ${BOLD}${FAKE_SNI}${NC}"
msg " • Логин / Пароль    : ${BOLD}${VPN_USER}${NC} / ${BOLD}${VPN_PASS}${NC}" \
    " • Username / Pass   : ${BOLD}${VPN_USER}${NC} / ${BOLD}${VPN_PASS}${NC}"
if [[ -n "$CRP_VALUE" ]]; then
    msg " • Client Random     : ${BOLD}${CRP_VALUE}${NC}" \
        " • Client Random     : ${BOLD}${CRP_VALUE}${NC}"
fi
msg " • Папка конфигов    : ${CYAN}${INSTALL_DIR}/data${NC}" \
    " • Config directory  : ${CYAN}${INSTALL_DIR}/data${NC}"
msg " • Клиентский профиль: ${CYAN}${CLIENT_TOML}${NC}" \
    " • Client profile    : ${CYAN}${CLIENT_TOML}${NC}"
echo ""
msg "${YELLOW}${BOLD}Содержимое файла для вашего GUI / CLI клиента (${CLIENT_TOML}):${NC}" \
    "${YELLOW}${BOLD}Configuration file contents for your GUI / CLI client (${CLIENT_TOML}):${NC}"
echo "----------------------------------------------------------------"
cat "$CLIENT_TOML"
echo "----------------------------------------------------------------"
echo ""
msg "${YELLOW}${BOLD}Deep-Link (для iOS/Android и WinTrustTunnelGUI):${NC}" \
    "${YELLOW}${BOLD}Deep-Link (for iOS/Android and WinTrustTunnelGUI):${NC}"
echo -e "${CYAN}${DEEPLINK}${NC}"
echo ""

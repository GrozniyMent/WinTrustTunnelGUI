#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROJECT_FILE="$PROJECT_ROOT/TrustTunnelGui.csproj"
LAUNCHER_PROJECT="$PROJECT_ROOT/Launcher/TrustTunnelLauncher.csproj"
PUBLISH_DIR="$PROJECT_ROOT/bin/Publish/TrustTunnel"
APP_DIR="$PUBLISH_DIR/app"
DIST_DIR="$PROJECT_ROOT/bin/Dist"
ZIP_PATH="$DIST_DIR/TrustTunnel-win-x64-portable.zip"
TEMP_DIR="$SCRIPT_DIR/temp_build"

echo -e "\033[0;36m[1/5] Скачивание нативных зависимостей...\033[0m"
rm -rf "$TEMP_DIR" && mkdir -p "$TEMP_DIR"

echo " -> Wintun 0.14.1"
curl -sL "https://www.wintun.net/builds/wintun-0.14.1.zip" -o "$TEMP_DIR/wintun.zip"
unzip -q "$TEMP_DIR/wintun.zip" -d "$TEMP_DIR/wintun_ext"
cp "$TEMP_DIR/wintun_ext/wintun/bin/amd64/wintun.dll" "$PROJECT_ROOT/"

echo " -> WinDivert 2.2.2"
curl -sL "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" -o "$TEMP_DIR/windivert.zip"
unzip -q "$TEMP_DIR/windivert.zip" -d "$TEMP_DIR/windivert_ext"
cp "$TEMP_DIR/windivert_ext/WinDivert-2.2.2-A/x64/WinDivert.dll" "$PROJECT_ROOT/"
cp "$TEMP_DIR/windivert_ext/WinDivert-2.2.2-A/x64/WinDivert64.sys" "$PROJECT_ROOT/"

echo " -> trusttunnel_client.exe (поиск Windows x64...)"

TT_ASSET_URL=$(curl -s "https://api.github.com/repos/TrustTunnel/TrustTunnelClient/releases/latest" | grep '"browser_download_url":' | grep -i 'windows' | grep -iE 'amd64|x86_64|x64' | grep '\.zip' | head -n 1 | cut -d '"' -f 4)

if [ -z "$TT_ASSET_URL" ]; then
    echo "Не найден подходящий ZIP-архив для Windows x64!"
    exit 1
fi

curl -sL "$TT_ASSET_URL" -o "$TEMP_DIR/trusttunnel.zip"
unzip -q "$TEMP_DIR/trusttunnel.zip" -d "$TEMP_DIR/tt_ext"
find "$TEMP_DIR/tt_ext" -type f -name "trusttunnel_client.exe" -exec cp {} "$PROJECT_ROOT/" \;

echo -e "\033[0;36m[2/5] Очистка старых сборок...\033[0m"
rm -rf "$PUBLISH_DIR" "$DIST_DIR"
mkdir -p "$APP_DIR" "$DIST_DIR"

echo -e "\033[0;36m[3/5] Компиляция Release (ReadyToRun + Trimmed + Native AOT Launcher)...\033[0m"
dotnet publish "$PROJECT_FILE" \
    -c Release \
    -f net10.0-windows10.0.19041.0 \
    -r win-x64 \
    --self-contained true \
    -o "$APP_DIR"

echo " -> Компиляция Native AOT лаунчера (TrustTunnel.exe)..."
dotnet publish "$LAUNCHER_PROJECT" -c Release -r win-x64 -o "$TEMP_DIR/launcher_pub"
cp "$TEMP_DIR/launcher_pub/TrustTunnel.exe" "$PUBLISH_DIR/TrustTunnel.exe"

echo -e "\033[0;36m[4/5] Очистка лишних локализаций WindowsAppSDK и символов...\033[0m"
find "$APP_DIR" -depth -type d | while read -r dir; do
    name=$(basename "$dir")
    if [[ "$name" =~ ^[a-z]{2}(-[A-Za-z]{2,4})?$ ]] && [[ ! "$name" =~ ^(ru|ru-RU|en|en-US|zh|zh-CN|zh-Hans|zh-Hant)$ ]]; then
        rm -rf "$dir"
    fi
done
find "$PUBLISH_DIR" -type f \( -name "*.pdb" -o -name "*.xml" -o -name "*.lib" -o -name "*.exp" \) -delete

echo -e "\033[0;36m[5/5] Упаковка Portable-архива...\033[0m"
cd "$PUBLISH_DIR"
zip -qr "$ZIP_PATH" ./*
cd "$SCRIPT_DIR"

rm -rf "$TEMP_DIR"
echo -e "\033[0;32mГотово! Архив сохранен в $ZIP_PATH\033[0m"
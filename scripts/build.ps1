$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ProjectRoot = Resolve-Path "$ScriptDir\.."
$ProjectFile     = "$ProjectRoot\TrustTunnelGui.csproj"
$LauncherProject = "$ProjectRoot\Launcher\TrustTunnelLauncher.csproj"
$PublishDir      = "$ProjectRoot\bin\Publish\TrustTunnel"
$AppDir          = "$PublishDir\app"
$DistDir         = "$ProjectRoot\bin\Dist"
$ZipPath     = "$DistDir\TrustTunnel-win-x64-portable.zip"

$TempDir = "$ScriptDir\temp_build"
if (Test-Path $TempDir) { Remove-Item $TempDir -Recurse -Force }
New-Item -ItemType Directory -Path $TempDir | Out-Null

Write-Host "[1/5] Скачивание нативных зависимостей..." -ForegroundColor Cyan

# Wintun
Write-Host " -> Wintun 0.14.1"
Invoke-WebRequest "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile "$TempDir\wintun.zip"
Expand-Archive "$TempDir\wintun.zip" -DestinationPath "$TempDir\wintun_ext" -Force
Copy-Item "$TempDir\wintun_ext\wintun\bin\amd64\wintun.dll" -Destination $ProjectRoot -Force

# WinDivert
Write-Host " -> WinDivert 2.2.2"
Invoke-WebRequest "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" -OutFile "$TempDir\windivert.zip"
Expand-Archive "$TempDir\windivert.zip" -DestinationPath "$TempDir\windivert_ext" -Force
Copy-Item "$TempDir\windivert_ext\WinDivert-2.2.2-A\x64\WinDivert.dll" -Destination $ProjectRoot -Force
Copy-Item "$TempDir\windivert_ext\WinDivert-2.2.2-A\x64\WinDivert64.sys" -Destination $ProjectRoot -Force

# trusttunnel_client.exe
Write-Host " -> trusttunnel_client.exe (поиск Windows x64...)"
$apiRes = Invoke-RestMethod -Uri "https://api.github.com/repos/TrustTunnel/TrustTunnelClient/releases/latest"
$ttAsset = $apiRes.assets | Where-Object { $_.name -match 'windows' -and ($_.name -match 'amd64' -or $_.name -match 'x86_64') -and $_.name -match '\.zip$' } | Select-Object -First 1

if (-not $ttAsset) { throw "Не найден подходящий ZIP-архив для Windows x64!" }
Invoke-WebRequest $ttAsset.browser_download_url -OutFile "$TempDir\trusttunnel.zip"
Expand-Archive "$TempDir\trusttunnel.zip" -DestinationPath "$TempDir\tt_ext" -Force

$ttExe = Get-ChildItem -Path "$TempDir\tt_ext" -Filter "trusttunnel_client.exe" -Recurse | Select-Object -First 1
if (-not $ttExe) { throw "Файл trusttunnel_client.exe не найден внутри скачанного архива!" }
Copy-Item $ttExe.FullName -Destination "$ProjectRoot\trusttunnel_client.exe" -Force

Write-Host "[2/5] Очистка старых сборок..." -ForegroundColor Cyan
if (Test-Path $PublishDir) { Remove-Item $PublishDir -Recurse -Force }
if (Test-Path $DistDir)    { Remove-Item $DistDir -Recurse -Force }
New-Item -ItemType Directory -Path $AppDir -Force | Out-Null
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

Write-Host "[3/5] Компиляция Release (ReadyToRun + Trimmed + Native AOT Launcher)..." -ForegroundColor Cyan
dotnet publish $ProjectFile `
    -c Release `
    -f net10.0-windows10.0.19041.0 `
    -r win-x64 `
    --self-contained true `
    -o $AppDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

Write-Host " -> Компиляция Native AOT лаунчера (TrustTunnel.exe)..." -ForegroundColor Cyan
$LauncherOut = "$TempDir\launcher_pub"
dotnet publish $LauncherProject -c Release -r win-x64 -o $LauncherOut
if ($LASTEXITCODE -ne 0) { throw "Launcher dotnet publish failed with exit code $LASTEXITCODE" }
Copy-Item "$LauncherOut\TrustTunnel.exe" -Destination "$PublishDir\TrustTunnel.exe" -Force

Write-Host "[4/5] Очистка лишних локализаций WindowsAppSDK и символов..." -ForegroundColor Cyan
$KeepLocales = @('ru', 'ru-RU', 'en', 'en-US', 'zh', 'zh-CN', 'zh-Hans', 'zh-Hant')
Get-ChildItem -Path $AppDir -Directory -Recurse |
    Sort-Object { $_.FullName.Length } -Descending |
    Where-Object {
        $_.Name -match '^[a-z]{2}(-[A-Za-z]{2,4})?$' -and $_.Name -notin $KeepLocales
    } |
    ForEach-Object {
        if (Test-Path $_.FullName) { Remove-Item $_.FullName -Recurse -Force }
    }
Get-ChildItem -Path $PublishDir -Include "*.pdb", "*.xml", "*.lib", "*.exp" -Recurse | Remove-Item -Force

Write-Host "[5/5] Упаковка Portable-архива..." -ForegroundColor Cyan
Compress-Archive -Path "$PublishDir\*" -DestinationPath $ZipPath -CompressionLevel Optimal

Remove-Item $TempDir -Recurse -Force
$SizeMB = [Math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
Write-Host "Готово! Архив: $ZipPath ($SizeMB MB)" -ForegroundColor Green
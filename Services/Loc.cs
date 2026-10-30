using System.ComponentModel;
using System.Globalization;

namespace TrustTunnelGui.Services;

public sealed class Loc : INotifyPropertyChanged
{
    public static Loc Instance { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;

    private string currentLang = "en";

    public string CurrentLang => currentLang;
    public bool IsRu => currentLang == "ru";
    public bool IsEn => currentLang == "en";
    public bool IsZh => currentLang == "zh";

    private Loc()
    {
        string saved = Preferences.Default.Get("AppLanguage", "");
        if (string.IsNullOrEmpty(saved))
        {
            string sys = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
            saved = sys switch
            {
                "ru" or "be" or "uk" or "kk" => "ru",
                "zh" => "zh",
                _ => "en"
            };
            Preferences.Default.Set("AppLanguage", saved);
        }
        currentLang = saved;
    }

    public void SetLanguage(string langCode)
    {
        string normalized = langCode.ToLowerInvariant() switch
        {
            "ru" => "ru",
            "zh" => "zh",
            _ => "en"
        };

        if (currentLang == normalized) return;
        currentLang = normalized;
        Preferences.Default.Set("AppLanguage", currentLang);

        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
    }

    private string Pick(string ru, string en, string zh) => currentLang switch
    {
        "ru" => ru,
        "zh" => zh,
        _ => en
    };

    // --- Трей и главное окно ---
    public string TrayOpenWindow => Pick("Открыть окно", "Open Window", "打开窗口");
    public string TrayServerProfile => Pick("Профиль сервера", "Server Profile", "服务器配置");
    public string TrayRouting => Pick("Маршрутизация", "Routing", "路由规则");
    public string TrayExit => Pick("Выход", "Exit", "退出");

    // --- Док подключения ---
    public string BtnConnect => Pick("Подключить", "Connect", "连接");
    public string BtnDisconnect => Pick("Отключить", "Disconnect", "断开");
    public string StatusActive => Pick("Туннель активен", "Tunnel Active", "隧道已激活");
    public string StatusDisconnected => Pick("Не подключено", "Disconnected", "未连接");
    public string NodeNotSet => Pick("Узел не задан", "Node not set", "未设置节点");

    // --- Вкладки ---
    public string TabProfile => Pick("Профиль", "Profile", "配置");
    public string TabRouting => Pick("Маршрутизация", "Routing", "路由");
    public string TabSystem => Pick("Система и логи", "System & Logs", "系统与日志");

    // --- Общие кнопки ---
    public string BtnNew => Pick("+ Новый", "+ New", "+ 新建");
    public string BtnSave => Pick("Сохранить", "Save", "保存");
    public string BtnDelete => Pick("Удалить", "Delete", "删除");
    public string BtnClear => Pick("Очистить", "Clear", "清除");
    public string BtnClearAll => Pick("Очистить все", "Clear all", "全部清除");
    public string BtnCopy => Pick("Копировать", "Copy", "复制");
    public string BtnRefresh => Pick("Обновить", "Refresh", "刷新");
    public string BtnAdd => Pick("Добавить", "Add", "添加");

    // --- Вкладка 0: Профиль ---
    public string SecConnectionProfile => Pick("ПРОФИЛЬ ПОДКЛЮЧЕНИЯ", "CONNECTION PROFILE", "连接配置");
    public string LblActiveProfile => Pick("Активный профиль", "Active profile", "当前配置");
    public string LblProfileName => Pick("Название профиля", "Profile name", "配置名称");
    public string PhProfileName => Pick("Например: Finland #1", "e.g. Finland #1", "例如：Finland #1");

    public string LblImportTitle => Pick("Импорт конфигурации", "Import Configuration", "导入配置");
    public string LblImportDesc => Pick("Заполнить настройки из ссылки или TOML", "Populate settings from URI or TOML", "从链接或 TOML 导入设置");
    public string BtnFromClipboard => Pick("Из буфера", "Clipboard", "从剪贴板");
    public string BtnFromFile => Pick("Из файла...", "From file...", "从文件...");

    public string SecServerParams => Pick("ПАРАМЕТРЫ СЕРВЕРА", "SERVER PARAMETERS", "服务器参数");
    public string LblDomainSni => Pick("Домен (SNI)", "Domain (SNI)", "域名 (SNI)");
    public string LblIpPort => Pick("IP и порт", "IP & Port", "IP 与端口");
    public string LblUsername => Pick("Логин", "Username", "用户名");
    public string LblPassword => Pick("Пароль", "Password", "密码");
    public string LblTransportProtocol => Pick("Транспортный протокол", "Transport protocol", "传输协议");

    public string SecSecurityDpi => Pick("БЕЗОПАСНОСТЬ И DPI", "SECURITY & DPI", "安全与抗封锁 (DPI)");
    public string LblAntiDpiTitle => Pick("Обход DPI (фрагментация пакетов)", "DPI Bypass (packet fragmentation)", "绕过 DPI (数据包分片)");
    public string LblAntiDpiDesc => Pick("Модифицировать TLS-рукопожатие для обхода фильтрации ТСПУ", "Modify TLS handshake to bypass deep packet inspection", "修改 TLS 握手以绕过深度包检测审查");
    public string LblSkipVerifyTitle => Pick("Доверять самоподписанным сертификатам", "Trust self-signed certificates", "信任自签名证书");
    public string LblSkipVerifyDesc => Pick("Отключить строгую проверку цепочки CA", "Disable strict CA chain verification", "禁用严格的 CA 证书链验证");
    public string LblManualTls => Pick("Ручная настройка TLS (Client Random / PEM)", "Manual TLS setup (Client Random / PEM)", "手动 TLS 配置 (Client Random / PEM)");
    public string BtnOptions => Pick("Параметры", "Options", "选项");
    public string LblClientRandom => Pick("Client Random (Hex префикс)", "Client Random (Hex prefix)", "Client Random (Hex 前缀)");
    public string LblCertPem => Pick("Сертификат (PEM)", "Certificate (PEM)", "证书 (PEM)");

    // --- Вкладка 1: Маршрутизация ---
    public string SecRoutingPreset => Pick("ПРЕСЕТ МАРШРУТИЗАЦИИ", "ROUTING PRESET", "路由预设");
    public string LblSelectedPreset => Pick("Выбранный пресет", "Selected preset", "当前预设");
    public string LblPresetName => Pick("Имя пресета", "Preset name", "预设名称");
    public string PhPresetName => Pick("Например: Игры + Discord", "e.g. Games + Discord", "例如：游戏 + Discord");

    public string SecTunnelMode => Pick("РЕЖИМ ТУННЕЛИРОВАНИЯ", "TUNNELING MODE", "隧道模式");
    public string BtnModeTun => Pick("TUN (Весь ПК)", "TUN (System-wide)", "TUN (全局系统)");
    public string BtnModePerApp => Pick("Per-App (.exe)", "Per-App (.exe)", "分应用 (.exe)");
    public string BtnModeSocks => "SOCKS5";

    public string LblTunDesc => Pick("Виртуальный адаптер Wintun перехватывает весь IPv4/IPv6 трафик системы.", "Wintun virtual adapter captures all system IPv4/IPv6 traffic.", "Wintun 虚拟网卡接管系统所有 IPv4/IPv6 流量。");
    public string LblIncludedRoutes => Pick("Включенные маршруты (Included CIDR)", "Included routes (CIDR)", "包含路由 (Included CIDR)");
    public string LblExcludedRoutes => Pick("Исключенные подсети (Обход локальной сети)", "Excluded subnets (LAN bypass)", "排除子网 (绕过局域网)");
    public string LblAllowList => Pick("Белый список доменов (AllowList)", "Domain allowlist (Bypass)", "域名白名单 (直连)");

    public string LblPerAppDesc => Pick("Трафик перехватывается только для выбранных процессов (WinDivert).", "Traffic is intercepted only for selected processes (WinDivert).", "仅拦截所选进程的流量 (WinDivert)。");
    public string LblSelectedApps => Pick("Выбранные приложения", "Selected applications", "已选应用程序");
    public string LblNoSelectedProcs => Pick("Нет выбранных процессов — добавьте вручную или из списка ниже", "No processes selected — add manually or pick below", "未选择进程 — 请手动添加或从下方列表选择");
    public string PhManualProcess => Pick("Имя процесса (напр. firefox.exe)", "Process name (e.g. firefox.exe)", "进程名称 (例如 firefox.exe)");
    public string BtnBrowseExe => Pick("Обзор .exe", "Browse .exe", "浏览 .exe");
    public string TipBrowseExe => Pick("Выбрать исполняемый файл на диске", "Select an executable file on disk", "从磁盘选择可执行文件");
    public string BtnRunningProcs => Pick("Запущенные ▾", "Running ▾", "运行中 ▾");
    public string TipRunningProcs => Pick("Показать список активных процессов Windows", "Show active Windows processes", "显示当前活动的 Windows 进程");
    public string SecActiveProcs => Pick("АКТИВНЫЕ ПРОЦЕССЫ (КЛИКНИТЕ ДЛЯ ДОБАВЛЕНИЯ)", "ACTIVE PROCESSES (CLICK TO ADD)", "活动进程 (点击添加)");
    public string LblQuickAdd => Pick("Быстро:", "Quick:", "快捷:");
    public string LblInternalSocks => Pick("Внутренний адрес SOCKS5-моста", "Internal SOCKS5 bridge address", "内部 SOCKS5 桥接地址");

    public string LblSocksDesc => Pick("Запускает только локальный SOCKS5-сервер без вмешательства в сетевой стек Windows.", "Runs only a local SOCKS5 server without modifying Windows network stack.", "仅运行本地 SOCKS5 服务器，不修改 Windows 网络栈。");
    public string LblListenAddr => Pick("Адрес и порт прослушивания", "Listen address & port", "监听地址与端口");

    public string SecDnsResolvers => Pick("DNS РЕЗОЛВЕРЫ", "DNS RESOLVERS", "DNS 解析器");
    public string LblSysDnsTitle => Pick("Назначать системный DNS", "Override system DNS", "接管系统 DNS");
    public string LblSysDnsDesc => Pick("Принудительно маршрутизировать DNS-запросы через туннель", "Force route DNS queries through the tunnel", "强制通过隧道转发 DNS 查询");
    public string LblSecureUpstreams => Pick("Защищенные апстримы (DoH / DoT)", "Secure upstreams (DoH / DoT)", "安全上游 (DoH / DoT)");

    // --- Вкладка 2: Система и логи ---
    public string SecClientParams => Pick("ПАРАМЕТРЫ КЛИЕНТА", "CLIENT SETTINGS", "客户端设置");
    public string LblLanguageTitle => Pick("Язык интерфейса", "Interface language", "界面语言");
    public string LblLanguageDesc => Pick("Локализация меню, уведомлений и журнала", "Localization of menus, notifications, and logs", "菜单、通知和日志的显示语言");
    public string LblThemeTitle => Pick("Тема интерфейса", "Interface theme", "界面主题");
    public string LblThemeDesc => Pick("Цветовая схема окна и системного заголовка", "Window and title bar color scheme", "窗口与系统标题栏配色方案");
    public string BtnThemeDark => Pick("Тёмная", "Dark", "深色");
    public string BtnThemeLight => Pick("Светлая", "Light", "浅色");
    public string LblAutoStartTitle => Pick("Запускать при входе в Windows", "Launch on Windows startup", "开机自启动");
    public string LblAutoStartDesc => Pick("Фоновый старт в трее и автоматический подъём туннеля", "Start minimized to tray and auto-connect tunnel", "后台静默启动至托盘并自动连接隧道");
    public string SecEventLog => Pick("ЖУРНАЛ СОБЫТИЙ (STDOUT)", "EVENT LOG (STDOUT)", "事件日志 (STDOUT)");

    // --- Динамические строки, Тосты и Диалоги ---
    public string DefaultProfilePrefix => Pick("Профиль", "Profile", "配置");
    public string DefaultPresetPrefix => Pick("Пресет", "Preset", "预设");
    public string ToastNewProfile => Pick("Создан новый профиль", "New profile created", "已创建新配置");
    public string ToastProfileSaved(string name) => Pick($"Профиль «{name}» сохранён", $"Profile \"{name}\" saved", $"配置“{name}”已保存");
    public string ToastProfileDeleted(string name) => Pick($"Удалён профиль «{name}»", $"Profile \"{name}\" deleted", $"已删除配置“{name}”");
    public string ToastNewPreset => Pick("Создан новый пресет маршрутизации", "New routing preset created", "已创建新路由预设");
    public string ToastPresetSaved(string name) => Pick($"Пресет «{name}» сохранён", $"Preset \"{name}\" saved", $"预设“{name}”已保存");
    public string ToastPresetDeleted(string name) => Pick($"Удалён пресет «{name}»", $"Preset \"{name}\" deleted", $"已删除预设“{name}”");
    public string ToastDnsApplied => Pick("DNS пресет применён", "DNS preset applied", "已应用 DNS 预设");
    public string ToastCertCleared => Pick("Сертификат очищен", "Certificate cleared", "证书已清除");
    public string ToastLogCopied => Pick("Журнал скопирован", "Log copied to clipboard", "日志已复制");
    public string ToastLogCleared => Pick("Журнал очищен", "Log cleared", "日志已清除");
    public string ToastTunnelStopped => Pick("Туннель остановлен", "Tunnel stopped", "隧道已停止");
    public string ToastClipboardEmpty => Pick("Буфер обмена пуст", "Clipboard is empty", "剪贴板为空");
    public string ToastImportedClipboard => Pick("Профиль заполнен из буфера", "Profile imported from clipboard", "已从剪贴板导入配置");
    public string ToastImportFailed => Pick("Не удалось распознать конфиг", "Failed to parse configuration", "无法识别配置格式");
    public string ToastImportedFile(string file) => Pick($"Импортирован {file}", $"Imported {file}", $"已导入 {file}");
    public string ToastFileFormatErr => Pick("Ошибка формата файла", "Invalid file format", "文件格式错误");
    public string ToastFileReadErr => Pick("Ошибка чтения файла", "Error reading file", "读取文件失败");
    public string ToastTrayProfile(string name) => Pick($"Профиль: {name}", $"Profile: {name}", $"配置: {name}");
    public string ToastTrayRouting(string name) => Pick($"Маршрутизация: {name}", $"Routing: {name}", $"路由: {name}");

    public string DlgPickExeTitle => Pick("Выберите исполняемый файл приложения", "Select application executable", "选择应用程序可执行文件");
    public string DlgPickExeFilter => Pick("Приложения (*.exe)\0*.exe\0Все файлы (*.*)\0*.*\0", "Applications (*.exe)\0*.exe\0All files (*.*)\0*.*\0", "应用程序 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0");
    public string DlgPickClientTitle => Pick("Выберите trusttunnel_client.exe", "Select trusttunnel_client.exe", "选择 trusttunnel_client.exe");
    public string DlgPickClientFilter => Pick("trusttunnel_client.exe\0trusttunnel_client.exe\0Исполняемые файлы (*.exe)\0*.exe\0", "trusttunnel_client.exe\0trusttunnel_client.exe\0Executables (*.exe)\0*.exe\0", "trusttunnel_client.exe\0trusttunnel_client.exe\0可执行文件 (*.exe)\0*.exe\0");
    public string DlgImportTitle => Pick("Импорт конфигурации TrustTunnel", "Import TrustTunnel Configuration", "导入 TrustTunnel 配置");
    public string DlgImportFilter => Pick("Конфигурации (*.toml;*.conf;*.txt)\0*.toml;*.conf;*.txt\0Все файлы (*.*)\0*.*\0", "Configs (*.toml;*.conf;*.txt)\0*.toml;*.conf;*.txt\0All files (*.*)\0*.*\0", "配置文件 (*.toml;*.conf;*.txt)\0*.toml;*.conf;*.txt\0所有文件 (*.*)\0*.*\0");

    public string LogInitErr(string msg) => Pick($"[!] Ошибка инициализации: {msg}", $"[!] Initialization error: {msg}", $"[!] 初始化错误: {msg}");
    public string LogAutoStartErr(string err) => Pick($"[!] Автозапуск: {err}", $"[!] Auto-start: {err}", $"[!] 自启动错误: {err}");
    public string LogImportedClipboard => Pick("[*] Конфигурация импортирована из буфера.", "[*] Configuration imported from clipboard.", "[*] 已从剪贴板导入配置。");
    public string LogImportErr(string? err) => Pick($"[!] Ошибка импорта: {err ?? "неверный формат"}", $"[!] Import error: {err ?? "invalid format"}", $"[!] 导入错误: {err ?? "格式无效"}");
    public string LogLoadedFile(string file) => Pick($"[*] Загружен файл {file}", $"[*] Loaded file {file}", $"[*] 已加载文件 {file}");
    public string LogFileReadErr(string file, string? err) => Pick($"[!] Ошибка чтения {file}: {err}", $"[!] Error reading {file}: {err}", $"[!] 读取 {file} 错误: {err}");
    public string LogFileAccessErr(string msg) => Pick($"[!] Ошибка доступа к файлу: {msg}", $"[!] File access error: {msg}", $"[!] 文件访问错误: {msg}");
    public string LogNoServerAddr => Pick("[!] Ошибка: не указан адрес или домен сервера.", "[!] Error: server address or domain is empty.", "[!] 错误：未指定服务器地址或域名。");
    public string LogWintunMissing(string dir) => Pick($"[!] В папке {dir} не найден wintun.dll.", $"[!] wintun.dll not found in {dir}.", $"[!] 在 {dir} 中未找到 wintun.dll。");
    public string LogStarting(string bin, string cfg) => Pick($"[*] Запуск: \"{bin}\" -c \"{cfg}\"", $"[*] Starting: \"{bin}\" -c \"{cfg}\"", $"[*] 启动: \"{bin}\" -c \"{cfg}\"");
    public string LogStartErr(string msg) => Pick($"[!] Ошибка запуска туннеля: {msg}", $"[!] Tunnel start error: {msg}", $"[!] 隧道启动错误: {msg}");
    public string LogDisconnectedReconnect => Pick("[!] Обрыв соединения. Реконнект через 5 сек...", "[!] Connection lost. Reconnecting in 5 sec...", "[!] 连接断开，5 秒后重新连接...");
    public string LogReconnecting => Pick("[*] Переподключение...", "[*] Reconnecting...", "[*] 正在重新连接...");
    public string LogStopped => Pick("[*] Остановлено.", "[*] Stopped.", "[*] 已停止。");
    public string LogWatchdogRestart => Pick("[!] Watchdog: нет пинга, перезапуск...", "[!] Watchdog: ping timeout, restarting...", "[!] Watchdog: Ping 超时，正在重启...");
    public string LogPerAppEmpty => Pick("[!] Список процессов для Per-App пуст.", "[!] Per-App process list is empty.", "[!] 分应用进程列表为空。");
    public string LogPerAppStarted(ushort port, object ep) => Pick($"[*] Per-App мост запущен (:{port} -> {ep})", $"[*] Per-App bridge started (:{port} -> {ep})", $"[*] 分应用桥接已启动 (:{port} -> {ep})");
    public string LogExtractErr(string file, string msg) => Pick($"[!] Ошибка распаковки {file}: {msg}", $"[!] Failed to extract {file}: {msg}", $"[!] 解压 {file} 失败: {msg}");
}
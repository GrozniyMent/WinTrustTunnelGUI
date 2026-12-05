using System.Text.Json;

namespace TrustTunnelGui.Models;

public sealed class AppSettings
{
    public static readonly string AppDataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "TrustTunnelGui");

    public static readonly string SettingsPath = Path.Combine(AppDataDir, "settings.json");
    public static readonly string ConfigPath = Path.Combine(AppDataDir, "client_config.toml");

    public string BinaryPath { get; set; } = "";
    public string Hostname { get; set; } = "";
    public string Addresses { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public int ProtocolIndex { get; set; } = 1;
    public bool AntiDpi { get; set; }
    public bool SkipVerification { get; set; }
    public string ClientRandom { get; set; } = "";
    public string Certificate { get; set; } = "";

    public int ModeIndex { get; set; }
    public string SocksAddress { get; set; } = "127.0.0.1:1080";
    public bool ChangeSystemDns { get; set; } = true;
    public string IncludedRoutes { get; set; } = "0.0.0.0/0, 2000::/3";
    public string ExcludedRoutes { get; set; } = "0.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3";
    public string AllowList { get; set; } = "";
    public bool AutoStart { get; set; }
    public string TargetProcesses { get; set; } = "";
    public string DnsServers { get; set; } = "tls://1.1.1.1, https://1.1.1.1/dns-query";

    // --- Профили и пресеты ---
    public string SelectedProfileId { get; set; } = "";
    public List<ServerProfile> Profiles { get; set; } = [];

    public string SelectedRoutingPresetId { get; set; } = "";
    public List<RoutingPreset> RoutingPresets { get; set; } = [];

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public static AppSettings Load()
    {
        try
        {
            Directory.CreateDirectory(AppDataDir);
            if (File.Exists(SettingsPath))
            {
                string json = File.ReadAllText(SettingsPath);
                var loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOpts) ?? new AppSettings();
                loaded.EnsureDefaults();
                return loaded;
            }
        }
        catch { }

        var fresh = new AppSettings();
        fresh.EnsureDefaults();
        return fresh;
    }

    public void EnsureDefaults()
    {
        if (Profiles.Count == 0)
        {
            var initialProfile = new ServerProfile
            {
                Name = string.IsNullOrWhiteSpace(Hostname) ? "Основной узел" : Hostname,
                Hostname = Hostname,
                Addresses = Addresses,
                Username = Username,
                Password = Password,
                ProtocolIndex = ProtocolIndex,
                AntiDpi = AntiDpi,
                SkipVerification = SkipVerification,
                ClientRandom = ClientRandom,
                Certificate = Certificate
            };
            Profiles.Add(initialProfile);
            SelectedProfileId = initialProfile.Id;
        }

        if (RoutingPresets.Count == 0)
        {
            var fullTun = new RoutingPreset
            {
                Name = "TUN: Весь трафик (Обход LAN)",
                ModeIndex = 0,
                SocksAddress = "127.0.0.1:1080",
                ChangeSystemDns = true,
                IncludedRoutes = "0.0.0.0/0, 2000::/3",
                ExcludedRoutes = "0.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3",
                AllowList = "",
                TargetProcesses = TargetProcesses,
                DnsServers = string.IsNullOrWhiteSpace(DnsServers) ? "tls://1.1.1.1, https://1.1.1.1/dns-query" : DnsServers
            };

            var splitApps = new RoutingPreset
            {
                Name = "Per-App: Браузер и Мессенджеры",
                ModeIndex = 1,
                SocksAddress = "127.0.0.1:1080",
                ChangeSystemDns = false,
                IncludedRoutes = "0.0.0.0/0",
                ExcludedRoutes = "192.168.0.0/16",
                AllowList = "",
                TargetProcesses = string.IsNullOrWhiteSpace(TargetProcesses)
                    ? "discord.exe, telegram.exe, chrome.exe, firefox.exe"
                    : TargetProcesses,
                DnsServers = "tls://1.1.1.1, https://1.1.1.1/dns-query"
            };

            var socksOnly = new RoutingPreset
            {
                Name = "SOCKS5: Локальный прокси :1080",
                ModeIndex = 2,
                SocksAddress = "127.0.0.1:1080",
                ChangeSystemDns = false,
                IncludedRoutes = "",
                ExcludedRoutes = "",
                AllowList = "",
                TargetProcesses = "",
                DnsServers = "tls://1.1.1.1, https://1.1.1.1/dns-query"
            };

            RoutingPresets.AddRange([fullTun, splitApps, socksOnly]);
            SelectedRoutingPresetId = ModeIndex switch
            {
                1 => splitApps.Id,
                2 => socksOnly.Id,
                _ => fullTun.Id
            };
        }
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(AppDataDir);
            File.WriteAllText(SettingsPath, JsonSerializer.Serialize(this, JsonOpts));
        }
        catch { }
    }
}
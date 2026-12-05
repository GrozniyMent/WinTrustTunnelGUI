namespace TrustTunnelGui.Models;

public sealed class RoutingPreset
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Стандартный";
    public int ModeIndex { get; set; } = 0; // 0 = TUN, 1 = Per-App, 2 = SOCKS5
    public string SocksAddress { get; set; } = "127.0.0.1:1080";
    public bool ChangeSystemDns { get; set; } = true;
    public string IncludedRoutes { get; set; } = "0.0.0.0/0, 2000::/3";
    public string ExcludedRoutes { get; set; } = "0.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3";
    public string AllowList { get; set; } = "";
    public string TargetProcesses { get; set; } = "discord.exe, chrome.exe, telegram.exe";
    public string DnsServers { get; set; } = "tls://1.1.1.1, https://1.1.1.1/dns-query";
}
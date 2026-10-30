namespace TrustTunnelGui.Models;

public sealed class ServerProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Новый профиль";
    public string Hostname { get; set; } = "";
    public string Addresses { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public int ProtocolIndex { get; set; } = 1; // 0 = HTTP/2, 1 = HTTP/3
    public bool AntiDpi { get; set; }
    public bool SkipVerification { get; set; }
    public string ClientRandom { get; set; } = "";
    public string Certificate { get; set; } = "";
}
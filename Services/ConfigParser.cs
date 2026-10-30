using System.Text;
using System.Text.RegularExpressions;
using TrustTunnelGui.Models;

namespace TrustTunnelGui.Services;

public static class ConfigParser
{
    /// <summary>
    /// Экранирует спецсимволы (особенно \r и \n) для безопасной записи в TOML-строку "".
    /// </summary>
    public static string EscapeToml(string? input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        return input.Replace("\\", "\\\\")
                    .Replace("\"", "\\\"")
                    .Replace("\b", "\\b")
                    .Replace("\f", "\\f")
                    .Replace("\n", "\\n")
                    .Replace("\r", "\\r")
                    .Replace("\t", "\\t");
    }

    public static void GenerateToml(AppSettings s, string configPath)
    {
        bool isTun = s.ModeIndex == 0;
        string antiDpi = s.AntiDpi ? "true" : "false";
        string skipVerify = s.SkipVerification ? "true" : "false";
        string sysDns = s.ChangeSystemDns ? "true" : "false";
        string proto = s.ProtocolIndex == 1 ? "http3" : "http2";

        string pem = NormalizeCertPem(s.Certificate);

        var sb = new StringBuilder();
        sb.AppendLine("loglevel = \"info\"");
        sb.AppendLine("vpn_mode = \"general\"");
        sb.AppendLine("killswitch_enabled = true");
        sb.AppendLine($"killswitch_allow_list = {FormatTomlArray(s.AllowList)}");
        sb.AppendLine("post_quantum_group_enabled = true");
        sb.AppendLine("exclusions = []");
        sb.AppendLine($"dns_upstreams = {FormatTomlArray(s.DnsServers)}");
        sb.AppendLine();
        sb.AppendLine("[endpoint]");
        // Все строки теперь безопасно экранируются
        sb.AppendLine($"hostname = \"{EscapeToml(s.Hostname.Trim())}\"");
        sb.AppendLine($"addresses = {FormatTomlArray(s.Addresses)}");
        sb.AppendLine("has_ipv6 = true");
        sb.AppendLine($"username = \"{EscapeToml(s.Username.Trim())}\"");
        sb.AppendLine($"password = \"{EscapeToml(s.Password)}\"");
        sb.AppendLine($"client_random = \"{EscapeToml(s.ClientRandom.Trim())}\"");
        sb.AppendLine($"skip_verification = {skipVerify}");
        sb.AppendLine($"certificate = \"{EscapeToml(pem)}\"");
        sb.AppendLine($"upstream_protocol = \"{proto}\"");
        sb.AppendLine("upstream_fallback_protocol = \"\"");
        sb.AppendLine($"anti_dpi = {antiDpi}");
        sb.AppendLine();

        if (isTun)
        {
            sb.AppendLine("[listener.tun]");
            sb.AppendLine("bound_if = \"\"");
            sb.AppendLine($"included_routes = {FormatTomlArray(s.IncludedRoutes.Replace("2000::/3", "::/0"))}");
            sb.AppendLine($"excluded_routes = {FormatTomlArray(s.ExcludedRoutes)}");
            sb.AppendLine("mtu_size = 1280");
            sb.AppendLine($"change_system_dns = {sysDns}");
        }
        else
        {
            sb.AppendLine("[listener.socks]");
            sb.AppendLine($"address = \"{EscapeToml(s.SocksAddress.Trim())}\"");
            sb.AppendLine("username = \"\"");
            sb.AppendLine("password = \"\"");
        }

        File.WriteAllText(configPath, sb.ToString(), Encoding.UTF8);
    }

    public static bool TryParseImport(string raw, AppSettings target, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        try
        {
            if (raw.TrimStart().StartsWith("tt://?", StringComparison.OrdinalIgnoreCase))
                return ParseBinaryDeepLink(raw, target);

            var ttMatch = Regex.Match(raw, @"tt://[^\s""'<>]+", RegexOptions.IgnoreCase);
            if (ttMatch.Success)
            {
                string uriStr = ttMatch.Value.Trim();
                string body = uriStr[5..].Trim('/');

                if (!body.Contains('@') && !body.Contains('?') && !body.Contains(':'))
                {
                    string b64 = body.Replace('-', '+').Replace('_', '/');
                    b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
                    string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
                    if (TryParseImport(decoded, target, out error)) return true;
                }

                if (Uri.TryCreate(uriStr, UriKind.Absolute, out var uri))
                {
                    if (!string.IsNullOrEmpty(uri.UserInfo))
                    {
                        var parts = uri.UserInfo.Split(':', 2);
                        target.Username = Uri.UnescapeDataString(parts[0]);
                        if (parts.Length > 1) target.Password = Uri.UnescapeDataString(parts[1]);
                    }
                    if (!string.IsNullOrEmpty(uri.Host))
                    {
                        int port = uri.Port > 0 ? uri.Port : 443;
                        target.Addresses = $"{uri.Host}:{port}";
                    }
                    foreach (var kv in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
                    {
                        var pair = kv.Split('=', 2);
                        if (pair.Length != 2) continue;
                        string k = pair[0].ToLowerInvariant();
                        string v = Uri.UnescapeDataString(pair[1]);
                        if (k is "sni" or "hostname") target.Hostname = v;
                        else if (k is "proto" or "protocol" or "upstream_protocol") target.ProtocolIndex = v.Contains('3') ? 1 : 0;
                        else if (k is "client_random" or "crp") target.ClientRandom = v;
                        else if (k is "cert" or "certificate") target.Certificate = NormalizeCertPem(v);
                        else if (k is "skip_verify" or "skip_verification" or "insecure") target.SkipVerification = v is "1" or "true";
                        else if (k is "anti_dpi") target.AntiDpi = v is "1" or "true";
                    }
                    return true;
                }
            }

            bool foundAny = false;
            string? ExtractValue(string key)
            {
                var mMulti = Regex.Match(raw, $@"(?m)^\s*{key}\s*=\s*(?:""""""([\s\S]*?)""""""|'''([\s\S]*?)''')");
                if (mMulti.Success) return mMulti.Groups[1].Success ? mMulti.Groups[1].Value : mMulti.Groups[2].Value;
                var mDouble = Regex.Match(raw, $@"(?m)^\s*{key}\s*=\s*""((?:\\.|[^""])*)""");
                if (mDouble.Success) return Regex.Unescape(mDouble.Groups[1].Value);
                var mSingle = Regex.Match(raw, $@"(?m)^\s*{key}\s*=\s*'([^']*)'");
                return mSingle.Success ? mSingle.Groups[1].Value : null;
            }

            if (ExtractValue("hostname") is { } host) { target.Hostname = host.Trim(); foundAny = true; }
            if (ExtractValue("username") is { } user) { target.Username = user.Trim(); foundAny = true; }
            if (ExtractValue("password") is { } pass) { target.Password = pass; foundAny = true; }
            if (ExtractValue("upstream_protocol") is { } proto) { target.ProtocolIndex = proto.Contains('3') ? 1 : 0; foundAny = true; }

            var addrMatch = Regex.Match(raw, @"addresses\s*=\s*\[([\s\S]*?)\]");
            if (addrMatch.Success)
            {
                var cleaned = addrMatch.Groups[1].Value
                    .Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Select(x => x.Trim().Trim('\"', '\'', ' ', '\r', '\n'))
                    .Where(x => !string.IsNullOrEmpty(x));
                target.Addresses = string.Join(", ", cleaned);
                foundAny = true;
            }

            if (ExtractValue("client_random") is { } crp) { target.ClientRandom = crp.Trim(); foundAny = true; }
            if (ExtractValue("certificate") is { } cert) { target.Certificate = NormalizeCertPem(cert); foundAny = true; }

            var skipMatch = Regex.Match(raw, @"(?m)^\s*skip_verification\s*=\s*(true|false)");
            if (skipMatch.Success) { target.SkipVerification = skipMatch.Groups[1].Value == "true"; foundAny = true; }

            var dpiMatch = Regex.Match(raw, @"(?m)^\s*anti_dpi\s*=\s*(true|false)");
            if (dpiMatch.Success) { target.AntiDpi = dpiMatch.Groups[1].Value == "true"; foundAny = true; }

            return foundAny;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool ParseBinaryDeepLink(string rawUri, AppSettings target)
    {
        string b64 = rawUri[(rawUri.IndexOf("tt://?", StringComparison.OrdinalIgnoreCase) + 6)..].Trim();
        b64 = b64.Replace('-', '+').Replace('_', '/');
        int mod = b64.Length % 4;
        if (mod > 0) b64 += new string('=', 4 - mod);

        byte[] data = Convert.FromBase64String(b64);

        int certIdx = -1;
        for (int i = 0; i < data.Length - 1; i++)
        {
            if (data[i] == 0x30 && data[i + 1] == 0x82) { certIdx = i; break; }
        }

        if (certIdx != -1)
        {
            byte[] der = data.Skip(certIdx).ToArray();
            string certB64 = Convert.ToBase64String(der);
            var pem = new StringBuilder();
            pem.AppendLine("-----BEGIN CERTIFICATE-----");
            for (int i = 0; i < certB64.Length; i += 64)
                pem.AppendLine(certB64.Substring(i, Math.Min(64, certB64.Length - i)));
            pem.AppendLine("-----END CERTIFICATE-----");
            target.Certificate = pem.ToString();
            target.SkipVerification = false;
        }
        else
        {
            target.SkipVerification = true;
        }

        int searchLen = certIdx != -1 ? certIdx : data.Length;
        var strings = new List<(string Text, int StartIndex)>();
        var currentStr = new StringBuilder();
        int currentStart = -1;

        for (int i = 0; i < searchLen; i++)
        {
            char c = (char)data[i];
            if (c is >= (char)0x20 and <= (char)0x7E)
            {
                if (currentStr.Length == 0) currentStart = i;
                currentStr.Append(c);
            }
            else
            {
                if (currentStr.Length >= 4) strings.Add((currentStr.ToString(), currentStart));
                currentStr.Clear();
            }
        }
        if (currentStr.Length >= 4) strings.Add((currentStr.ToString(), currentStart));

        foreach (var (s, start) in strings)
        {
            bool assigned = false;
            if (start >= 2 && data[start - 1] == s.Length)
            {
                byte tag = data[start - 2];
                if (tag == 0x01) { target.Hostname = s; assigned = true; }
                else if (tag == 0x02) { target.Addresses = s; assigned = true; }
                else if (tag == 0x05) { target.Username = s; assigned = true; }
                else if (tag == 0x06) { target.Password = s; assigned = true; }
            }

            if (!assigned)
            {
                if (Regex.IsMatch(s, @"^[a-zA-Z0-9\.\-]+:\d{2,5}$")) target.Addresses = s;
                else if (Regex.IsMatch(s, @"^[a-zA-Z0-9\.\-]+\.[a-zA-Z]{2,}$") && !s.Contains(':')) target.Hostname = s;
                else if (s.Length >= 12 && Regex.IsMatch(s, @"^[a-zA-Z0-9]+$")) target.Password = s;
                else if (s.Length < 12 && Regex.IsMatch(s, @"^[a-zA-Z0-9]+$")) target.Username = s;
            }
        }

        target.ProtocolIndex = 1;
        return true;
    }

    private static string FormatTomlArray(string input)
    {
        var items = input.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                         .Select(s => $"\"{EscapeToml(s.Trim('\"', '\'', ' '))}\"");
        return $"[{string.Join(", ", items)}]";
    }

    public static string NormalizeCertPem(string rawCert)
    {
        if (string.IsNullOrWhiteSpace(rawCert)) return "";

        // Приводим все возможные комбинации переносов строк к чистому \n, убирая "одинокие" \r
        string c = Regex.Replace(rawCert.Trim(), @"\r\n|\r|\n", "\n")
                        .Replace("\\n", "\n")
                        .Replace("\\r", "");

        if (c.Contains("BEGIN CERTIFICATE") && !c.Contains('\n'))
        {
            c = c.Replace("-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\n")
                 .Replace("-----END CERTIFICATE-----", "\n-----END CERTIFICATE-----");
        }
        return c;
    }
}
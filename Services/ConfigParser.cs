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
        string fallbackProto = s.ProtocolIndex == 1 ? "http2" : "";

        string pem = NormalizeCertPem(s.Certificate);

        var sb = new StringBuilder();
        sb.AppendLine("loglevel = \"info\"");
        sb.AppendLine("vpn_mode = \"general\"");
        sb.AppendLine("killswitch_enabled = false");
        sb.AppendLine("killswitch_allow_ports = []");
        sb.AppendLine("post_quantum_group_enabled = true");
        sb.AppendLine($"exclusions = {FormatTomlArray(s.AllowList)}");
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
        sb.AppendLine($"dns_upstreams = {FormatTomlArray(s.DnsServers)}");
        sb.AppendLine($"upstream_protocol = \"{proto}\"");
        sb.AppendLine($"upstream_fallback_protocol = \"{fallbackProto}\"");
        sb.AppendLine($"anti_dpi = {antiDpi}");
        sb.AppendLine();

        if (isTun)
        {
            var includedRoutes = ParseRouteList(s.IncludedRoutes)
                .Select(r => string.Equals(r, "::/0", StringComparison.OrdinalIgnoreCase) ? "2000::/3" : r)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (includedRoutes.Count == 0)
            {
                includedRoutes.Add("0.0.0.0/0");
                includedRoutes.Add("2000::/3");
            }

            var excludedRoutes = ParseRouteList(s.ExcludedRoutes).ToList();
            string[] requiredExcluded = ["0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"];
            foreach (string req in requiredExcluded)
            {
                if (!excludedRoutes.Contains(req, StringComparer.OrdinalIgnoreCase))
                    excludedRoutes.Add(req);
            }
            excludedRoutes = excludedRoutes.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            sb.AppendLine("[listener.tun]");
            sb.AppendLine("bound_if = \"\"");
            sb.AppendLine($"included_routes = {FormatTomlList(includedRoutes)}");
            sb.AppendLine($"excluded_routes = {FormatTomlList(excludedRoutes)}");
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

        File.WriteAllText(configPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    public static bool TryParseImport(string raw, AppSettings target, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        try
        {
            var binMatch = Regex.Match(raw, @"tt://\?[^\s""'<>]+", RegexOptions.IgnoreCase);
            if (binMatch.Success)
                return ParseBinaryDeepLink(binMatch.Value, target);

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
                        else if (k is "client_random" or "client_random_prefix" or "crp") target.ClientRandom = v;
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

            if ((ExtractValue("client_random") ?? ExtractValue("client_random_prefix")) is { } crp)
            {
                target.ClientRandom = crp.Trim();
                foundAny = true;
            }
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
        int qIdx = rawUri.IndexOf("tt://?", StringComparison.OrdinalIgnoreCase);
        if (qIdx < 0) return false;

        string payloadAndQuery = rawUri[(qIdx + 6)..].Trim();
        string[] queryParts = payloadAndQuery.Split('&', StringSplitOptions.RemoveEmptyEntries);
        if (queryParts.Length == 0) return false;

        string? fallbackClientRandom = null;
        for (int i = 1; i < queryParts.Length; i++)
        {
            var pair = queryParts[i].Split('=', 2);
            if (pair.Length != 2) continue;
            string k = pair[0].ToLowerInvariant();
            if (k is "client_random" or "client_random_prefix" or "crp")
                fallbackClientRandom = Uri.UnescapeDataString(pair[1]).Trim();
        }

        string b64 = queryParts[0].Replace('-', '+').Replace('_', '/');
        int mod = b64.Length % 4;
        if (mod > 0) b64 += new string('=', 4 - mod);

        byte[] data = Convert.FromBase64String(b64);
        if (data.Length == 0) return false;

        // Сброс полей эндпоинта перед разбором, чтобы не оставались данные предыдущего профиля
        target.Hostname = "";
        target.Addresses = "";
        target.Username = "";
        target.Password = "";
        target.ClientRandom = "";
        target.Certificate = "";
        target.SkipVerification = false;
        target.AntiDpi = false;
        target.ProtocolIndex = 0; // По спецификации по умолчанию http2

        var addresses = new List<string>();
        string customSni = "";
        int offset = 0;
        bool parsedCleanly = true;

        while (offset < data.Length)
        {
            if (!TryReadVarInt(data, ref offset, out ulong tag) ||
                !TryReadVarInt(data, ref offset, out ulong length) ||
                length > (ulong)(data.Length - offset))
            {
                parsedCleanly = false;
                break;
            }

            ReadOnlySpan<byte> val = data.AsSpan(offset, (int)length);
            offset += (int)length;

            switch (tag)
            {
                case 0x00: // version
                case 0x04: // has_ipv6
                case 0x0C: // name
                case 0x0D: // dns_upstreams
                case 0x0E: // subscription_url
                case 0x0F: // client_random_auth_key
                case 0x10: // tls_profile
                    break;

                case 0x01: // hostname
                    target.Hostname = Encoding.UTF8.GetString(val).Trim();
                    break;

                case 0x02: // addresses (может повторяться)
                {
                    string addr = Encoding.UTF8.GetString(val).Trim();
                    if (!string.IsNullOrEmpty(addr))
                        addresses.Add(addr);
                    break;
                }

                case 0x03: // custom_sni
                    customSni = Encoding.UTF8.GetString(val).Trim();
                    break;

                case 0x05: // username
                    target.Username = Encoding.UTF8.GetString(val);
                    break;

                case 0x06: // password
                    target.Password = Encoding.UTF8.GetString(val);
                    break;

                case 0x07: // skip_verification
                    if (val.Length > 0)
                        target.SkipVerification = val[0] != 0;
                    break;

                case 0x08: // certificate (конкатенированные DER-сертификаты)
                    if (val.Length > 0)
                        target.Certificate = DerChainToPem(val);
                    break;

                case 0x09: // upstream_protocol (0x01 = http2, 0x02 = http3)
                    if (val.Length > 0)
                        target.ProtocolIndex = val[0] == 0x02 ? 1 : 0;
                    break;

                case 0x0A: // anti_dpi
                    if (val.Length > 0)
                        target.AntiDpi = val[0] != 0;
                    break;

                case 0x0B: // client_random_prefix
                    target.ClientRandom = Encoding.UTF8.GetString(val).Trim();
                    break;

                default:
                    // Неизвестные теги игнорируются для прямой совместимости
                    break;
            }
        }

        if (string.IsNullOrEmpty(target.Hostname) && !string.IsNullOrEmpty(customSni))
            target.Hostname = customSni;

        if (addresses.Count > 0)
            target.Addresses = string.Join(", ", addresses);

        if (string.IsNullOrEmpty(target.ClientRandom) && !string.IsNullOrEmpty(fallbackClientRandom))
            target.ClientRandom = fallbackClientRandom;

        return parsedCleanly ||
               !string.IsNullOrEmpty(target.Hostname) ||
               !string.IsNullOrEmpty(target.Addresses) ||
               !string.IsNullOrEmpty(target.Username);
    }

    private static bool TryReadVarInt(ReadOnlySpan<byte> data, ref int offset, out ulong value)
    {
        value = 0;
        if (offset >= data.Length) return false;

        byte first = data[offset];
        int len = 1 << (first >> 6);
        if (offset + len > data.Length) return false;

        ulong v = (ulong)(first & 0x3F);
        for (int i = 1; i < len; i++)
            v = (v << 8) | data[offset + i];

        offset += len;
        value = v;
        return true;
    }

    private static string DerChainToPem(ReadOnlySpan<byte> der)
    {
        var sb = new StringBuilder();
        int pos = 0;
        int certCount = 0;

        while (pos < der.Length)
        {
            if (der[pos] != 0x30 || pos + 2 > der.Length)
            {
                certCount = 0;
                break;
            }

            byte lenByte = der[pos + 1];
            int headerLen;
            int contentLen;

            if (lenByte < 0x80)
            {
                headerLen = 2;
                contentLen = lenByte;
            }
            else
            {
                int numLenBytes = lenByte & 0x7F;
                if (numLenBytes is < 1 or > 4 || pos + 2 + numLenBytes > der.Length)
                {
                    certCount = 0;
                    break;
                }

                contentLen = 0;
                for (int i = 0; i < numLenBytes; i++)
                    contentLen = (contentLen << 8) | der[pos + 2 + i];

                headerLen = 2 + numLenBytes;
            }

            if (contentLen < 0 || pos + headerLen + contentLen > der.Length)
            {
                certCount = 0;
                break;
            }

            int totalLen = headerLen + contentLen;
            AppendPemBlock(sb, der.Slice(pos, totalLen));
            pos += totalLen;
            certCount++;
        }

        if (certCount == 0 || pos != der.Length)
        {
            sb.Clear();
            AppendPemBlock(sb, der);
        }

        return sb.ToString().TrimEnd();
    }

    private static void AppendPemBlock(StringBuilder sb, ReadOnlySpan<byte> derCert)
    {
        string certB64 = Convert.ToBase64String(derCert);
        sb.AppendLine("-----BEGIN CERTIFICATE-----");
        for (int i = 0; i < certB64.Length; i += 64)
            sb.AppendLine(certB64.Substring(i, Math.Min(64, certB64.Length - i)));
        sb.AppendLine("-----END CERTIFICATE-----");
    }

    private static IEnumerable<string> ParseRouteList(string input)
        => input.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(s => s.Trim('\"', '\'', ' '))
                .Where(s => !string.IsNullOrEmpty(s));

    private static string FormatTomlList(IEnumerable<string> items)
        => $"[{string.Join(", ", items.Select(s => $"\"{EscapeToml(s)}\""))}]";

    private static string FormatTomlArray(string input)
        => FormatTomlList(ParseRouteList(input));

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
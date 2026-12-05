using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using TrustTunnelGui.Models;

namespace TrustTunnelGui.Services;

public record TrafficSnapshot(long RxSpeed, long TxSpeed, long TotalRx, long TotalTx, string StatusText);

public sealed class TunnelRunner : IDisposable
{
    private Process? clientProcess;
    private PerAppTunnelEngine? perAppEngine;
    private SocksTrafficBridge? socksBridge;
    private CancellationTokenSource? watchdogCts;
    private PeriodicTimer? trafficTimer;
    private long lastRx;
    private long lastTx;
    private long baselineRx;
    private long baselineTx;
    private bool hasBaseline;
    private volatile bool isIntentionalDisconnect;
    private long processStartTick;
    private int consecutiveQuickExits;

    public bool IsRunning
    {
        get
        {
            try { return clientProcess is { HasExited: false }; }
            catch { return false; }
        }
    }

    public event Action<string>? OnLog;
    public event Action<bool>? OnStateChanged;
    public event Action<TrafficSnapshot>? OnTrafficSnapshot;

    public string? ResolveBinary(string customPath)
    {
        if (!string.IsNullOrWhiteSpace(customPath) && File.Exists(customPath))
            return customPath;

        string appDataBin = Path.Combine(AppSettings.AppDataDir, "bin", "trusttunnel_client.exe");
        if (File.Exists(appDataBin))
            return appDataBin;

        string baseBin = Path.Combine(AppContext.BaseDirectory, "trusttunnel_client.exe");
        if (File.Exists(baseBin))
            return baseBin;

        if (Path.GetDirectoryName(Environment.ProcessPath) is { } exeDir)
        {
            var dir = new DirectoryInfo(exeDir);
            for (int i = 0; i < 4 && dir != null; i++, dir = dir.Parent)
            {
                string candidate = Path.Combine(dir.FullName, "trusttunnel_client.exe");
                if (File.Exists(candidate)) return candidate;
            }
        }

        return null;
    }

    public bool Start(AppSettings settings, string binPath)
    {
        consecutiveQuickExits = 0;
        return StartCore(settings, binPath);
    }

    private bool StartCore(AppSettings settings, string binPath)
    {
        try
        {
            CleanupCurrentSession();
            isIntentionalDisconnect = false;

            if (string.IsNullOrWhiteSpace(settings.Hostname) && string.IsNullOrWhiteSpace(settings.Addresses))
            {
                OnLog?.Invoke("[!] Ошибка: не указан адрес или домен сервера.");
                OnStateChanged?.Invoke(false);
                return false;
            }

            string binDir = Path.GetDirectoryName(binPath)!;

            if (settings.ModeIndex == 0 && !File.Exists(Path.Combine(binDir, "wintun.dll")))
                OnLog?.Invoke($"[!] В папке {binDir} не найден wintun.dll.");

            if (!IPEndPoint.TryParse(settings.SocksAddress.Trim(), out var userSocksEp))
            {
                userSocksEp = new IPEndPoint(IPAddress.Loopback, 1080);
                settings.SocksAddress = "127.0.0.1:1080";
            }

            AppSettings effectiveSettings = settings;
            IPEndPoint? internalSocksEp = null;

            // В режиме SOCKS5 поднимаем быстрый локальный мост для точного подсчёта байт RX/TX
            if (settings.ModeIndex == 2)
            {
                int internalPort = GetAvailableLoopbackPort(userSocksEp.Port);
                internalSocksEp = new IPEndPoint(IPAddress.Loopback, internalPort);
                effectiveSettings = CloneSettingsWithSocks(settings, internalSocksEp.ToString());
            }

            ConfigParser.GenerateToml(effectiveSettings, AppSettings.ConfigPath);
            OnLog?.Invoke($"[*] Запуск: \"{binPath}\" -c \"{AppSettings.ConfigPath}\"");

            HashSet<string> existingAdapterIds = [];
            if (settings.ModeIndex == 0)
            {
                try
                {
                    existingAdapterIds = NetworkInterface.GetAllNetworkInterfaces()
                        .Where(ni => ni.OperationalStatus == OperationalStatus.Up)
                        .Select(ni => ni.Id)
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);
                }
                catch { }
            }

            var psi = new ProcessStartInfo
            {
                FileName = binPath,
                WorkingDirectory = binDir,
                Arguments = $"-c \"{AppSettings.ConfigPath}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => { if (e.Data != null) OnLog?.Invoke(e.Data); };
            proc.ErrorDataReceived += (_, e) => { if (e.Data != null) OnLog?.Invoke(e.Data); };
            proc.Exited += async (_, _) => await HandleProcessExitedAsync(proc, settings, binPath);

            clientProcess = proc;
            processStartTick = Environment.TickCount64;
            proc.Start();
            Win32Interop.TrackProcess(proc);
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            OnStateChanged?.Invoke(true);

            if (settings.ModeIndex == 1)
            {
                var apps = settings.TargetProcesses.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                var serverIpv4s = ResolveServerIpv4Addresses(settings.Addresses, settings.Hostname);
                var bypassHosts = ExtractBypassHostnames(settings.Addresses, settings.Hostname);
                var dnsUpstreamIp = ExtractDnsIpv4(settings.DnsServers);

                perAppEngine = new PerAppTunnelEngine(
                    apps,
                    userSocksEp,
                    serverIpv4s,
                    proc.Id,
                    bypassHosts,
                    dnsUpstreamIp,
                    msg => OnLog?.Invoke(msg));
                perAppEngine.Start();
            }
            else if (settings.ModeIndex == 2 && internalSocksEp != null)
            {
                socksBridge = new SocksTrafficBridge(userSocksEp, internalSocksEp, msg => OnLog?.Invoke(msg));
                socksBridge.Start();
            }

            lastRx = 0;
            lastTx = 0;
            baselineRx = 0;
            baselineTx = 0;
            hasBaseline = false;

            var cts = new CancellationTokenSource();
            var oldCts = Interlocked.Exchange(ref watchdogCts, cts);
            try { oldCts?.Cancel(); oldCts?.Dispose(); } catch { }

            _ = RunTrafficLoopAsync(settings.ModeIndex, existingAdapterIds, cts.Token);
            return true;
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[!] Ошибка запуска туннеля: {ex.Message}");
            CleanupCurrentSession();
            OnStateChanged?.Invoke(false);
            return false;
        }
    }

    private static string StripHostPort(string rawEntry)
    {
        string entry = rawEntry.Trim().Trim('"', '\'');
        if (string.IsNullOrWhiteSpace(entry)) return "";

        if (entry.StartsWith('['))
        {
            int closeBracket = entry.IndexOf(']');
            return closeBracket > 1 ? entry[1..closeBracket] : entry;
        }

        if (IPAddress.TryParse(entry, out _))
            return entry;

        int firstColon = entry.IndexOf(':');
        int lastColon = entry.LastIndexOf(':');
        return firstColon > 0 && firstColon == lastColon ? entry[..lastColon].Trim() : entry;
    }

    internal static List<IPAddress> ResolveServerIpv4Addresses(string addresses, string? fallbackHostname = null)
    {
        var result = new List<IPAddress>();
        var seen = new HashSet<IPAddress>();

        void AddHostOrIp(string rawEntry)
        {
            string host = StripHostPort(rawEntry);
            if (string.IsNullOrWhiteSpace(host)) return;

            if (IPAddress.TryParse(host, out var parsed))
            {
                if (parsed.AddressFamily == AddressFamily.InterNetwork && seen.Add(parsed))
                    result.Add(parsed);
                return;
            }

            try
            {
                foreach (var ip in Dns.GetHostAddresses(host))
                {
                    if (ip.AddressFamily == AddressFamily.InterNetwork && seen.Add(ip))
                        result.Add(ip);
                }
            }
            catch { }
        }

        if (!string.IsNullOrWhiteSpace(addresses))
        {
            foreach (string item in addresses.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                AddHostOrIp(item);
        }

        if (result.Count == 0 && !string.IsNullOrWhiteSpace(fallbackHostname))
            AddHostOrIp(fallbackHostname);

        return result;
    }

    internal static List<string> ExtractBypassHostnames(string addresses, string? hostname)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool hasIpAddress = false;

        if (!string.IsNullOrWhiteSpace(addresses))
        {
            foreach (string item in addresses.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string host = StripHostPort(item);
                if (string.IsNullOrWhiteSpace(host)) continue;

                if (IPAddress.TryParse(host, out _))
                    hasIpAddress = true;
                else if (seen.Add(host))
                    result.Add(host);
            }
        }

        // Добавляем Hostname только если Addresses не задан (чтобы не обходить Fake SNI вроде www.microsoft.com)
        if (result.Count == 0 && !hasIpAddress && !string.IsNullOrWhiteSpace(hostname))
        {
            string host = StripHostPort(hostname);
            if (!string.IsNullOrWhiteSpace(host) && !IPAddress.TryParse(host, out _) && seen.Add(host))
                result.Add(host);
        }

        return result;
    }

    internal static IPAddress ExtractDnsIpv4(string dnsServers)
    {
        if (!string.IsNullOrWhiteSpace(dnsServers))
        {
            foreach (string raw in dnsServers.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string entry = raw.Trim().Trim('"', '\'');
                string candidate = Uri.TryCreate(entry, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host)
                    ? uri.Host
                    : StripHostPort(entry);

                if (IPAddress.TryParse(candidate, out var ip) &&
                    ip.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(ip) &&
                    !ip.Equals(IPAddress.Any))
                {
                    return ip;
                }
            }
        }

        return IPAddress.Parse("1.1.1.1");
    }

    private static int GetAvailableLoopbackPort(int avoidPort)
    {
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port == avoidPort ? port + 1 : port;
        }
        catch
        {
            return avoidPort + 10;
        }
    }

    private static AppSettings CloneSettingsWithSocks(AppSettings s, string newSocksAddr) => new()
    {
        BinaryPath = s.BinaryPath,
        Hostname = s.Hostname,
        Addresses = s.Addresses,
        Username = s.Username,
        Password = s.Password,
        ProtocolIndex = s.ProtocolIndex,
        AntiDpi = s.AntiDpi,
        SkipVerification = s.SkipVerification,
        ClientRandom = s.ClientRandom,
        Certificate = s.Certificate,
        ModeIndex = s.ModeIndex,
        SocksAddress = newSocksAddr,
        ChangeSystemDns = s.ChangeSystemDns,
        IncludedRoutes = s.IncludedRoutes,
        ExcludedRoutes = s.ExcludedRoutes,
        AllowList = s.AllowList,
        AutoStart = s.AutoStart,
        TargetProcesses = s.TargetProcesses,
        DnsServers = s.DnsServers
    };

    public void Stop()
    {
        isIntentionalDisconnect = true;
        CleanupCurrentSession();
        OnStateChanged?.Invoke(false);
        OnTrafficSnapshot?.Invoke(new TrafficSnapshot(0, 0, 0, 0, "IDLE"));
    }

    private void CleanupCurrentSession()
    {
        var cts = Interlocked.Exchange(ref watchdogCts, null);
        try { cts?.Cancel(); cts?.Dispose(); } catch { }

        var timer = Interlocked.Exchange(ref trafficTimer, null);
        try { timer?.Dispose(); } catch { }

        var engine = Interlocked.Exchange(ref perAppEngine, null);
        try { engine?.Dispose(); } catch { }

        var bridge = Interlocked.Exchange(ref socksBridge, null);
        try { bridge?.Dispose(); } catch { }

        var proc = Interlocked.Exchange(ref clientProcess, null);
        if (proc != null)
        {
            try
            {
                if (!proc.HasExited && !Win32Interop.TryStopProcessGracefully(proc, 3000) && !proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(800);
                }
            }
            catch { }
            finally
            {
                try { proc.Dispose(); } catch { }
            }
        }

        try
        {
            foreach (var p in Process.GetProcessesByName("trusttunnel_client"))
            {
                try
                {
                    if (!p.HasExited && !Win32Interop.TryStopProcessGracefully(p, 1500) && !p.HasExited)
                        p.Kill(entireProcessTree: true);
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
    }

    private async Task HandleProcessExitedAsync(Process exitedProc, AppSettings settings, string binPath)
    {
        try
        {
            if (clientProcess != null && !ReferenceEquals(clientProcess, exitedProc))
                return;

            int exitCode = 0;
            try { exitCode = exitedProc.ExitCode; } catch { }
            long uptimeMs = Environment.TickCount64 - processStartTick;

            CleanupCurrentSession();
            OnStateChanged?.Invoke(false);
            OnTrafficSnapshot?.Invoke(new TrafficSnapshot(0, 0, 0, 0, "IDLE"));

            if (!isIntentionalDisconnect)
            {
                if (exitCode != 0)
                    OnLog?.Invoke($"[!] Процесс trusttunnel_client завершился с кодом {exitCode}.");

                if (uptimeMs > 15000)
                    consecutiveQuickExits = 0;
                else
                    consecutiveQuickExits++;

                if (consecutiveQuickExits >= 3)
                {
                    OnLog?.Invoke("[!] Слишком много быстрых сбоев подряд. Автопереподключение остановлено.");
                    return;
                }

                OnLog?.Invoke("[!] Обрыв соединения. Реконнект через 5 сек...");
                await Task.Delay(5000);
                if (!isIntentionalDisconnect && clientProcess == null)
                {
                    OnLog?.Invoke("[*] Переподключение...");
                    StartCore(settings, binPath);
                }
            }
            else
            {
                OnLog?.Invoke("[*] Остановлено.");
            }
        }
        catch { }
    }

    private async Task RunTrafficLoopAsync(int modeIndex, HashSet<string> initialAdapterIds, CancellationToken token)
    {
        var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        Interlocked.Exchange(ref trafficTimer, timer)?.Dispose();

        NetworkInterface? cachedTun = null;

        try
        {
            while (await timer.WaitForNextTickAsync(token))
            {
                try
                {
                    var proc = clientProcess;
                    if (proc == null || proc.HasExited) continue;

                    if (modeIndex == 1 && perAppEngine != null)
                    {
                        long rx = Interlocked.Read(ref perAppEngine.TotalRx);
                        long tx = Interlocked.Read(ref perAppEngine.TotalTx);
                        PublishMetrics("PER-APP", rx, tx, isZeroBasedCounter: true);
                    }
                    else if (modeIndex == 2)
                    {
                        long rx = 0, tx = 0;
                        if (socksBridge != null)
                        {
                            rx = Interlocked.Read(ref socksBridge.TotalRx);
                            tx = Interlocked.Read(ref socksBridge.TotalTx);
                        }

                        if (rx == 0 && tx == 0 && Win32Interop.GetProcessIoCounters(proc.SafeHandle.DangerousGetHandle(), out var io))
                        {
                            rx = (long)(io.ReadTransferCount + io.OtherTransferCount / 2);
                            tx = (long)(io.WriteTransferCount + io.OtherTransferCount / 2);
                            PublishMetrics("SOCKS5", rx, tx, isZeroBasedCounter: false);
                        }
                        else
                        {
                            PublishMetrics("SOCKS5", rx, tx, isZeroBasedCounter: true);
                        }
                    }
                    else
                    {
                        if (cachedTun != null)
                        {
                            try
                            {
                                var stats = cachedTun.GetIPStatistics();
                                long rx = stats.BytesReceived;
                                long tx = stats.BytesSent;
                                if (rx > 0 || tx > 0)
                                {
                                    PublishMetrics("TUN", rx, tx, isZeroBasedCounter: false);
                                    continue;
                                }
                            }
                            catch
                            {
                                cachedTun = null;
                            }
                        }

                        var interfaces = NetworkInterface.GetAllNetworkInterfaces();
                        cachedTun = interfaces.FirstOrDefault(ni =>
                            ni.OperationalStatus == OperationalStatus.Up &&
                            (ni.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ||
                             ni.Name.Contains("TrustTunnel", StringComparison.OrdinalIgnoreCase) ||
                             ni.Name.Contains("wintun", StringComparison.OrdinalIgnoreCase) ||
                             ni.Description.Contains("TrustTunnel", StringComparison.OrdinalIgnoreCase) ||
                             (!initialAdapterIds.Contains(ni.Id) && ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)))
                            ?? interfaces.FirstOrDefault(ni =>
                                ni.OperationalStatus == OperationalStatus.Up &&
                                ((int)ni.NetworkInterfaceType == 53 || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel));

                        if (cachedTun != null)
                        {
                            var stats = cachedTun.GetIPStatistics();
                            PublishMetrics("TUN", stats.BytesReceived, stats.BytesSent, isZeroBasedCounter: false);
                        }
                        else
                        {
                            OnTrafficSnapshot?.Invoke(new TrafficSnapshot(0, 0, 0, 0, "TUN INIT..."));
                        }
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private void PublishMetrics(string tag, long rawRx, long rawTx, bool isZeroBasedCounter)
    {
        if (!hasBaseline)
        {
            baselineRx = isZeroBasedCounter ? 0 : rawRx;
            baselineTx = isZeroBasedCounter ? 0 : rawTx;
            lastRx = rawRx;
            lastTx = rawTx;
            hasBaseline = true;
        }

        long rxSpeed = Math.Max(0, rawRx - lastRx);
        long txSpeed = Math.Max(0, rawTx - lastTx);
        long totalRx = Math.Max(0, rawRx - baselineRx);
        long totalTx = Math.Max(0, rawTx - baselineTx);

        lastRx = rawRx;
        lastTx = rawTx;

        string status = $"{tag}  ↓ {FormatBytes(rxSpeed)}/s   ↑ {FormatBytes(txSpeed)}/s";
        OnTrafficSnapshot?.Invoke(new TrafficSnapshot(rxSpeed, txSpeed, totalRx, totalTx, status));
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1048576) return $"{(bytes / 1024.0):F1} KB";
        if (bytes < 1073741824) return $"{(bytes / 1048576.0):F2} MB";
        return $"{(bytes / 1073741824.0):F2} GB";
    }

    public void Dispose() => Stop();
}

internal sealed class SocksTrafficBridge : IDisposable
{
    private readonly IPEndPoint listenEp;
    private readonly IPEndPoint targetEp;
    private readonly Action<string> log;
    private TcpListener? listener;
    private volatile bool running;

    public long TotalRx;
    public long TotalTx;

    public SocksTrafficBridge(IPEndPoint listenEp, IPEndPoint targetEp, Action<string> log)
    {
        this.listenEp = listenEp;
        this.targetEp = targetEp;
        this.log = log;
    }

    public void Start()
    {
        try
        {
            listener = new TcpListener(listenEp);
            listener.Server.NoDelay = true;
            listener.Start();
            running = true;
            _ = AcceptLoopAsync();
        }
        catch (Exception ex)
        {
            log($"[!] Не удалось запустить счётчик SOCKS5 на {listenEp}: {ex.Message}");
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (running && listener != null)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync();
                _ = PipeClientAsync(client);
            }
            catch { break; }
        }
    }

    private async Task PipeClientAsync(TcpClient client)
    {
        using (client)
        using (var upstream = new TcpClient { NoDelay = true })
        {
            client.NoDelay = true;
            try
            {
                await upstream.ConnectAsync(targetEp);
                var cStream = client.GetStream();
                var uStream = upstream.GetStream();

                var tUp = CopyAndCountAsync(cStream, uStream, isTx: true);
                var tDown = CopyAndCountAsync(uStream, cStream, isTx: false);
                await Task.WhenAny(tUp, tDown);
            }
            catch { }
            finally
            {
                try { upstream.Close(); } catch { }
                try { client.Close(); } catch { }
            }
        }
    }

    private async Task CopyAndCountAsync(NetworkStream src, NetworkStream dst, bool isTx)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(32768);
        try
        {
            int read;
            while ((read = await src.ReadAsync(buf.AsMemory(0, 32768))) > 0)
            {
                if (isTx) Interlocked.Add(ref TotalTx, read);
                else Interlocked.Add(ref TotalRx, read);
                await dst.WriteAsync(buf.AsMemory(0, read));
            }
        }
        catch { }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public void Dispose()
    {
        running = false;
        try { listener?.Stop(); } catch { }
    }
}
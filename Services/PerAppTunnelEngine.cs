using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TrustTunnelGui.Services;

public sealed class PerAppTunnelEngine : IDisposable
{
    private const int WINDIVERT_LAYER_NETWORK = 0;
    private const int WINDIVERT_LAYER_SOCKET = 3;
    private const int WINDIVERT_EVENT_SOCKET_CONNECT = 1;
    private const int WINDIVERT_SHUTDOWN_BOTH = 3;
    private const ulong WINDIVERT_FLAG_SNIFF = 1;
    private const ulong WINDIVERT_FLAG_RECV_ONLY = 4;

    private const int WINDIVERT_PARAM_QUEUE_LENGTH = 0;
    private const int WINDIVERT_PARAM_QUEUE_TIME = 1;
    private const int WINDIVERT_PARAM_QUEUE_SIZE = 2;

    private static readonly ReadOnlyMemory<byte> Socks5AuthHello = new byte[] { 0x05, 0x01, 0x00 };

    [StructLayout(LayoutKind.Explicit, Size = 80)]
    internal unsafe struct WinDivertAddress
    {
        [FieldOffset(0)] public long Timestamp;
        [FieldOffset(8)] public uint LayerEventFlags;
        [FieldOffset(12)] public uint Reserved2;

        // WINDIVERT_DATA_NETWORK
        [FieldOffset(16)] public uint IfIdx;
        [FieldOffset(20)] public uint SubIfIdx;

        // WINDIVERT_DATA_SOCKET
        [FieldOffset(16)] public ulong EndpointId;
        [FieldOffset(24)] public ulong ParentEndpointId;
        [FieldOffset(32)] public uint ProcessId;
        [FieldOffset(36)] public fixed uint LocalAddr[4];
        [FieldOffset(52)] public fixed uint RemoteAddr[4];
        [FieldOffset(68)] public ushort LocalPort;
        [FieldOffset(70)] public ushort RemotePort;
        [FieldOffset(72)] public byte Protocol;

        public byte Layer
        {
            get => (byte)(LayerEventFlags & 0xFFu);
            set => LayerEventFlags = (LayerEventFlags & ~0xFFu) | value;
        }

        public byte Event
        {
            get => (byte)((LayerEventFlags >> 8) & 0xFFu);
            set => LayerEventFlags = (LayerEventFlags & ~0xFF00u) | ((uint)value << 8);
        }

        public bool Sniffed
        {
            get => (LayerEventFlags & 0x00010000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00010000u) : (LayerEventFlags & ~0x00010000u);
        }

        public bool Outbound
        {
            get => (LayerEventFlags & 0x00020000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00020000u) : (LayerEventFlags & ~0x00020000u);
        }

        public bool Loopback
        {
            get => (LayerEventFlags & 0x00040000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00040000u) : (LayerEventFlags & ~0x00040000u);
        }

        public bool Impostor
        {
            get => (LayerEventFlags & 0x00080000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00080000u) : (LayerEventFlags & ~0x00080000u);
        }

        public bool IPv6
        {
            get => (LayerEventFlags & 0x00100000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00100000u) : (LayerEventFlags & ~0x00100000u);
        }

        public bool IPChecksum
        {
            get => (LayerEventFlags & 0x00200000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00200000u) : (LayerEventFlags & ~0x00200000u);
        }

        public bool TCPChecksum
        {
            get => (LayerEventFlags & 0x00400000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00400000u) : (LayerEventFlags & ~0x00400000u);
        }

        public bool UDPChecksum
        {
            get => (LayerEventFlags & 0x00800000u) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00800000u) : (LayerEventFlags & ~0x00800000u);
        }
    }

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern unsafe bool WinDivertRecv(IntPtr handle, byte* pPacket, uint packetLen, uint* pRecvLen, WinDivertAddress* pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern unsafe bool WinDivertSend(IntPtr handle, byte* pPacket, uint packetLen, uint* pSendLen, WinDivertAddress* pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern bool WinDivertSetParam(IntPtr handle, int param, ulong value);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern bool WinDivertShutdown(IntPtr handle, int how);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern unsafe bool WinDivertHelperCalcChecksums(byte* pPacket, uint packetLen, WinDivertAddress* pAddr, ulong flags);

    private readonly HashSet<string> targetExes;
    private readonly IPEndPoint socksEndpoint;
    private readonly List<IPAddress> excludedServerIps;
    private readonly int trustTunnelClientPid;
    private readonly Action<string> log;
    private readonly int currentPid = Environment.ProcessId;

    private readonly ConcurrentDictionary<ushort, (uint DstIp, ushort DstPort, uint LocalIp)> natTable = new();
    private readonly ConcurrentDictionary<uint, (bool IsMatch, long ExpireTick)> pidCache = new();

    private IntPtr hSocket = IntPtr.Zero;
    private IntPtr hNet = IntPtr.Zero;
    private TcpListener? proxyListener;
    private ushort proxyPort;
    private string? firewallRuleName;
    private volatile bool running;
    private long lastSendErrorTick;

    public long TotalRx;
    public long TotalTx;

    public PerAppTunnelEngine(
        IEnumerable<string> apps,
        IPEndPoint socksEp,
        IEnumerable<IPAddress> excludedIps,
        int clientPid,
        Action<string> logger)
    {
        targetExes = new HashSet<string>(
            apps.Select(a => Path.GetFileNameWithoutExtension(a.Trim())),
            StringComparer.OrdinalIgnoreCase);
        socksEndpoint = socksEp;
        excludedServerIps = excludedIps
            .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any))
            .Distinct()
            .ToList();
        trustTunnelClientPid = clientPid;
        log = logger;
    }

    internal static string BuildNetworkFilter(ushort proxyPort, IEnumerable<IPAddress> excludedIps)
    {
        var validIpv4s = excludedIps
            .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any))
            .Select(ip => ip.ToString())
            .Distinct(StringComparer.Ordinal);

        string dstExclusions = string.Concat(validIpv4s.Select(ip => $" and ip.DstAddr != {ip}"));
        return $"ip and tcp and !impostor and outbound and ((!loopback{dstExclusions}) or tcp.SrcPort == {proxyPort})";
    }

    public void Start()
    {
        if (targetExes.Count == 0)
        {
            log("[!] Список процессов для Per-App пуст.");
            return;
        }

        proxyListener = new TcpListener(IPAddress.Any, 0);
        proxyListener.Server.NoDelay = true;
        proxyListener.Start();
        proxyPort = (ushort)((IPEndPoint)proxyListener.LocalEndpoint).Port;

        firewallRuleName = $"TrustTunnel_PerApp_{proxyPort}";
        Win32Interop.AddTempInboundFirewallRule(firewallRuleName, proxyPort);

        hSocket = WinDivertOpen("tcp and !loopback", WINDIVERT_LAYER_SOCKET, 1000, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        if (hSocket == IntPtr.Zero || hSocket == new IntPtr(-1))
        {
            log($"[!] WinDivert SOCKET warning: {Marshal.GetLastWin32Error()}");
            hSocket = IntPtr.Zero;
        }

        string netFilter = BuildNetworkFilter(proxyPort, excludedServerIps);
        hNet = WinDivertOpen(netFilter, WINDIVERT_LAYER_NETWORK, 1000, 0);
        if (hNet == IntPtr.Zero || hNet == new IntPtr(-1))
        {
            log($"[!] WinDivert NETWORK error: {Marshal.GetLastWin32Error()}");
            hNet = IntPtr.Zero;
            Dispose();
            return;
        }

        WinDivertSetParam(hNet, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
        WinDivertSetParam(hNet, WINDIVERT_PARAM_QUEUE_TIME, 2000);
        WinDivertSetParam(hNet, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);

        running = true;
        _ = AcceptProxyLoopAsync();
        if (hSocket != IntPtr.Zero)
            new Thread(SocketTrackerLoop) { IsBackground = true, Name = "WD_SocketTracker", Priority = ThreadPriority.AboveNormal }.Start();
        new Thread(NetworkRedirectLoop) { IsBackground = true, Name = "WD_NetRedirect", Priority = ThreadPriority.Highest }.Start();

        log($"[*] Per-App мост запущен (:{proxyPort} -> {socksEndpoint})");
    }

    private bool IsTargetProcess(uint pid)
    {
        if (pid <= 4 || pid == currentPid || (trustTunnelClientPid > 0 && pid == trustTunnelClientPid))
            return false;

        long now = Environment.TickCount64;

        if (pidCache.TryGetValue(pid, out var cached) && now < cached.ExpireTick)
            return cached.IsMatch;

        if (pidCache.Count > 2048)
            pidCache.Clear();

        string? procName = Win32Interop.TryGetProcessNameFast(pid);
        bool isMatch = procName != null && targetExes.Contains(procName);

        pidCache[pid] = (isMatch, now + 30000);
        return isMatch;
    }

    private unsafe void SocketTrackerLoop()
    {
        WinDivertAddress addr;
        while (running)
        {
            if (!WinDivertRecv(hSocket, null, 0, null, &addr))
            {
                if (!running) break;
                continue;
            }

            if (addr.Event == WINDIVERT_EVENT_SOCKET_CONNECT && addr.ProcessId > 4)
                IsTargetProcess(addr.ProcessId);
        }
    }

    private static ushort Swap16(ushort val) => (ushort)((val >> 8) | (val << 8));

    private unsafe void NetworkRedirectLoop()
    {
        byte[] buffer = GC.AllocateUninitializedArray<byte>(65535, pinned: true);
        fixed (byte* pBuf = buffer)
        {
            WinDivertAddress addr;
            uint recvLen;
            ushort proxyPortNet = Swap16(proxyPort);

            while (running)
            {
                if (!WinDivertRecv(hNet, pBuf, (uint)buffer.Length, &recvLen, &addr))
                {
                    if (!running) break;
                    continue;
                }

                int ipHdrLen = (pBuf[0] & 0x0F) * 4;
                if (ipHdrLen < 20 || recvLen < ipHdrLen + 20)
                {
                    WinDivertSend(hNet, pBuf, recvLen, null, &addr);
                    continue;
                }

                uint* pSrcIp = (uint*)(pBuf + 12);
                uint* pDstIp = (uint*)(pBuf + 16);
                ushort* pSrcPort = (ushort*)(pBuf + ipHdrLen);
                ushort* pDstPort = (ushort*)(pBuf + ipHdrLen + 2);
                ushort srcPortHost = Swap16(*pSrcPort);
                byte tcpFlags = pBuf[ipHdrLen + 13];
                bool modified = false;

                if (*pSrcPort == proxyPortNet)
                {
                    ushort clientPortHost = Swap16(*pDstPort);
                    if (natTable.TryGetValue(clientPortHost, out var nat))
                    {
                        *pSrcIp = nat.DstIp;
                        *pDstIp = nat.LocalIp;
                        *pSrcPort = nat.DstPort;
                        addr.Outbound = false;
                        addr.Loopback = false;
                        addr.IPChecksum = false;
                        addr.TCPChecksum = false;
                        WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                        modified = true;
                    }
                }
                else
                {
                    if ((tcpFlags & 0x12) == 0x02) // TCP SYN
                    {
                        if (Win32Interop.TryGetTcpConnectionOwnerPid(*pSrcIp, *pSrcPort, *pDstIp, *pDstPort, out uint pid) &&
                            IsTargetProcess(pid))
                        {
                            natTable[srcPortHost] = (*pDstIp, *pDstPort, *pSrcIp);
                        }
                        else
                        {
                            natTable.TryRemove(srcPortHost, out _);
                        }
                    }

                    if (natTable.TryGetValue(srcPortHost, out _))
                    {
                        natTable[srcPortHost] = (*pDstIp, *pDstPort, *pSrcIp);
                        uint origSrcIp = *pSrcIp;
                        *pSrcIp = *pDstIp;
                        *pDstIp = origSrcIp;
                        *pDstPort = proxyPortNet;
                        addr.Outbound = false;
                        addr.Loopback = false;
                        addr.IPChecksum = false;
                        addr.TCPChecksum = false;
                        WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                        modified = true;
                    }
                }

                // Критично для пакетов с NIC Checksum Offload, иначе Windows/драйвер отбросит весь нецелевой трафик
                if (!modified && (!addr.IPChecksum || !addr.TCPChecksum))
                    WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);

                if (!WinDivertSend(hNet, pBuf, recvLen, null, &addr) && running)
                {
                    long now = Environment.TickCount64;
                    long prev = Interlocked.Read(ref lastSendErrorTick);
                    if (now - prev >= 5000 && Interlocked.CompareExchange(ref lastSendErrorTick, now, prev) == prev)
                        log($"[!] WinDivertSend error: {Marshal.GetLastWin32Error()}");
                }
            }
        }
    }

    private async Task AcceptProxyLoopAsync()
    {
        while (running && proxyListener != null)
        {
            try
            {
                var client = await proxyListener.AcceptTcpClientAsync();
                _ = HandleProxiedClientAsync(client);
            }
            catch { break; }
        }
    }

    private async Task HandleProxiedClientAsync(TcpClient appClient)
    {
        ushort clientPort = 0;
        (uint DstIp, ushort DstPort, uint LocalIp) nat = default;
        bool hasNat = false;

        using (appClient)
        {
            appClient.NoDelay = true;
            if (appClient.Client.RemoteEndPoint is not IPEndPoint clientEp) return;
            clientPort = (ushort)clientEp.Port;

            if (!natTable.TryGetValue(clientPort, out nat)) return;
            hasNat = true;

            ushort targetPort = Swap16(nat.DstPort);

            using var socksClient = new TcpClient { NoDelay = true };
            try
            {
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    try
                    {
                        await socksClient.ConnectAsync(socksEndpoint);
                        break;
                    }
                    catch (SocketException) when (attempt < 4 && running)
                    {
                        await Task.Delay(150);
                    }
                }

                if (!socksClient.Connected) return;

                var sStream = socksClient.GetStream();
                var aStream = appClient.GetStream();

                await sStream.WriteAsync(Socks5AuthHello);

                byte[] scratch = ArrayPool<byte>.Shared.Rent(32);
                try
                {
                    await sStream.ReadExactlyAsync(scratch.AsMemory(0, 2));
                    if (scratch[0] != 0x05 || scratch[1] != 0x00)
                        return;

                    scratch[0] = 0x05;
                    scratch[1] = 0x01;
                    scratch[2] = 0x00;
                    scratch[3] = 0x01;
                    BitConverter.TryWriteBytes(scratch.AsSpan(4, 4), nat.DstIp);
                    scratch[8] = (byte)(targetPort >> 8);
                    scratch[9] = (byte)(targetPort & 0xFF);

                    await sStream.WriteAsync(scratch.AsMemory(0, 10));

                    await sStream.ReadExactlyAsync(scratch.AsMemory(0, 4));
                    if (scratch[1] != 0x00)
                        return;

                    switch (scratch[3])
                    {
                        case 0x01: // IPv4 (4 + 2)
                            await sStream.ReadExactlyAsync(scratch.AsMemory(0, 6));
                            break;
                        case 0x04: // IPv6 (16 + 2)
                            await sStream.ReadExactlyAsync(scratch.AsMemory(0, 18));
                            break;
                        case 0x03: // Domain (1 + len + 2)
                        {
                            await sStream.ReadExactlyAsync(scratch.AsMemory(0, 1));
                            int domainLen = scratch[0];
                            byte[] domainBuf = ArrayPool<byte>.Shared.Rent(domainLen + 2);
                            try
                            {
                                await sStream.ReadExactlyAsync(domainBuf.AsMemory(0, domainLen + 2));
                            }
                            finally
                            {
                                ArrayPool<byte>.Shared.Return(domainBuf);
                            }
                            break;
                        }
                        default:
                            return;
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(scratch);
                }

                var t1 = PumpStreamAsync(aStream, sStream, isTx: true);
                var t2 = PumpStreamAsync(sStream, aStream, isTx: false);
                await Task.WhenAny(t1, t2);
            }
            catch { }
            finally
            {
                try { socksClient.Close(); } catch { }
                try { appClient.Close(); } catch { }
                if (hasNat)
                {
                    var capturedNat = nat;
                    _ = Task.Delay(2000).ContinueWith(_t =>
                    {
                        if (natTable.TryGetValue(clientPort, out var current) && current == capturedNat)
                            natTable.TryRemove(clientPort, out _);
                    });
                }
            }
        }
    }

    private async Task PumpStreamAsync(NetworkStream src, NetworkStream dst, bool isTx)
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
        try { proxyListener?.Stop(); } catch { }

        if (hSocket != IntPtr.Zero && hSocket != new IntPtr(-1))
        {
            try { WinDivertShutdown(hSocket, WINDIVERT_SHUTDOWN_BOTH); } catch { }
            try { WinDivertClose(hSocket); } catch { }
        }
        if (hNet != IntPtr.Zero && hNet != new IntPtr(-1))
        {
            try { WinDivertShutdown(hNet, WINDIVERT_SHUTDOWN_BOTH); } catch { }
            try { WinDivertClose(hNet); } catch { }
        }

        hSocket = IntPtr.Zero;
        hNet = IntPtr.Zero;

        if (!string.IsNullOrEmpty(firewallRuleName))
        {
            Win32Interop.RemoveTempFirewallRule(firewallRuleName);
            firewallRuleName = null;
        }

        natTable.Clear();
        pidCache.Clear();
    }
}
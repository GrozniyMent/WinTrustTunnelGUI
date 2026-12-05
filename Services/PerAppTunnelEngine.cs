using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Channels;

namespace TrustTunnelGui.Services;

public sealed class PerAppTunnelEngine : IDisposable
{
    private const int WINDIVERT_LAYER_NETWORK = 0;
    private const int WINDIVERT_LAYER_SOCKET = 3;
    private const int WINDIVERT_EVENT_SOCKET_CONNECT = 1;
    private const int WINDIVERT_SHUTDOWN_BOTH = 3;
    private const ulong WINDIVERT_FLAG_SNIFF = 1;
    private const ulong WINDIVERT_FLAG_RECV_ONLY = 4;
    private const ulong WINDIVERT_FLAG_SEND_ONLY = 8;

    private const int WINDIVERT_PARAM_QUEUE_LENGTH = 0;
    private const int WINDIVERT_PARAM_QUEUE_TIME = 1;
    private const int WINDIVERT_PARAM_QUEUE_SIZE = 2;

    private static readonly ushort Port53Net = Swap16(53);
    private static readonly IPAddress FallbackDnsIp = IPAddress.Parse("8.8.8.8");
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
    private readonly HashSet<string> bypassDnsHostnames;
    private readonly IPAddress dnsUpstreamIp;
    private readonly Action<string> log;
    private readonly int currentPid = Environment.ProcessId;

    private readonly ConcurrentDictionary<ushort, (uint DstIp, ushort DstPort, uint LocalIp, bool ForceDnsUpstream)> natTable = new();
    private readonly ConcurrentDictionary<ushort, bool> tcp6TargetPorts = new();
    private readonly ConcurrentDictionary<uint, (bool IsMatch, long ExpireTick)> pidCache = new();
    private readonly ConcurrentDictionary<uint, (bool IsDns, long ExpireTick)> dnsServicePidCache = new();
    private readonly ConcurrentDictionary<(uint LocalIpNet, ushort LocalPortNet), (uint Pid, long ExpireTick)> udpPidCache = new();
    private readonly ConcurrentDictionary<(ulong Hi, ulong Lo, ushort LocalPortNet), (uint Pid, long ExpireTick)> udp6PidCache = new();
    private readonly ConcurrentDictionary<(uint LocalIpNet, ushort LocalPortNet), UdpRelaySession> udpSessions = new();

    private readonly object injectLock = new();
    private IntPtr hSocket = IntPtr.Zero;
    private IntPtr hNet = IntPtr.Zero;
    private IntPtr hInject = IntPtr.Zero;
    private TcpListener? proxyListener;
    private ushort proxyPort;
    private string? firewallRuleName;
    private CancellationTokenSource? engineCts;
    private volatile bool running;
    private long lastSendErrorTick;
    private int nextIpId;

    public long TotalRx;
    public long TotalTx;

    public PerAppTunnelEngine(
        IEnumerable<string> apps,
        IPEndPoint socksEp,
        IEnumerable<IPAddress> excludedIps,
        int clientPid,
        IEnumerable<string> bypassDnsHosts,
        IPAddress dnsUpstream,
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
        bypassDnsHostnames = new HashSet<string>(
            bypassDnsHosts
                .Select(h => h.Trim().TrimEnd('.').ToLowerInvariant())
                .Where(h => !string.IsNullOrEmpty(h)),
            StringComparer.OrdinalIgnoreCase);
        dnsUpstreamIp = dnsUpstream.AddressFamily == AddressFamily.InterNetwork
            ? dnsUpstream
            : IPAddress.Parse("1.1.1.1");
        log = logger;
    }

    internal static string BuildNetworkFilter(ushort proxyPort, IEnumerable<IPAddress> excludedIps)
    {
        var validIpv4s = excludedIps
            .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any))
            .Select(ip => ip.ToString())
            .Distinct(StringComparer.Ordinal);

        string dstExclusions = string.Concat(validIpv4s.Select(ip => $" and ip.DstAddr != {ip}"));
        return $"!impostor and outbound and ((ip and tcp and ((!loopback{dstExclusions}) or tcp.SrcPort == {proxyPort})) or (ip and udp and !loopback{dstExclusions}) or (ipv6 and (tcp or udp) and !loopback))";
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

        hSocket = WinDivertOpen("(tcp or udp) and !loopback", WINDIVERT_LAYER_SOCKET, 1000, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        if (hSocket == IntPtr.Zero || hSocket == new IntPtr(-1))
        {
            log($"[!] WinDivert SOCKET warning: {Marshal.GetLastWin32Error()}");
            hSocket = IntPtr.Zero;
        }

        hInject = WinDivertOpen("false", WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SEND_ONLY);
        if (hInject == IntPtr.Zero || hInject == new IntPtr(-1))
        {
            log($"[!] WinDivert INJECT error: {Marshal.GetLastWin32Error()}");
            hInject = IntPtr.Zero;
            Dispose();
            return;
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

        Win32Interop.FlushDnsCache();

        engineCts = new CancellationTokenSource();
        running = true;
        _ = AcceptProxyLoopAsync();
        _ = CleanupIdleUdpSessionsLoopAsync(engineCts.Token);
        if (hSocket != IntPtr.Zero)
            new Thread(SocketTrackerLoop) { IsBackground = true, Name = "WD_SocketTracker", Priority = ThreadPriority.AboveNormal }.Start();
        new Thread(NetworkRedirectLoop) { IsBackground = true, Name = "WD_NetRedirect", Priority = ThreadPriority.Highest }.Start();

        log($"[*] Per-App мост запущен (:{proxyPort} -> {socksEndpoint}, DNS {dnsUpstreamIp})");
    }

    private bool IsSystemOrTunnelPid(uint pid)
        => pid <= 4 || pid == currentPid || (trustTunnelClientPid > 0 && pid == trustTunnelClientPid);

    private bool IsTargetProcess(uint pid)
    {
        if (IsSystemOrTunnelPid(pid))
            return false;

        long now = Environment.TickCount64;
        if (pidCache.TryGetValue(pid, out var cached) && now < cached.ExpireTick)
            return cached.IsMatch;

        if (pidCache.Count > 2048)
            pidCache.Clear();

        bool isMatch = false;
        string? procName = Win32Interop.TryGetProcessNameFast(pid);
        if (procName != null && targetExes.Contains(procName))
        {
            isMatch = true;
        }
        else
        {
            // Проверяем до 4 уровней родительских процессов для дочерних .exe с другим именем
            uint curPid = pid;
            Span<uint> visited = stackalloc uint[4];
            for (int depth = 0; depth < 4; depth++)
            {
                visited[depth] = curPid;
                if (!Win32Interop.TryGetParentProcessId(curPid, out uint parentPid) || IsSystemOrTunnelPid(parentPid))
                    break;

                bool seen = false;
                for (int j = 0; j <= depth; j++)
                {
                    if (visited[j] == parentPid) { seen = true; break; }
                }
                if (seen) break;

                string? parentName = Win32Interop.TryGetProcessNameFast(parentPid);
                if (parentName != null && targetExes.Contains(parentName))
                {
                    isMatch = true;
                    break;
                }

                curPid = parentPid;
            }
        }

        pidCache[pid] = (isMatch, now + 30000);
        return isMatch;
    }

    private bool IsDnsServiceProcess(uint pid)
    {
        if (IsSystemOrTunnelPid(pid))
            return false;

        long now = Environment.TickCount64;
        if (dnsServicePidCache.TryGetValue(pid, out var cached) && now < cached.ExpireTick)
            return cached.IsDns;

        if (dnsServicePidCache.Count > 1024)
            dnsServicePidCache.Clear();

        string? procName = Win32Interop.TryGetProcessNameFast(pid);
        bool isDns = procName != null &&
                     (procName.Equals("svchost", StringComparison.OrdinalIgnoreCase) ||
                      procName.Equals("dnscache", StringComparison.OrdinalIgnoreCase));

        dnsServicePidCache[pid] = (isDns, now + 60000);
        return isDns;
    }

    private uint ResolveUdp4Pid(uint localIpNet, ushort localPortNet)
    {
        long now = Environment.TickCount64;
        var key = (localIpNet, localPortNet);
        if (udpPidCache.TryGetValue(key, out var cached) && now < cached.ExpireTick)
            return cached.Pid;

        if (udpPidCache.Count > 4096)
            udpPidCache.Clear();

        if (Win32Interop.TryGetUdpEndpointOwnerPid(localIpNet, localPortNet, out uint pid))
        {
            udpPidCache[key] = (pid, now + 2000);
            return pid;
        }

        return 0;
    }

    private uint ResolveUdp6Pid(ReadOnlySpan<byte> localAddr16, ushort localPortNet)
    {
        ulong hi = BitConverter.ToUInt64(localAddr16[..8]);
        ulong lo = BitConverter.ToUInt64(localAddr16[8..16]);
        long now = Environment.TickCount64;
        var key = (hi, lo, localPortNet);

        if (udp6PidCache.TryGetValue(key, out var cached) && now < cached.ExpireTick)
            return cached.Pid;

        if (udp6PidCache.Count > 4096)
            udp6PidCache.Clear();

        if (Win32Interop.TryGetUdp6EndpointOwnerPid(localAddr16, localPortNet, out uint pid))
        {
            udp6PidCache[key] = (pid, now + 2000);
            return pid;
        }

        return 0;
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

    internal static string? TryExtractDnsQueryName(ReadOnlySpan<byte> dnsPayload)
    {
        if (dnsPayload.Length < 17)
            return null;

        ushort qdCount = (ushort)((dnsPayload[4] << 8) | dnsPayload[5]);
        if (qdCount == 0)
            return null;

        int pos = 12;
        var sb = new StringBuilder();

        while (pos < dnsPayload.Length)
        {
            byte labelLen = dnsPayload[pos++];
            if (labelLen == 0)
                break;

            if ((labelLen & 0xC0) != 0 || labelLen > 63 || pos + labelLen > dnsPayload.Length)
                return null;

            if (sb.Length > 0)
                sb.Append('.');

            sb.Append(Encoding.ASCII.GetString(dnsPayload.Slice(pos, labelLen)).ToLowerInvariant());
            pos += labelLen;
        }

        if (pos + 4 > dnsPayload.Length || sb.Length == 0)
            return null;

        return sb.ToString();
    }

    internal static bool ShouldBypassDnsDomain(string? qname, IReadOnlySet<string> bypassHosts)
    {
        if (string.IsNullOrWhiteSpace(qname))
            return false;

        string domain = qname.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(domain))
            return false;

        if (!domain.Contains('.'))
            return true;

        if (domain.EndsWith(".local", StringComparison.Ordinal) ||
            domain.EndsWith(".lan", StringComparison.Ordinal) ||
            domain.EndsWith(".home", StringComparison.Ordinal) ||
            domain.EndsWith(".arpa", StringComparison.Ordinal) ||
            domain.EndsWith(".internal", StringComparison.Ordinal) ||
            domain.EndsWith(".localhost", StringComparison.Ordinal) ||
            domain.EndsWith(".localdomain", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (string host in bypassHosts)
        {
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrEmpty(h)) continue;
            if (domain == h || domain.EndsWith("." + h, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    internal static byte[] BuildIpv4UdpPacket(
        uint srcIpNet,
        uint dstIpNet,
        ushort srcPortNet,
        ushort dstPortNet,
        ReadOnlySpan<byte> payload,
        ushort ipId)
    {
        int totalLen = 28 + payload.Length;
        byte[] pkt = new byte[totalLen];

        pkt[0] = 0x45;
        pkt[1] = 0x00;
        pkt[2] = (byte)(totalLen >> 8);
        pkt[3] = (byte)(totalLen & 0xFF);
        pkt[4] = (byte)(ipId >> 8);
        pkt[5] = (byte)(ipId & 0xFF);
        pkt[6] = 0x40;
        pkt[7] = 0x00;
        pkt[8] = 64;
        pkt[9] = 17;
        BitConverter.TryWriteBytes(pkt.AsSpan(12, 4), srcIpNet);
        BitConverter.TryWriteBytes(pkt.AsSpan(16, 4), dstIpNet);

        BitConverter.TryWriteBytes(pkt.AsSpan(20, 2), srcPortNet);
        BitConverter.TryWriteBytes(pkt.AsSpan(22, 2), dstPortNet);
        int udpLen = 8 + payload.Length;
        pkt[24] = (byte)(udpLen >> 8);
        pkt[25] = (byte)(udpLen & 0xFF);

        payload.CopyTo(pkt.AsSpan(28));
        return pkt;
    }

    internal static byte[] BuildIpv6UdpPacket(
        ReadOnlySpan<byte> srcIp16,
        ReadOnlySpan<byte> dstIp16,
        ushort srcPortNet,
        ushort dstPortNet,
        ReadOnlySpan<byte> payload)
    {
        int udpLen = 8 + payload.Length;
        byte[] pkt = new byte[40 + udpLen];

        pkt[0] = 0x60;
        pkt[4] = (byte)(udpLen >> 8);
        pkt[5] = (byte)(udpLen & 0xFF);
        pkt[6] = 17; // UDP
        pkt[7] = 64; // Hop Limit
        srcIp16[..16].CopyTo(pkt.AsSpan(8, 16));
        dstIp16[..16].CopyTo(pkt.AsSpan(24, 16));

        BitConverter.TryWriteBytes(pkt.AsSpan(40, 2), srcPortNet);
        BitConverter.TryWriteBytes(pkt.AsSpan(42, 2), dstPortNet);
        pkt[44] = (byte)(udpLen >> 8);
        pkt[45] = (byte)(udpLen & 0xFF);

        payload.CopyTo(pkt.AsSpan(48));
        return pkt;
    }

    internal static byte[] WrapSocks5UdpIpv4(uint dstIpNet, ushort dstPortNet, ReadOnlySpan<byte> payload)
    {
        byte[] pkt = new byte[10 + payload.Length];
        pkt[0] = 0x00;
        pkt[1] = 0x00;
        pkt[2] = 0x00; // FRAG
        pkt[3] = 0x01; // ATYP IPv4
        BitConverter.TryWriteBytes(pkt.AsSpan(4, 4), dstIpNet);
        BitConverter.TryWriteBytes(pkt.AsSpan(8, 2), dstPortNet);
        payload.CopyTo(pkt.AsSpan(10));
        return pkt;
    }

    internal static bool TryUnwrapSocks5UdpIpv4(
        ReadOnlySpan<byte> packet,
        out uint srcIpNet,
        out ushort srcPortNet,
        out ReadOnlySpan<byte> payload)
    {
        srcIpNet = 0;
        srcPortNet = 0;
        payload = default;

        if (packet.Length < 10 || packet[2] != 0x00)
            return false;

        byte atyp = packet[3];
        if (atyp == 0x01)
        {
            srcIpNet = BitConverter.ToUInt32(packet.Slice(4, 4));
            srcPortNet = BitConverter.ToUInt16(packet.Slice(8, 2));
            payload = packet[10..];
            return true;
        }

        if (atyp == 0x04 && packet.Length >= 22)
        {
            // IPv4-mapped IPv6 (::ffff:a.b.c.d)
            ReadOnlySpan<byte> ip6 = packet.Slice(4, 16);
            if (ip6[..10].IndexOfAnyExcept((byte)0) < 0 && ip6[10] == 0xFF && ip6[11] == 0xFF)
            {
                srcIpNet = BitConverter.ToUInt32(ip6.Slice(12, 4));
                srcPortNet = BitConverter.ToUInt16(packet.Slice(20, 2));
                payload = packet[22..];
                return true;
            }
        }

        return false;
    }

    private unsafe void InjectInboundPacket(byte[] packet, bool isIpv6, uint ifIdx, uint subIfIdx)
    {
        if (!running || hInject == IntPtr.Zero) return;

        WinDivertAddress addr = default;
        addr.Outbound = false;
        addr.Loopback = false;
        addr.IPv6 = isIpv6;
        addr.IfIdx = ifIdx;
        addr.SubIfIdx = subIfIdx;

        lock (injectLock)
        {
            if (!running || hInject == IntPtr.Zero) return;
            fixed (byte* p = packet)
            {
                WinDivertHelperCalcChecksums(p, (uint)packet.Length, &addr, 0);
                if (!WinDivertSend(hInject, p, (uint)packet.Length, null, &addr) && running)
                {
                    long now = Environment.TickCount64;
                    long prev = Interlocked.Read(ref lastSendErrorTick);
                    if (now - prev >= 5000 && Interlocked.CompareExchange(ref lastSendErrorTick, now, prev) == prev)
                        log($"[!] WinDivertSend(inject) error: {Marshal.GetLastWin32Error()}");
                }
            }
        }
    }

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

                if (recvLen < 20)
                {
                    WinDivertSend(hNet, pBuf, recvLen, null, &addr);
                    continue;
                }

                int ipVersion = pBuf[0] >> 4;
                if (ipVersion == 4)
                {
                    int ipHdrLen = (pBuf[0] & 0x0F) * 4;
                    byte proto = pBuf[9];

                    if (proto == 6 && ipHdrLen >= 20 && recvLen >= ipHdrLen + 20)
                    {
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
                                if (Win32Interop.TryGetTcpConnectionOwnerPid(*pSrcIp, *pSrcPort, *pDstIp, *pDstPort, out uint pid))
                                {
                                    if (IsTargetProcess(pid))
                                        natTable[srcPortHost] = (*pDstIp, *pDstPort, *pSrcIp, false);
                                    else if (*pDstPort == Port53Net && IsDnsServiceProcess(pid))
                                        natTable[srcPortHost] = (*pDstIp, *pDstPort, *pSrcIp, true);
                                    else
                                        natTable.TryRemove(srcPortHost, out _);
                                }
                                else
                                {
                                    natTable.TryRemove(srcPortHost, out _);
                                }
                            }

                            if (natTable.TryGetValue(srcPortHost, out var existing))
                            {
                                natTable[srcPortHost] = (*pDstIp, *pDstPort, *pSrcIp, existing.ForceDnsUpstream);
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

                        if (!modified && (!addr.IPChecksum || !addr.TCPChecksum))
                            WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                    }
                    else if (proto == 17 && ipHdrLen >= 20 && recvLen >= ipHdrLen + 8)
                    {
                        uint srcIpNet = *(uint*)(pBuf + 12);
                        uint dstIpNet = *(uint*)(pBuf + 16);
                        ushort srcPortNet = *(ushort*)(pBuf + ipHdrLen);
                        ushort dstPortNet = *(ushort*)(pBuf + ipHdrLen + 2);
                        int payloadOffset = ipHdrLen + 8;
                        int payloadLen = (int)recvLen - payloadOffset;

                        uint pid = ResolveUdp4Pid(srcIpNet, srcPortNet);
                        if (!IsSystemOrTunnelPid(pid))
                        {
                            bool isTarget = IsTargetProcess(pid);
                            if (dstPortNet == Port53Net && (isTarget || IsDnsServiceProcess(pid)))
                            {
                                if (payloadLen > 0 && payloadLen <= 4096)
                                {
                                    ReadOnlySpan<byte> payloadSpan = new(pBuf + payloadOffset, payloadLen);
                                    string? qname = TryExtractDnsQueryName(payloadSpan);
                                    if (isTarget || !ShouldBypassDnsDomain(qname, bypassDnsHostnames))
                                    {
                                        byte[] queryCopy = payloadSpan.ToArray();
                                        _ = ForwardDnsQueryIpv4Async(srcIpNet, dstIpNet, srcPortNet, dstPortNet, addr.IfIdx, addr.SubIfIdx, queryCopy);
                                        continue; // Fail-closed: не пускаем оригинальный DNS-пакет напрямую
                                    }
                                }
                            }
                            else if (isTarget)
                            {
                                byte firstOctet = pBuf[16];
                                bool isBroadcastOrMulticast = dstIpNet == 0xFFFFFFFFu || (firstOctet & 0xF0) == 0xE0;
                                if (!isBroadcastOrMulticast && payloadLen > 0)
                                {
                                    byte[] payloadCopy = new ReadOnlySpan<byte>(pBuf + payloadOffset, payloadLen).ToArray();
                                    var session = GetOrCreateUdpSession(srcIpNet, srcPortNet, addr.IfIdx, addr.SubIfIdx);
                                    session.EnqueueDatagram(dstIpNet, dstPortNet, payloadCopy);
                                }
                                continue; // Fail-closed: не пускаем целевой UDP напрямую
                            }
                        }

                        if (!addr.IPChecksum || !addr.UDPChecksum)
                            WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                    }
                }
                else if (ipVersion == 6 && recvLen >= 40)
                {
                    byte nextHdr = pBuf[6];
                    int transOffset = 40;

                    while (nextHdr is 0 or 43 or 44 or 60)
                    {
                        if (transOffset + 8 > recvLen) { nextHdr = 255; break; }
                        byte extNext = pBuf[transOffset];
                        int extLen = nextHdr == 44 ? 8 : (pBuf[transOffset + 1] + 1) * 8;
                        transOffset += extLen;
                        nextHdr = extNext;
                    }

                    ReadOnlySpan<byte> srcAddr16 = new(pBuf + 8, 16);
                    ReadOnlySpan<byte> dstAddr16 = new(pBuf + 24, 16);

                    if (nextHdr == 17 && recvLen >= transOffset + 8)
                    {
                        ushort srcPortNet = *(ushort*)(pBuf + transOffset);
                        ushort dstPortNet = *(ushort*)(pBuf + transOffset + 2);
                        int payloadOffset = transOffset + 8;
                        int payloadLen = (int)recvLen - payloadOffset;

                        uint pid = ResolveUdp6Pid(srcAddr16, srcPortNet);
                        if (!IsSystemOrTunnelPid(pid))
                        {
                            bool isTarget = IsTargetProcess(pid);
                            if (dstPortNet == Port53Net && (isTarget || IsDnsServiceProcess(pid)))
                            {
                                if (payloadLen > 0 && payloadLen <= 4096)
                                {
                                    ReadOnlySpan<byte> payloadSpan = new(pBuf + payloadOffset, payloadLen);
                                    string? qname = TryExtractDnsQueryName(payloadSpan);
                                    if (isTarget || !ShouldBypassDnsDomain(qname, bypassDnsHostnames))
                                    {
                                        byte[] queryCopy = payloadSpan.ToArray();
                                        byte[] srcBytes = srcAddr16.ToArray();
                                        byte[] dstBytes = dstAddr16.ToArray();
                                        _ = ForwardDnsQueryIpv6Async(srcBytes, dstBytes, srcPortNet, dstPortNet, addr.IfIdx, addr.SubIfIdx, queryCopy);
                                        continue; // Fail-closed: не пускаем IPv6 DNS напрямую
                                    }
                                }
                            }
                            else if (isTarget)
                            {
                                continue; // Fail-closed: блокируем IPv6 UDP целевых процессов
                            }
                        }

                        if (!addr.UDPChecksum)
                            WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                    }
                    else if (nextHdr == 6 && recvLen >= transOffset + 20)
                    {
                        ushort srcPortNet = *(ushort*)(pBuf + transOffset);
                        ushort dstPortNet = *(ushort*)(pBuf + transOffset + 2);
                        ushort srcPortHost = Swap16(srcPortNet);
                        byte tcpFlags = pBuf[transOffset + 13];

                        if ((tcpFlags & 0x12) == 0x02)
                        {
                            bool isTarget = Win32Interop.TryGetTcp6ConnectionOwnerPid(srcAddr16, srcPortNet, dstAddr16, dstPortNet, out uint pid) &&
                                            IsTargetProcess(pid);
                            tcp6TargetPorts[srcPortHost] = isTarget;
                        }

                        if (tcp6TargetPorts.TryGetValue(srcPortHost, out bool blockTcp6) && blockTcp6)
                            continue; // Fail-closed: блокируем IPv6 TCP целевых процессов (приложение переходит на IPv4)

                        if (!addr.TCPChecksum)
                            WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                    }
                }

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

    private UdpRelaySession GetOrCreateUdpSession(uint localIpNet, ushort localPortNet, uint ifIdx, uint subIfIdx)
    {
        var key = (localIpNet, localPortNet);
        return udpSessions.GetOrAdd(key, _ =>
        {
            var session = new UdpRelaySession(this, localIpNet, localPortNet, ifIdx, subIfIdx);
            session.Start(engineCts?.Token ?? CancellationToken.None);
            return session;
        });
    }

    private async Task CleanupIdleUdpSessionsLoopAsync(CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
            while (await timer.WaitForNextTickAsync(token))
            {
                long now = Environment.TickCount64;
                foreach (var kv in udpSessions)
                {
                    if (now - Volatile.Read(ref kv.Value.LastActivityTick) > 60000)
                    {
                        if (udpSessions.TryRemove(kv.Key, out var removed))
                            removed.Dispose();
                    }
                }
            }
        }
        catch { }
    }

    private async Task ForwardDnsQueryIpv4Async(
        uint origSrcIpNet,
        uint origDstIpNet,
        ushort origSrcPortNet,
        ushort origDstPortNet,
        uint ifIdx,
        uint subIfIdx,
        byte[] queryPayload)
    {
        byte[]? response = await QueryDnsOverSocks5Async(queryPayload);
        if (response == null || !running) return;

        ushort ipId = (ushort)Interlocked.Increment(ref nextIpId);
        byte[] pkt = BuildIpv4UdpPacket(origDstIpNet, origSrcIpNet, origDstPortNet, origSrcPortNet, response, ipId);
        InjectInboundPacket(pkt, isIpv6: false, ifIdx, subIfIdx);
    }

    private async Task ForwardDnsQueryIpv6Async(
        byte[] origSrcIp16,
        byte[] origDstIp16,
        ushort origSrcPortNet,
        ushort origDstPortNet,
        uint ifIdx,
        uint subIfIdx,
        byte[] queryPayload)
    {
        byte[]? response = await QueryDnsOverSocks5Async(queryPayload);
        if (response == null || !running) return;

        byte[] pkt = BuildIpv6UdpPacket(origDstIp16, origSrcIp16, origDstPortNet, origSrcPortNet, response);
        InjectInboundPacket(pkt, isIpv6: true, ifIdx, subIfIdx);
    }

    private async Task<byte[]?> QueryDnsOverSocks5Async(byte[] queryPayload)
    {
        byte[]? resp = await QuerySingleDnsServerOverSocks5Async(dnsUpstreamIp, queryPayload);
        if (resp != null) return resp;

        if (!dnsUpstreamIp.Equals(FallbackDnsIp))
            return await QuerySingleDnsServerOverSocks5Async(FallbackDnsIp, queryPayload);

        return null;
    }

    private async Task<byte[]?> QuerySingleDnsServerOverSocks5Async(IPAddress dnsServerIp, byte[] queryPayload)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(engineCts?.Token ?? CancellationToken.None);
        cts.CancelAfter(5000);

        using var socksClient = new TcpClient { NoDelay = true };
        try
        {
            await socksClient.ConnectAsync(socksEndpoint, cts.Token);
            var stream = socksClient.GetStream();

            await stream.WriteAsync(Socks5AuthHello, cts.Token);
            byte[] scratch = ArrayPool<byte>.Shared.Rent(32);
            try
            {
                await stream.ReadExactlyAsync(scratch.AsMemory(0, 2), cts.Token);
                if (scratch[0] != 0x05 || scratch[1] != 0x00)
                    return null;

                scratch[0] = 0x05;
                scratch[1] = 0x01; // CONNECT
                scratch[2] = 0x00;
                scratch[3] = 0x01; // IPv4
                dnsServerIp.TryWriteBytes(scratch.AsSpan(4, 4), out _);
                scratch[8] = 0x00;
                scratch[9] = 53;

                await stream.WriteAsync(scratch.AsMemory(0, 10), cts.Token);
                if (!await ReadSocks5ReplyAsync(stream, scratch, cts.Token))
                    return null;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(scratch);
            }

            byte[] lenPrefix = [(byte)(queryPayload.Length >> 8), (byte)(queryPayload.Length & 0xFF)];
            await stream.WriteAsync(lenPrefix, cts.Token);
            await stream.WriteAsync(queryPayload, cts.Token);
            Interlocked.Add(ref TotalTx, queryPayload.Length);

            byte[] respLenBuf = new byte[2];
            await stream.ReadExactlyAsync(respLenBuf, cts.Token);
            int respLen = (respLenBuf[0] << 8) | respLenBuf[1];
            if (respLen <= 0 || respLen > 65500)
                return null;

            byte[] respPayload = new byte[respLen];
            await stream.ReadExactlyAsync(respPayload, cts.Token);
            Interlocked.Add(ref TotalRx, respLen);
            return respPayload;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<bool> ReadSocks5ReplyAsync(NetworkStream stream, byte[] scratch, CancellationToken ct)
    {
        await stream.ReadExactlyAsync(scratch.AsMemory(0, 4), ct);
        if (scratch[1] != 0x00)
            return false;

        switch (scratch[3])
        {
            case 0x01:
                await stream.ReadExactlyAsync(scratch.AsMemory(0, 6), ct);
                return true;
            case 0x04:
                await stream.ReadExactlyAsync(scratch.AsMemory(0, 18), ct);
                return true;
            case 0x03:
            {
                await stream.ReadExactlyAsync(scratch.AsMemory(0, 1), ct);
                int domainLen = scratch[0];
                byte[] domainBuf = ArrayPool<byte>.Shared.Rent(domainLen + 2);
                try
                {
                    await stream.ReadExactlyAsync(domainBuf.AsMemory(0, domainLen + 2), ct);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(domainBuf);
                }
                return true;
            }
            default:
                return false;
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
        (uint DstIp, ushort DstPort, uint LocalIp, bool ForceDnsUpstream) nat = default;
        bool hasNat = false;

        using (appClient)
        {
            appClient.NoDelay = true;
            if (appClient.Client.RemoteEndPoint is not IPEndPoint clientEp) return;
            clientPort = (ushort)clientEp.Port;

            if (!natTable.TryGetValue(clientPort, out nat)) return;
            hasNat = true;

            ushort targetPort = nat.ForceDnsUpstream ? (ushort)53 : Swap16(nat.DstPort);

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
                    if (nat.ForceDnsUpstream)
                        dnsUpstreamIp.TryWriteBytes(scratch.AsSpan(4, 4), out _);
                    else
                        BitConverter.TryWriteBytes(scratch.AsSpan(4, 4), nat.DstIp);
                    scratch[8] = (byte)(targetPort >> 8);
                    scratch[9] = (byte)(targetPort & 0xFF);

                    await sStream.WriteAsync(scratch.AsMemory(0, 10));

                    if (!await ReadSocks5ReplyAsync(sStream, scratch, CancellationToken.None))
                        return;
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
        try { engineCts?.Cancel(); engineCts?.Dispose(); } catch { }
        engineCts = null;

        try { proxyListener?.Stop(); } catch { }

        foreach (var kv in udpSessions)
        {
            if (udpSessions.TryRemove(kv.Key, out var session))
                session.Dispose();
        }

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

        lock (injectLock)
        {
            if (hInject != IntPtr.Zero && hInject != new IntPtr(-1))
            {
                try { WinDivertShutdown(hInject, WINDIVERT_SHUTDOWN_BOTH); } catch { }
                try { WinDivertClose(hInject); } catch { }
            }
            hInject = IntPtr.Zero;
        }

        hSocket = IntPtr.Zero;
        hNet = IntPtr.Zero;

        if (!string.IsNullOrEmpty(firewallRuleName))
        {
            Win32Interop.RemoveTempFirewallRule(firewallRuleName);
            firewallRuleName = null;
        }

        Win32Interop.FlushDnsCache();

        natTable.Clear();
        tcp6TargetPorts.Clear();
        pidCache.Clear();
        dnsServicePidCache.Clear();
        udpPidCache.Clear();
        udp6PidCache.Clear();
    }

    private sealed class UdpRelaySession : IDisposable
    {
        private readonly PerAppTunnelEngine engine;
        private readonly uint localIpNet;
        private readonly ushort localPortNet;
        private readonly uint ifIdx;
        private readonly uint subIfIdx;
        private readonly Channel<(uint DstIpNet, ushort DstPortNet, byte[] Payload)> sendChannel;
        private readonly CancellationTokenSource cts = new();
        private TcpClient? controlTcp;
        private UdpClient? relayUdp;

        public long LastActivityTick;

        public UdpRelaySession(PerAppTunnelEngine owner, uint srcIpNet, ushort srcPortNet, uint ifaceIdx, uint subIfaceIdx)
        {
            engine = owner;
            localIpNet = srcIpNet;
            localPortNet = srcPortNet;
            ifIdx = ifaceIdx;
            subIfIdx = subIfaceIdx;
            LastActivityTick = Environment.TickCount64;
            sendChannel = Channel.CreateBounded<(uint, ushort, byte[])>(
                new BoundedChannelOptions(128) { FullMode = BoundedChannelFullMode.DropOldest });
        }

        public void EnqueueDatagram(uint dstIpNet, ushort dstPortNet, byte[] payload)
        {
            Volatile.Write(ref LastActivityTick, Environment.TickCount64);
            sendChannel.Writer.TryWrite((dstIpNet, dstPortNet, payload));
        }

        public void Start(CancellationToken engineToken)
        {
            _ = RunSessionAsync(engineToken);
        }

        private async Task RunSessionAsync(CancellationToken engineToken)
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token, engineToken);
            var ct = linkedCts.Token;

            try
            {
                controlTcp = new TcpClient { NoDelay = true };
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    try
                    {
                        await controlTcp.ConnectAsync(engine.socksEndpoint, ct);
                        break;
                    }
                    catch (SocketException) when (attempt < 4 && !ct.IsCancellationRequested)
                    {
                        await Task.Delay(150, ct);
                    }
                }

                if (!controlTcp.Connected) return;

                var ctrlStream = controlTcp.GetStream();
                await ctrlStream.WriteAsync(Socks5AuthHello, ct);

                byte[] scratch = ArrayPool<byte>.Shared.Rent(300);
                IPEndPoint? relayEp = null;
                try
                {
                    await ctrlStream.ReadExactlyAsync(scratch.AsMemory(0, 2), ct);
                    if (scratch[0] != 0x05 || scratch[1] != 0x00)
                        return;

                    // SOCKS5 UDP ASSOCIATE: VER=5, CMD=3, RSV=0, ATYP=1, 0.0.0.0:0
                    Array.Clear(scratch, 0, 10);
                    scratch[0] = 0x05;
                    scratch[1] = 0x03;
                    scratch[3] = 0x01;
                    await ctrlStream.WriteAsync(scratch.AsMemory(0, 10), ct);

                    await ctrlStream.ReadExactlyAsync(scratch.AsMemory(0, 4), ct);
                    if (scratch[1] != 0x00)
                        return;

                    IPAddress bndAddr;
                    ushort bndPort;
                    switch (scratch[3])
                    {
                        case 0x01:
                            await ctrlStream.ReadExactlyAsync(scratch.AsMemory(0, 6), ct);
                            bndAddr = new IPAddress(scratch.AsSpan(0, 4));
                            bndPort = (ushort)((scratch[4] << 8) | scratch[5]);
                            break;
                        case 0x04:
                            await ctrlStream.ReadExactlyAsync(scratch.AsMemory(0, 18), ct);
                            bndAddr = new IPAddress(scratch.AsSpan(0, 16));
                            bndPort = (ushort)((scratch[16] << 8) | scratch[17]);
                            break;
                        case 0x03:
                        {
                            await ctrlStream.ReadExactlyAsync(scratch.AsMemory(0, 1), ct);
                            int len = scratch[0];
                            await ctrlStream.ReadExactlyAsync(scratch.AsMemory(0, len + 2), ct);
                            bndAddr = engine.socksEndpoint.Address;
                            bndPort = (ushort)((scratch[len] << 8) | scratch[len + 1]);
                            break;
                        }
                        default:
                            return;
                    }

                    if (bndAddr.Equals(IPAddress.Any) || bndAddr.Equals(IPAddress.IPv6Any))
                        bndAddr = engine.socksEndpoint.Address;

                    if (bndPort == 0)
                        return;

                    relayEp = new IPEndPoint(bndAddr, bndPort);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(scratch);
                }

                relayUdp = new UdpClient(new IPEndPoint(
                    relayEp.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback,
                    0));

                var sendTask = Task.Run(async () =>
                {
                    await foreach (var item in sendChannel.Reader.ReadAllAsync(ct))
                    {
                        byte[] wrapped = WrapSocks5UdpIpv4(item.DstIpNet, item.DstPortNet, item.Payload);
                        await relayUdp.SendAsync(wrapped, relayEp, ct);
                        Interlocked.Add(ref engine.TotalTx, item.Payload.Length);
                        Volatile.Write(ref LastActivityTick, Environment.TickCount64);
                    }
                }, ct);

                var recvTask = Task.Run(async () =>
                {
                    while (!ct.IsCancellationRequested)
                    {
                        var res = await relayUdp.ReceiveAsync(ct);
                        if (TryUnwrapSocks5UdpIpv4(res.Buffer, out uint srcIpNet, out ushort srcPortNet, out var payload))
                        {
                            Interlocked.Add(ref engine.TotalRx, payload.Length);
                            Volatile.Write(ref LastActivityTick, Environment.TickCount64);
                            ushort ipId = (ushort)Interlocked.Increment(ref engine.nextIpId);
                            byte[] rawPkt = BuildIpv4UdpPacket(srcIpNet, localIpNet, srcPortNet, localPortNet, payload, ipId);
                            engine.InjectInboundPacket(rawPkt, isIpv6: false, ifIdx, subIfIdx);
                        }
                    }
                }, ct);

                var ctrlWatchTask = Task.Run(async () =>
                {
                    byte[] dummy = new byte[16];
                    while (!ct.IsCancellationRequested)
                    {
                        int n = await ctrlStream.ReadAsync(dummy, ct);
                        if (n == 0) break;
                    }
                }, ct);

                await Task.WhenAny(sendTask, recvTask, ctrlWatchTask);
            }
            catch { }
            finally
            {
                if (engine.udpSessions.TryGetValue((localIpNet, localPortNet), out var current) && ReferenceEquals(current, this))
                    engine.udpSessions.TryRemove((localIpNet, localPortNet), out _);

                Dispose();
            }
        }

        public void Dispose()
        {
            sendChannel.Writer.TryComplete();
            try { cts.Cancel(); cts.Dispose(); } catch { }
            try { relayUdp?.Dispose(); } catch { }
            try { controlTcp?.Dispose(); } catch { }
        }
    }
}

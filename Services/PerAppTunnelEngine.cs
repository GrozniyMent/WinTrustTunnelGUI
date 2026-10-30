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
    private const ulong WINDIVERT_FLAG_SNIFF = 1;
    private const ulong WINDIVERT_FLAG_RECV_ONLY = 4;

    private const int WINDIVERT_PARAM_QUEUE_LENGTH = 0;
    private const int WINDIVERT_PARAM_QUEUE_SIZE = 2;

    private static readonly ReadOnlyMemory<byte> Socks5AuthHello = new byte[] { 0x05, 0x01, 0x00 };

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct WinDivertAddress
    {
        public long Timestamp;
        public uint LayerEventFlags;
        public ulong Reserved2;
        public uint EndpointId;
        public uint ParentEndpointId;
        public uint ProcessId;
        public fixed uint LocalAddr[4];
        public fixed uint RemoteAddr[4];
        public ushort LocalPort;
        public ushort RemotePort;
        public byte Protocol;

        public bool Outbound
        {
            get => ((LayerEventFlags >> 16) & 0x02) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00020000u) : (LayerEventFlags & ~0x00020000u);
        }
        public bool Impostor
        {
            get => ((LayerEventFlags >> 16) & 0x08) != 0;
            set => LayerEventFlags = value ? (LayerEventFlags | 0x00080000u) : (LayerEventFlags & ~0x00080000u);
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
    private static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern unsafe bool WinDivertHelperCalcChecksums(byte* pPacket, uint packetLen, WinDivertAddress* pAddr, ulong flags);

    private readonly HashSet<string> targetExes;
    private readonly IPEndPoint socksEndpoint;
    private readonly string vpnServerIp;
    private readonly Action<string> log;
    private readonly int currentPid = Environment.ProcessId;

    private readonly ConcurrentDictionary<ushort, (uint DstIp, ushort DstPort, uint LocalIp)> natTable = new();
    private readonly ConcurrentDictionary<uint, (bool IsMatch, long ExpireTick)> pidCache = new();

    private IntPtr hSocket = IntPtr.Zero;
    private IntPtr hNet = IntPtr.Zero;
    private TcpListener? proxyListener;
    private ushort proxyPort;
    private volatile bool running;

    public long TotalRx;
    public long TotalTx;

    public PerAppTunnelEngine(IEnumerable<string> apps, IPEndPoint socksEp, string serverIp, Action<string> logger)
    {
        targetExes = new HashSet<string>(
            apps.Select(a => Path.GetFileNameWithoutExtension(a.Trim())),
            StringComparer.OrdinalIgnoreCase);
        socksEndpoint = socksEp;
        vpnServerIp = serverIp;
        log = logger;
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

        hSocket = WinDivertOpen("tcp and outbound and !loopback", WINDIVERT_LAYER_SOCKET, 1000, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        if (hSocket == IntPtr.Zero || hSocket == new IntPtr(-1))
        {
            log($"[!] WinDivert SOCKET error: {Marshal.GetLastWin32Error()}");
            return;
        }

        string netFilter = $"ip and tcp and ((outbound and !loopback and ip.DstAddr != {vpnServerIp}) or (outbound and tcp.SrcPort == {proxyPort}))";
        hNet = WinDivertOpen(netFilter, WINDIVERT_LAYER_NETWORK, 1000, 0);
        if (hNet == IntPtr.Zero || hNet == new IntPtr(-1))
        {
            log($"[!] WinDivert NETWORK error: {Marshal.GetLastWin32Error()}");
            WinDivertClose(hSocket);
            return;
        }

        WinDivertSetParam(hNet, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
        WinDivertSetParam(hNet, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);

        running = true;
        _ = AcceptProxyLoopAsync();
        new Thread(SocketTrackerLoop) { IsBackground = true, Name = "WD_SocketTracker", Priority = ThreadPriority.AboveNormal }.Start();
        new Thread(NetworkRedirectLoop) { IsBackground = true, Name = "WD_NetRedirect", Priority = ThreadPriority.Highest }.Start();

        log($"[*] Per-App мост запущен (:{proxyPort} -> {socksEndpoint})");
    }

    private bool IsTargetProcess(uint pid)
    {
        if (pid <= 4 || pid == currentPid) return false;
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
            if (!WinDivertRecv(hSocket, null, 0, null, &addr)) continue;
            if (addr.LocalPort > 0 && addr.RemotePort > 0 && IsTargetProcess(addr.ProcessId))
            {
                ushort srcPortHost = addr.LocalPort;
                ushort dstPortNet = (ushort)((addr.RemotePort >> 8) | (addr.RemotePort << 8));
                natTable[srcPortHost] = (addr.RemoteAddr[0], dstPortNet, addr.LocalAddr[0]);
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
            ushort proxyPortNet = (ushort)((proxyPort >> 8) | (proxyPort << 8));

            while (running)
            {
                if (!WinDivertRecv(hNet, pBuf, (uint)buffer.Length, &recvLen, &addr)) continue;

                int ipHdrLen = (pBuf[0] & 0x0F) * 4;
                if (recvLen < ipHdrLen + 20)
                {
                    WinDivertSend(hNet, pBuf, recvLen, null, &addr);
                    continue;
                }

                uint* pSrcIp = (uint*)(pBuf + 12);
                uint* pDstIp = (uint*)(pBuf + 16);
                ushort* pSrcPort = (ushort*)(pBuf + ipHdrLen);
                ushort* pDstPort = (ushort*)(pBuf + ipHdrLen + 2);
                ushort srcPortHost = (ushort)((*pSrcPort >> 8) | (*pSrcPort << 8));

                if (*pSrcPort == proxyPortNet)
                {
                    ushort clientPortHost = (ushort)((*pDstPort >> 8) | (*pDstPort << 8));
                    if (natTable.TryGetValue(clientPortHost, out var nat))
                    {
                        *pSrcIp = nat.DstIp;
                        *pDstIp = nat.LocalIp;
                        *pSrcPort = nat.DstPort;
                        addr.Outbound = false;
                        addr.Impostor = true;
                        WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                    }
                }
                else if (natTable.TryGetValue(srcPortHost, out _))
                {
                    natTable[srcPortHost] = (*pDstIp, *pDstPort, *pSrcIp);
                    uint origSrcIp = *pSrcIp;
                    *pSrcIp = *pDstIp;
                    *pDstIp = origSrcIp;
                    *pDstPort = proxyPortNet;
                    addr.Outbound = false;
                    addr.Impostor = true;
                    WinDivertHelperCalcChecksums(pBuf, recvLen, &addr, 0);
                }

                WinDivertSend(hNet, pBuf, recvLen, null, &addr);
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
        using (appClient)
        {
            appClient.NoDelay = true;
            if (appClient.Client.RemoteEndPoint is not IPEndPoint clientEp) return;
            clientPort = (ushort)clientEp.Port;

            if (!natTable.TryGetValue(clientPort, out var nat)) return;

            ushort targetPort = (ushort)((nat.DstPort >> 8) | (nat.DstPort << 8));

            using var socksClient = new TcpClient { NoDelay = true };
            try
            {
                await socksClient.ConnectAsync(socksEndpoint);
                var sStream = socksClient.GetStream();
                var aStream = appClient.GetStream();

                await sStream.WriteAsync(Socks5AuthHello);

                byte[] scratch = ArrayPool<byte>.Shared.Rent(16);
                try
                {
                    if (await sStream.ReadAsync(scratch.AsMemory(0, 2)) != 2 || scratch[1] != 0x00)
                        return;

                    scratch[0] = 0x05;
                    scratch[1] = 0x01;
                    scratch[2] = 0x00;
                    scratch[3] = 0x01;
                    BitConverter.TryWriteBytes(scratch.AsSpan(4, 4), nat.DstIp);
                    scratch[8] = (byte)(targetPort >> 8);
                    scratch[9] = (byte)(targetPort & 0xFF);

                    await sStream.WriteAsync(scratch.AsMemory(0, 10));

                    if (await sStream.ReadAsync(scratch.AsMemory(0, 10)) < 10 || scratch[1] != 0x00)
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
        if (hSocket != IntPtr.Zero && hSocket != new IntPtr(-1)) WinDivertClose(hSocket);
        if (hNet != IntPtr.Zero && hNet != new IntPtr(-1)) WinDivertClose(hNet);
        hSocket = IntPtr.Zero;
        hNet = IntPtr.Zero;
        natTable.Clear();
        pidCache.Clear();
    }
}
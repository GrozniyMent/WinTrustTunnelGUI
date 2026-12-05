using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using TrustTunnelGui.Models;

namespace TrustTunnelGui.Services;

public static class Win32Interop
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS lpIoCounters);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string lpPathName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll")]
    private static extern bool SetInformationJobObject(IntPtr hJob, int JobObjectInfoClass, IntPtr lpJobObjectInfo, int cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern unsafe bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, char* lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(IntPtr handlerRoutine, bool add);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, ref PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

    [DllImport("dnsapi.dll")]
    private static extern uint DnsFlushResolverCache();

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public UIntPtr UniqueProcessId;
        public UIntPtr InheritedFromUniqueProcessId;
    }

    private sealed class TableBuffer
    {
        public readonly object Sync = new();
        public IntPtr Ptr = Marshal.AllocHGlobal(65536);
        public int Size = 65536;
    }

    private const uint CTRL_C_EVENT = 0;
    private const uint CTRL_BREAK_EVENT = 1;
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_CONNECTIONS = 4;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;

    private static readonly object ConsoleCtrlLock = new();
    private static readonly TableBuffer Tcp4Table = new();
    private static readonly TableBuffer Udp4Table = new();
    private static readonly TableBuffer Tcp6Table = new();
    private static readonly TableBuffer Udp6Table = new();

    private static readonly IntPtr JobHandle;

    static Win32Interop()
    {
        JobHandle = CreateJobObject(IntPtr.Zero, null);
        var info = new JOBOBJECT_BASIC_LIMIT_INFORMATION { LimitFlags = 0x2000 }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        var extendedInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION { BasicLimitInformation = info };

        int length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(length);
        Marshal.StructureToPtr(extendedInfo, ptr, false);
        SetInformationJobObject(JobHandle, 9, ptr, length);
        Marshal.FreeHGlobal(ptr);
    }

    public static unsafe string? TryGetProcessNameFast(uint pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return null;

        try
        {
            char* buffer = stackalloc char[512];
            uint size = 512;
            if (!QueryFullProcessImageNameW(hProc, 0, buffer, ref size) || size == 0)
                return null;

            ReadOnlySpan<char> fullPath = new(buffer, (int)size);
            int lastSlash = fullPath.LastIndexOfAny('\\', '/');
            ReadOnlySpan<char> fileName = lastSlash >= 0 ? fullPath[(lastSlash + 1)..] : fullPath;

            if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                fileName = fileName[..^4];

            return fileName.ToString();
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static void TrackProcess(Process process)
    {
        if (JobHandle != IntPtr.Zero)
            AssignProcessToJobObject(JobHandle, process.Handle);
    }

    public static bool TryStopProcessGracefully(Process proc, int timeoutMs = 3000)
    {
        try
        {
            if (proc.HasExited) return true;

            lock (ConsoleCtrlLock)
            {
                if (proc.HasExited) return true;

                // Защита текущего GUI-процесса от собственного CTRL_C/CTRL_BREAK
                SetConsoleCtrlHandler(IntPtr.Zero, true);
                try
                {
                    FreeConsole();
                    if (AttachConsole((uint)proc.Id))
                    {
                        SetConsoleCtrlHandler(IntPtr.Zero, true);
                        if (!GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0))
                            GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
                        Thread.Sleep(50);
                    }
                }
                finally
                {
                    try { FreeConsole(); } catch { }
                    try { SetConsoleCtrlHandler(IntPtr.Zero, false); } catch { }
                }
            }

            return proc.WaitForExit(timeoutMs) || proc.HasExited;
        }
        catch
        {
            return false;
        }
    }

    public static void FlushDnsCache()
    {
        try { DnsFlushResolverCache(); } catch { }
    }

    public static bool TryGetParentProcessId(uint pid, out uint parentPid)
    {
        parentPid = 0;
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return false;

        try
        {
            PROCESS_BASIC_INFORMATION pbi = default;
            int status = NtQueryInformationProcess(hProc, 0, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _);
            if (status != 0) return false;

            ulong rawParent = pbi.InheritedFromUniqueProcessId;
            if (rawParent == 0 || rawParent > uint.MaxValue) return false;

            parentPid = (uint)rawParent;
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static bool TryQueryTable(TableBuffer buf, bool isTcp, int af, int tableClass)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            int size = buf.Size;
            uint res = isTcp
                ? GetExtendedTcpTable(buf.Ptr, ref size, false, af, tableClass, 0)
                : GetExtendedUdpTable(buf.Ptr, ref size, false, af, tableClass, 0);

            if (res == ERROR_INSUFFICIENT_BUFFER)
            {
                int newSize = Math.Max(size + 4096, buf.Size * 2);
                Marshal.FreeHGlobal(buf.Ptr);
                buf.Ptr = Marshal.AllocHGlobal(newSize);
                buf.Size = newSize;
                continue;
            }

            return res == 0;
        }

        return false;
    }

    public static unsafe bool TryGetTcpConnectionOwnerPid(
        uint localAddrNet,
        ushort localPortNet,
        uint remoteAddrNet,
        ushort remotePortNet,
        out uint pid)
    {
        pid = 0;

        lock (Tcp4Table.Sync)
        {
            if (!TryQueryTable(Tcp4Table, isTcp: true, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS))
                return false;

            byte* pBase = (byte*)Tcp4Table.Ptr;
            uint count = *(uint*)pBase;
            uint fallbackPid = 0;

            // MIB_TCPTABLE_OWNER_PID: DWORD dwNumEntries + MIB_TCPROW_OWNER_PID[count] (24 байта на запись)
            for (uint i = 0; i < count; i++)
            {
                byte* row = pBase + 4 + (i * 24);
                uint rowLocalAddr = *(uint*)(row + 4);
                ushort rowLocalPort = (ushort)(*(uint*)(row + 8));
                uint rowRemoteAddr = *(uint*)(row + 12);
                ushort rowRemotePort = (ushort)(*(uint*)(row + 16));
                uint rowPid = *(uint*)(row + 20);

                if (rowPid == 0 || rowLocalPort != localPortNet)
                    continue;

                if (rowLocalAddr == localAddrNet &&
                    rowRemoteAddr == remoteAddrNet &&
                    rowRemotePort == remotePortNet)
                {
                    pid = rowPid;
                    return true;
                }

                if (fallbackPid == 0 && (rowLocalAddr == localAddrNet || rowLocalAddr == 0))
                    fallbackPid = rowPid;
            }

            if (fallbackPid != 0)
            {
                pid = fallbackPid;
                return true;
            }
        }

        return false;
    }

    public static unsafe bool TryGetUdpEndpointOwnerPid(uint localAddrNet, ushort localPortNet, out uint pid)
    {
        pid = 0;

        lock (Udp4Table.Sync)
        {
            if (!TryQueryTable(Udp4Table, isTcp: false, AF_INET, UDP_TABLE_OWNER_PID))
                return false;

            byte* pBase = (byte*)Udp4Table.Ptr;
            uint count = *(uint*)pBase;
            uint fallbackPid = 0;

            // MIB_UDPTABLE_OWNER_PID: DWORD dwNumEntries + MIB_UDPROW_OWNER_PID[count] (12 байт на запись)
            for (uint i = 0; i < count; i++)
            {
                byte* row = pBase + 4 + (i * 12);
                uint rowLocalAddr = *(uint*)row;
                ushort rowLocalPort = (ushort)(*(uint*)(row + 4));
                uint rowPid = *(uint*)(row + 8);

                if (rowPid == 0 || rowLocalPort != localPortNet)
                    continue;

                if (rowLocalAddr == localAddrNet)
                {
                    pid = rowPid;
                    return true;
                }

                if (fallbackPid == 0 && rowLocalAddr == 0)
                    fallbackPid = rowPid;
            }

            if (fallbackPid != 0)
            {
                pid = fallbackPid;
                return true;
            }
        }

        return false;
    }

    public static unsafe bool TryGetTcp6ConnectionOwnerPid(
        ReadOnlySpan<byte> localAddr16,
        ushort localPortNet,
        ReadOnlySpan<byte> remoteAddr16,
        ushort remotePortNet,
        out uint pid)
    {
        pid = 0;

        lock (Tcp6Table.Sync)
        {
            if (!TryQueryTable(Tcp6Table, isTcp: true, AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS))
                return false;

            byte* pBase = (byte*)Tcp6Table.Ptr;
            uint count = *(uint*)pBase;
            uint fallbackPid = 0;

            // MIB_TCP6ROW_OWNER_PID: 56 байт на запись
            for (uint i = 0; i < count; i++)
            {
                byte* row = pBase + 4 + (i * 56);
                ushort rowLocalPort = (ushort)(*(uint*)(row + 20));
                if (rowLocalPort != localPortNet)
                    continue;

                uint rowPid = *(uint*)(row + 52);
                if (rowPid == 0)
                    continue;

                ReadOnlySpan<byte> rowLocal = new(row, 16);
                ReadOnlySpan<byte> rowRemote = new(row + 24, 16);
                ushort rowRemotePort = (ushort)(*(uint*)(row + 44));

                if (rowLocal.SequenceEqual(localAddr16) &&
                    rowRemote.SequenceEqual(remoteAddr16) &&
                    rowRemotePort == remotePortNet)
                {
                    pid = rowPid;
                    return true;
                }

                if (fallbackPid == 0 && (rowLocal.SequenceEqual(localAddr16) || rowLocal.IndexOfAnyExcept((byte)0) < 0))
                    fallbackPid = rowPid;
            }

            if (fallbackPid != 0)
            {
                pid = fallbackPid;
                return true;
            }
        }

        return false;
    }

    public static unsafe bool TryGetUdp6EndpointOwnerPid(
        ReadOnlySpan<byte> localAddr16,
        ushort localPortNet,
        out uint pid)
    {
        pid = 0;

        lock (Udp6Table.Sync)
        {
            if (!TryQueryTable(Udp6Table, isTcp: false, AF_INET6, UDP_TABLE_OWNER_PID))
                return false;

            byte* pBase = (byte*)Udp6Table.Ptr;
            uint count = *(uint*)pBase;
            uint fallbackPid = 0;

            // MIB_UDP6ROW_OWNER_PID: 28 байт на запись
            for (uint i = 0; i < count; i++)
            {
                byte* row = pBase + 4 + (i * 28);
                ushort rowLocalPort = (ushort)(*(uint*)(row + 20));
                if (rowLocalPort != localPortNet)
                    continue;

                uint rowPid = *(uint*)(row + 24);
                if (rowPid == 0)
                    continue;

                ReadOnlySpan<byte> rowLocal = new(row, 16);
                if (rowLocal.SequenceEqual(localAddr16))
                {
                    pid = rowPid;
                    return true;
                }

                if (fallbackPid == 0 && rowLocal.IndexOfAnyExcept((byte)0) < 0)
                    fallbackPid = rowPid;
            }

            if (fallbackPid != 0)
            {
                pid = fallbackPid;
                return true;
            }
        }

        return false;
    }

    public static void AddTempInboundFirewallRule(string ruleName, ushort port)
    {
        RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");
        RunNetsh($"advfirewall firewall add rule name=\"{ruleName}\" dir=in action=allow protocol=TCP localport={port} profile=any");
    }

    public static void RemoveTempFirewallRule(string ruleName)
        => RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");

    private static void RunNetsh(string args)
    {
        try
        {
            var psi = new ProcessStartInfo("netsh", args)
            {
                CreateNoWindow = true,
                UseShellExecute = false
            };
            using var proc = Process.Start(psi);
            proc?.WaitForExit(2000);
        }
        catch { }
    }

    public static void ExtractEmbeddedBinaries(Action<string>? logger = null)
    {
        string binFolder = Path.Combine(AppSettings.AppDataDir, "bin");
        Directory.CreateDirectory(binFolder);

        var assembly = Assembly.GetExecutingAssembly();
        string[] manifestNames = assembly.GetManifestResourceNames();
        string[] files = ["trusttunnel_client.exe", "wintun.dll", "WinDivert.dll", "WinDivert64.sys"];

        foreach (string file in files)
        {
            string destPath = Path.Combine(binFolder, file);
            string? resName = Array.Find(manifestNames, n => n.EndsWith(file, StringComparison.OrdinalIgnoreCase));
            if (resName == null) continue;

            using var stream = assembly.GetManifestResourceStream(resName);
            if (stream == null) continue;

            var fi = new FileInfo(destPath);
            if (!fi.Exists || fi.Length != stream.Length)
            {
                try
                {
                    using var fs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
                    stream.CopyTo(fs);
                }
                catch (Exception ex)
                {
                    logger?.Invoke($"[!] Ошибка распаковки {file}: {ex.Message}");
                }
            }
        }
        SetDllDirectory(binFolder);
    }

    public static bool ToggleAutoStartTask(bool enable, out string? error)
    {
        error = null;
        string taskName = "TrustTunnelClientAutoStart";
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath)) return false;

        try
        {
            string args = enable
                ? $"/create /tn \"{taskName}\" /tr \"\\\"{exePath}\\\" -hidden\" /sc onlogon /rl highest /f"
                : $"/delete /tn \"{taskName}\" /f";

            var psi = new ProcessStartInfo("schtasks", args) { CreateNoWindow = true, UseShellExecute = false };
            using var proc = Process.Start(psi);
            proc?.WaitForExit(3000);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool DestroyIcon(IntPtr handle);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    public static System.Drawing.Icon CreateStatusIcon(System.Drawing.Color fillColor)
    {
        int size = Math.Max(32, GetSystemMetrics(11));
        float pad = size * 0.125f;
        float diameter = size - (pad * 2f);

        using var bmp = new System.Drawing.Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = System.Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.HighQuality;
            g.PixelOffsetMode = System.Drawing.Drawing2D.PixelOffsetMode.HighQuality;
            g.CompositingQuality = System.Drawing.Drawing2D.CompositingQuality.HighQuality;
            g.Clear(System.Drawing.Color.Transparent);

            using var brush = new System.Drawing.SolidBrush(fillColor);
            g.FillEllipse(brush, pad, pad, diameter, diameter);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var tempIcon = System.Drawing.Icon.FromHandle(hIcon);
            return (System.Drawing.Icon)tempIcon.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct OPENFILENAME
    {
        public int lStructSize;
        public IntPtr hwndOwner;
        public IntPtr hInstance;
        public string lpstrFilter;
        public string? lpstrCustomFilter;
        public int nMaxCustFilter;
        public int nFilterIndex;
        public IntPtr lpstrFile;
        public int nMaxFile;
        public string? lpstrFileTitle;
        public int nMaxFileTitle;
        public string? lpstrInitialDir;
        public string? lpstrTitle;
        public int Flags;
        public short nFileOffset;
        public short nFileExtension;
        public string? lpstrDefExt;
        public IntPtr lCustData;
        public IntPtr lpfnHook;
        public string? lpTemplateName;
        public IntPtr pvReserved;
        public int dwReserved;
        public int flagsEx;
    }

    [DllImport("comdlg32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetOpenFileName(ref OPENFILENAME lpofn);

    public static string? PickFileWin32(string title, string filter = "Все файлы (*.*)\0*.*\0")
    {
        const int MAX_PATH = 1024;
        IntPtr fileBuffer = Marshal.AllocHGlobal(MAX_PATH * 2);
        Marshal.WriteInt16(fileBuffer, 0, 0);

        try
        {
            IntPtr hwnd = IntPtr.Zero;
            if (Application.Current?.Windows.FirstOrDefault()?.Handler?.PlatformView is Microsoft.UI.Xaml.Window win)
            {
                hwnd = WinRT.Interop.WindowNative.GetWindowHandle(win);
            }

            var ofn = new OPENFILENAME
            {
                lStructSize = Marshal.SizeOf<OPENFILENAME>(),
                hwndOwner = hwnd,
                lpstrFilter = filter,
                lpstrFile = fileBuffer,
                nMaxFile = MAX_PATH,
                lpstrTitle = title,
                Flags = 0x00080000 | 0x00001000 | 0x00000800 | 0x00000008
            };

            if (GetOpenFileName(ref ofn))
            {
                return Marshal.PtrToStringUni(fileBuffer);
            }
            return null;
        }
        finally
        {
            Marshal.FreeHGlobal(fileBuffer);
        }
    }
}
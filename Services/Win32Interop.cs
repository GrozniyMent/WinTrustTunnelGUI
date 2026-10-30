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
using System.Diagnostics;
using System.Runtime.InteropServices;

internal static class Program
{
    private const uint MB_ICONERROR = 0x00000010;

    [DllImport("user32.dll", EntryPoint = "MessageBoxW", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    [STAThread]
    private static int Main(string[] args)
    {
        string targetExe = Path.Combine(AppContext.BaseDirectory, "app", "TrustTunnelGui.exe");
        if (!File.Exists(targetExe))
        {
            MessageBoxW(
                IntPtr.Zero,
                $"Application executable not found:\n{targetExe}",
                "TrustTunnel",
                MB_ICONERROR);
            return 1;
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = targetExe,
                WorkingDirectory = Path.GetDirectoryName(targetExe)!,
                UseShellExecute = false
            };

            foreach (string arg in args)
                psi.ArgumentList.Add(arg);

            using var proc = Process.Start(psi);
            if (proc == null)
            {
                MessageBoxW(
                    IntPtr.Zero,
                    "Failed to start TrustTunnelGui.exe.",
                    "TrustTunnel",
                    MB_ICONERROR);
                return 1;
            }

            return 0;
        }
        catch (Exception ex)
        {
            MessageBoxW(
                IntPtr.Zero,
                $"Failed to start TrustTunnel:\n{ex.Message}",
                "TrustTunnel",
                MB_ICONERROR);
            return 1;
        }
    }
}


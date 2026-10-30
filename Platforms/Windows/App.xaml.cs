using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;

namespace TrustTunnelGui.WinUI;

public partial class App : Microsoft.Maui.MauiWinUIApplication
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr hWnd, string text, string caption, uint type);

    public App()
    {
        this.UnhandledException += (_, e) =>
        {
            e.Handled = true;
            ShowCrashDialog("WinUI Unhandled Exception", e.Exception);
        };

        this.InitializeComponent();
    }

    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();

    [STAThread]
    static void Main(string[] args)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex)
                ShowCrashDialog("Fatal Domain Exception", ex);
        };

        try
        {
            WinRT.ComWrappersSupport.InitializeComWrappers();

            // Явное указание пространства имен решает ошибку CS0120
            Microsoft.UI.Xaml.Application.Start(p =>
            {
                var context = new Microsoft.UI.Dispatching.DispatcherQueueSynchronizationContext(
                    Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread());
                SynchronizationContext.SetSynchronizationContext(context);
                new App();
            });
        }
        catch (Exception ex)
        {
            ShowCrashDialog("Startup Crash", ex);
        }
    }

    public static void ShowCrashDialog(string title, Exception ex)
    {
        string logPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "crash.log");
        string fullText = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {title}\n{ex}";
        try { File.WriteAllText(logPath, fullText); } catch { }
        MessageBox(IntPtr.Zero, $"{ex.Message}\n\nПодробности:\n{logPath}\n\n{ex.StackTrace}", $"TrustTunnel — {title}", 0x10);
    }
}
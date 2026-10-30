using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;

namespace TrustTunnelGui;

public partial class App : Application
{
    private readonly IServiceProvider services;
    private AppWindow? currentAppWindow;
    private Microsoft.UI.Xaml.Window? currentNativeWindow;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

    public App(IServiceProvider serviceProvider)
    {
        InitializeComponent();
        services = serviceProvider;

        string savedTheme = Preferences.Default.Get("AppTheme", "Dark");
        UserAppTheme = savedTheme == "Light" ? AppTheme.Light : AppTheme.Dark;
    }

    public void SetTheme(bool isDark)
    {
        UserAppTheme = isDark ? AppTheme.Dark : AppTheme.Light;
        Preferences.Default.Set("AppTheme", isDark ? "Dark" : "Light");
        ApplyWindowTheme();
    }

    private void ApplyWindowTheme()
    {
        if (currentAppWindow == null || currentNativeWindow == null)
            return;

        bool isDark = UserAppTheme == AppTheme.Dark;

        var bg = isDark
            ? ColorHelper.FromArgb(255, 18, 18, 21)     // #121215
            : ColorHelper.FromArgb(255, 255, 255, 255); // #FFFFFF
        var fg = isDark
            ? ColorHelper.FromArgb(255, 250, 250, 250)  // #FAFAFA
            : ColorHelper.FromArgb(255, 9, 9, 11);      // #09090B
        var muted = ColorHelper.FromArgb(255, 113, 113, 122); // #71717A

        currentNativeWindow.ExtendsContentIntoTitleBar = true;

        if (currentNativeWindow.Content is Microsoft.UI.Xaml.FrameworkElement rootElement)
        {
            rootElement.RequestedTheme = isDark
                ? Microsoft.UI.Xaml.ElementTheme.Dark
                : Microsoft.UI.Xaml.ElementTheme.Light;

            var bgBrush = new Microsoft.UI.Xaml.Media.SolidColorBrush(bg);
            var fgBrush = new Microsoft.UI.Xaml.Media.SolidColorBrush(fg);
            var mutedBrush = new Microsoft.UI.Xaml.Media.SolidColorBrush(muted);

            rootElement.Resources["WindowCaptionBackground"] = bgBrush;
            rootElement.Resources["WindowCaptionBackgroundDisabled"] = bgBrush;
            rootElement.Resources["WindowCaptionForeground"] = fgBrush;
            rootElement.Resources["WindowCaptionForegroundDisabled"] = mutedBrush;
        }

        if (AppWindowTitleBar.IsCustomizationSupported())
        {
            var tb = currentAppWindow.TitleBar;
            tb.ExtendsContentIntoTitleBar = true;

            var hoverBg = isDark
                ? ColorHelper.FromArgb(255, 26, 26, 31)
                : ColorHelper.FromArgb(255, 236, 236, 239);
            var pressBg = isDark
                ? ColorHelper.FromArgb(255, 38, 38, 44)
                : ColorHelper.FromArgb(255, 228, 228, 231);

            tb.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
            tb.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;
            tb.ButtonForegroundColor = fg;
            tb.ButtonInactiveForegroundColor = muted;
            tb.ButtonHoverBackgroundColor = hoverBg;
            tb.ButtonHoverForegroundColor = fg;
            tb.ButtonPressedBackgroundColor = pressBg;
            tb.ButtonPressedForegroundColor = fg;
        }

        try
        {
            IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(currentNativeWindow);
            int useDark = isDark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int));
        }
        catch { }
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var mainPage = services.GetRequiredService<MainPage>();

        var window = new Window(mainPage)
        {
            Title = "TrustTunnel",
            Width = 480,
            Height = 740,
            MinimumWidth = 440,
            MinimumHeight = 660
        };

        window.Created += async (_, _) =>
        {
            if (window.Handler?.PlatformView is not Microsoft.UI.Xaml.Window nativeWin)
                return;

            currentNativeWindow = nativeWin;
            currentAppWindow = nativeWin.AppWindow;

            if (nativeWin.Content is Microsoft.UI.Xaml.FrameworkElement rootElement)
            {
                rootElement.UseLayoutRounding = true;
            }

            var displayArea = DisplayArea.GetFromWindowId(currentAppWindow.Id, DisplayAreaFallback.Primary);
            if (displayArea != null)
            {
                int x = (displayArea.WorkArea.Width - currentAppWindow.Size.Width) / 2;
                int y = (displayArea.WorkArea.Height - currentAppWindow.Size.Height) / 2;
                currentAppWindow.Move(new Windows.Graphics.PointInt32(x, y));
            }

            ApplyWindowTheme();

            currentAppWindow.Closing += (_, e) =>
            {
                e.Cancel = true;
                mainPage.ViewModel.ExportSettings().Save();
                currentAppWindow.Hide();
            };

            if (Environment.GetCommandLineArgs().Contains("-hidden", StringComparer.OrdinalIgnoreCase))
            {
                currentAppWindow.Hide();
                await Task.Delay(400);
                if (!mainPage.ViewModel.IsConnected)
                {
                    await mainPage.ViewModel.ToggleConnectionAsync();
                }
            }
        };

        return window;
    }
}
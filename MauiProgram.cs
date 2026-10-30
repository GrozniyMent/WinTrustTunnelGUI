using System.Runtime.InteropServices;
using H.NotifyIcon;

namespace TrustTunnelGui;

public static class MauiProgram
{
    private static Mutex? singleInstanceMutex;

    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    public static MauiApp CreateMauiApp()
    {
        try { SetProcessDpiAwarenessContext(new IntPtr(-4)); } catch { }

        singleInstanceMutex = new Mutex(true, "TrustTunnelGui_SingleInstance_Mutex", out bool createdNew);
        if (!createdNew)
        {
            Environment.Exit(0);
        }

        var builder = MauiApp.CreateBuilder();
        builder
            .UseMauiApp<App>()
            .UseNotifyIcon();

        builder.Services.AddSingleton<MainViewModel>();
        builder.Services.AddSingleton<MainPage>();

        RemoveWinUiChrome();

        return builder.Build();
    }

    private static void RemoveWinUiChrome()
    {
        var zeroThickness = new Microsoft.UI.Xaml.Thickness(0);
        var cellPadding = new Microsoft.UI.Xaml.Thickness(10, 6, 10, 6);
        var transparent = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent);

        static void StripTextControlResources(Microsoft.UI.Xaml.FrameworkElement view, Microsoft.UI.Xaml.Media.Brush brush)
        {
            try
            {
                var res = view.Resources;
                if (res == null) return;
                res["TextControlBackground"] = brush;
                res["TextControlBackgroundPointerOver"] = brush;
                res["TextControlBackgroundFocused"] = brush;
                res["TextControlBackgroundDisabled"] = brush;
                res["TextControlBorderBrush"] = brush;
                res["TextControlBorderBrushPointerOver"] = brush;
                res["TextControlBorderBrushFocused"] = brush;
                res["TextControlBorderBrushDisabled"] = brush;
            }
            catch { }
        }

        Microsoft.Maui.Handlers.EntryHandler.Mapper.AppendToMapping("Flat", (h, _) =>
        {
            if (h.PlatformView is not { } pv) return;
            StripTextControlResources(pv, transparent);
            pv.UseLayoutRounding = true;
            pv.BorderThickness = zeroThickness;
            pv.Background = transparent;
            pv.FocusVisualPrimaryThickness = zeroThickness;
            pv.FocusVisualSecondaryThickness = zeroThickness;
            pv.Padding = cellPadding;
        });

        Microsoft.Maui.Handlers.EditorHandler.Mapper.AppendToMapping("Flat", (h, _) =>
        {
            if (h.PlatformView is not { } pv) return;
            StripTextControlResources(pv, transparent);
            pv.UseLayoutRounding = true;
            pv.BorderThickness = zeroThickness;
            pv.Background = transparent;
            pv.FocusVisualPrimaryThickness = zeroThickness;
            pv.FocusVisualSecondaryThickness = zeroThickness;
            pv.Padding = cellPadding;
        });

        Microsoft.Maui.Handlers.PickerHandler.Mapper.AppendToMapping("Flat", (h, _) =>
        {
            if (h.PlatformView is not { } pv) return;
            try
            {
                var res = pv.Resources;
                if (res != null)
                {
                    res["ComboBoxBackground"] = transparent;
                    res["ComboBoxBackgroundPointerOver"] = transparent;
                    res["ComboBoxBackgroundPressed"] = transparent;
                    res["ComboBoxBackgroundDisabled"] = transparent;
                    res["ComboBoxBorderBrush"] = transparent;
                    res["ComboBoxBorderBrushPointerOver"] = transparent;
                    res["ComboBoxBorderBrushPressed"] = transparent;
                    res["ComboBoxBorderBrushDisabled"] = transparent;
                }
            }
            catch { }

            pv.UseLayoutRounding = true;
            pv.BorderThickness = zeroThickness;
            pv.Background = transparent;
            pv.FocusVisualPrimaryThickness = zeroThickness;
            pv.FocusVisualSecondaryThickness = zeroThickness;
            pv.HorizontalAlignment = Microsoft.UI.Xaml.HorizontalAlignment.Stretch;
            pv.Padding = new Microsoft.UI.Xaml.Thickness(10, 0, 10, 0);
        });
    }
}
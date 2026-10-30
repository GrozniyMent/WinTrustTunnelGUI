using System.Collections.Specialized;
using System.ComponentModel;
using System.Runtime.InteropServices;
using CommunityToolkit.Mvvm.Input;
using TrustTunnelGui.Services;

namespace TrustTunnelGui;

public partial class MainPage : ContentPage
{
    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    private const int SW_RESTORE = 9;

    private System.Drawing.Icon? iconIdle;
    private System.Drawing.Icon? iconActive;

    public MainViewModel ViewModel { get; }

    public MainPage(MainViewModel vm)
    {
        InitializeComponent();
        BindingContext = ViewModel = vm;

        Loaded += OnPageLoaded;
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        ViewModel.Profiles.CollectionChanged += OnPresetsOrProfilesCollectionChanged;
        ViewModel.RoutingPresets.CollectionChanged += OnPresetsOrProfilesCollectionChanged;
        Loc.Instance.PropertyChanged += (_, _) => MainThread.BeginInvokeOnMainThread(RebuildTraySubMenus);
    }

    private void OnPageLoaded(object? sender, EventArgs e)
    {
        try
        {
            iconIdle ??= Win32Interop.CreateStatusIcon(System.Drawing.Color.FromArgb(100, 116, 139));
            iconActive ??= Win32Interop.CreateStatusIcon(System.Drawing.Color.FromArgb(16, 185, 129));
            TrayIcon.Icon = ViewModel.IsConnected ? iconActive : iconIdle;
            RebuildTraySubMenus();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Tray icon init error: {ex}");
        }
    }

    private void OnPresetsOrProfilesCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        MainThread.BeginInvokeOnMainThread(RebuildTraySubMenus);
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.IsConnected))
        {
            MainThread.BeginInvokeOnMainThread(() =>
            {
                try
                {
                    if (iconActive != null && iconIdle != null)
                        TrayIcon.Icon = ViewModel.IsConnected ? iconActive : iconIdle;
                }
                catch { }
            });
        }
        else if (e.PropertyName is nameof(MainViewModel.SelectedProfile)
                                or nameof(MainViewModel.SelectedRoutingPreset))
        {
            MainThread.BeginInvokeOnMainThread(RebuildTraySubMenus);
        }
        else if (e.PropertyName == nameof(MainViewModel.LogText))
        {
            if (!ViewModel.IsSystemTab) return;

            MainThread.BeginInvokeOnMainThread(() =>
            {
                try
                {
                    int len = ViewModel.LogText.Length;
                    if (len > 0)
                        LogEditor.CursorPosition = len;
                }
                catch { }
            });
        }
    }

    private void OnRemoveTargetProcessClicked(object? sender, EventArgs e)
    {
        if (sender is Button { BindingContext: string proc })
        {
            ViewModel.RemoveTargetProcessCommand.Execute(proc);
        }
    }

    private void OnSelectRunningProcessClicked(object? sender, EventArgs e)
    {
        if (sender is Button { BindingContext: string proc })
        {
            ViewModel.SelectRunningProcessCommand.Execute(proc);
        }
    }

    private void RebuildTraySubMenus()
    {
        try
        {
            if (ProfilesTraySubMenu != null)
            {
                ProfilesTraySubMenu.Clear();
                foreach (var profile in ViewModel.Profiles)
                {
                    bool isCurrent = ViewModel.SelectedProfile?.Id == profile.Id;
                    var item = new MenuFlyoutItem
                    {
                        Text = isCurrent ? $"✓ {profile.Name}" : $"    {profile.Name}",
                        Command = new RelayCommand(() => ViewModel.SwitchProfileFromTray(profile))
                    };
                    ProfilesTraySubMenu.Add(item);
                }
            }

            if (PresetsTraySubMenu != null)
            {
                PresetsTraySubMenu.Clear();
                foreach (var preset in ViewModel.RoutingPresets)
                {
                    bool isCurrent = ViewModel.SelectedRoutingPreset?.Id == preset.Id;
                    var item = new MenuFlyoutItem
                    {
                        Text = isCurrent ? $"✓ {preset.Name}" : $"    {preset.Name}",
                        Command = new RelayCommand(() => ViewModel.SwitchRoutingPresetFromTray(preset))
                    };
                    PresetsTraySubMenu.Add(item);
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Tray menu rebuild error: {ex}");
        }
    }

    [RelayCommand]
    private void RestoreWindow()
    {
        if (Window?.Handler?.PlatformView is Microsoft.UI.Xaml.Window win)
        {
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(win);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
            win.AppWindow.Show();
            win.Activate();
        }
    }

    [RelayCommand]
    private void ExitApp()
    {
        ViewModel.Shutdown();

        try { TrayIcon.Dispose(); } catch { }
        iconIdle?.Dispose();
        iconActive?.Dispose();

        Environment.Exit(0);
    }
}
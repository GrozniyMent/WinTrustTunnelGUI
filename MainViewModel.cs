using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TrustTunnelGui.Models;
using TrustTunnelGui.Services;

namespace TrustTunnelGui;

public partial class MainViewModel : ObservableObject
{
    private static readonly Color ColorOnline = Color.FromArgb("#10B981");
    private static readonly Color ColorOffline = Color.FromArgb("#71717A");

    private static readonly HashSet<string> SystemNoiseProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "conhost", "runtimebroker", "backgroundtaskhost", "dllhost",
        "sihost", "taskhostw", "explorer", "searchhost", "startmenuexperiencehost",
        "textinputhost", "ctfmon", "dwm", "csrss", "lsass", "services", "smss",
        "fontdrvhost", "wininit", "winlogon", "spoolsv", "applicationframehost",
        "systemsettings", "securityhealthsystray", "trusttunnelgui", "trusttunnel_client"
    };

    private readonly System.Text.StringBuilder logBuffer = new();
    private bool isLogFlushPending;
    private readonly TunnelRunner runner = new();
    private Task? binaryExtractionTask;
    private string customBinaryPath = "";
    private CancellationTokenSource? toastCts;
    private CancellationTokenSource? autoSaveCts;
    private bool isSyncingProcesses;
    private bool isInitializing = true;
    private bool isSwitchingPresetOrProfile;
    private bool isActionBusy;

    // --- Локализация ---
    public Loc L => Loc.Instance;

    [RelayCommand]
    private void SetLanguage(string? lang)
    {
        if (!string.IsNullOrWhiteSpace(lang))
        {
            L.SetLanguage(lang);
        }
    }

    public IReadOnlyList<string> Protocols { get; } = ["HTTP/2", "HTTP/3"];
    public IReadOnlyList<string> Modes { get; } = ["TUN", "Per-App", "SOCKS5"];

    // --- Коллекции Профилей и Пресетов Маршрутизации ---
    public ObservableCollection<ServerProfile> Profiles { get; } = [];
    public ObservableCollection<RoutingPreset> RoutingPresets { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanDeleteProfile))]
    private ServerProfile? selectedProfile;

    [ObservableProperty]
    private string profileNameInput = "";

    public bool CanDeleteProfile => Profiles.Count > 1 && SelectedProfile != null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanDeleteRoutingPreset))]
    private RoutingPreset? selectedRoutingPreset;

    [ObservableProperty]
    private string routingPresetNameInput = "";

    public bool CanDeleteRoutingPreset => RoutingPresets.Count > 1 && SelectedRoutingPreset != null;

    // --- Коллекции для интерактивного селектора Per-App ---
    public ObservableCollection<string> TargetProcessList { get; } = [];
    public ObservableCollection<string> RunningProcesses { get; } = [];

    [ObservableProperty] private string manualProcessInput = "";
    [ObservableProperty] private bool isProcessPickerOpen;
    public bool HasTargetProcesses => TargetProcessList.Count > 0;
    public bool HasNoTargetProcesses => TargetProcessList.Count == 0;

    // --- Тема оформления ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLightTheme))]
    private bool isDarkTheme = Application.Current?.UserAppTheme != AppTheme.Light;

    public bool IsLightTheme => !IsDarkTheme;

    [RelayCommand]
    private void SetTheme(string? mode)
    {
        bool dark = !string.Equals(mode, "Light", StringComparison.OrdinalIgnoreCase);
        IsDarkTheme = dark;
        if (Application.Current is App app)
        {
            app.SetTheme(dark);
        }
    }

    // --- Навигация ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProfileTab))]
    [NotifyPropertyChangedFor(nameof(IsRoutingTab))]
    [NotifyPropertyChangedFor(nameof(IsSystemTab))]
    private int selectedTabIndex;

    public bool IsProfileTab => SelectedTabIndex == 0;
    public bool IsRoutingTab => SelectedTabIndex == 1;
    public bool IsSystemTab => SelectedTabIndex == 2;

    // --- Настройки сервера ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ServerDisplay))]
    [NotifyPropertyChangedFor(nameof(ConnectionSummaryText))]
    private string hostname = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AddressDisplay))]
    private string addresses = "";

    [ObservableProperty] private string username = "";
    [ObservableProperty] private string password = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHttp2))]
    [NotifyPropertyChangedFor(nameof(IsHttp3))]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    [NotifyPropertyChangedFor(nameof(ConnectionSummaryText))]
    private int protocolIndex;

    public bool IsHttp2 => ProtocolIndex == 0;
    public bool IsHttp3 => ProtocolIndex == 1;
    public string ProtocolDisplay => ProtocolIndex == 1 ? "HTTP/3" : "HTTP/2";

    [ObservableProperty] private string clientRandom = "";
    [ObservableProperty] private string certificate = "";
    [ObservableProperty] private string dnsServers = "";
    [ObservableProperty] private bool antiDpi;
    [ObservableProperty] private bool skipVerification;
    [ObservableProperty] private bool isAdvancedTlsVisible;

    // --- Маршрутизация ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTunMode))]
    [NotifyPropertyChangedFor(nameof(IsPerAppMode))]
    [NotifyPropertyChangedFor(nameof(IsSocksEnabled))]
    [NotifyPropertyChangedFor(nameof(IsModeTun))]
    [NotifyPropertyChangedFor(nameof(IsModePerApp))]
    [NotifyPropertyChangedFor(nameof(IsModeSocks))]
    [NotifyPropertyChangedFor(nameof(ActiveModeShort))]
    [NotifyPropertyChangedFor(nameof(ConnectionSummaryText))]
    private int modeIndex;

    public bool IsTunMode => ModeIndex == 0;
    public bool IsPerAppMode => ModeIndex == 1;
    public bool IsSocksEnabled => ModeIndex != 0;
    public bool IsModeTun => ModeIndex == 0;
    public bool IsModePerApp => ModeIndex == 1;
    public bool IsModeSocks => ModeIndex == 2;

    public string ActiveModeShort => ModeIndex switch
    {
        0 => "TUN",
        1 => "Per-App",
        2 => "SOCKS5",
        _ => "TUN"
    };

    [ObservableProperty] private string socksAddress = "127.0.0.1:1080";
    [ObservableProperty] private bool changeSystemDns;
    [ObservableProperty] private bool autoStart;

    [ObservableProperty] private string targetProcesses = "";
    [ObservableProperty] private string includedRoutes = "";
    [ObservableProperty] private string excludedRoutes = "";
    [ObservableProperty] private string allowList = "";

    // --- Состояние подключения ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConnectButtonText))]
    [NotifyPropertyChangedFor(nameof(StatusDotColor))]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private bool isConnected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConnectButtonText))]
    private bool isConnectionBusy;

    public string ConnectButtonText
    {
        get
        {
            if (IsConnectionBusy) return "";
            return IsConnected ? L.BtnDisconnect : L.BtnConnect;
        }
    }

    public Color StatusDotColor => IsConnected ? ColorOnline : ColorOffline;
    public string StatusHeadline => IsConnected ? L.StatusActive : L.StatusDisconnected;
    public string ServerDisplay => string.IsNullOrWhiteSpace(Hostname) ? L.NodeNotSet : Hostname.Trim();
    public string AddressDisplay => string.IsNullOrWhiteSpace(Addresses) ? "—" : Addresses.Trim();
    public string ConnectionSummaryText => $"{ServerDisplay}  ·  {ActiveModeShort}  ·  {ProtocolDisplay}";

    // --- Трафик и логи ---
    [ObservableProperty] private string trafficStatus = "IDLE";
    [ObservableProperty] private string downloadSpeed = "0 B/s";
    [ObservableProperty] private string downloadTotal = "0 B";
    [ObservableProperty] private string uploadSpeed = "0 B/s";
    [ObservableProperty] private string uploadTotal = "0 B";
    [ObservableProperty] private string logText = "";
    [ObservableProperty] private bool isToastVisible;
    [ObservableProperty] private string toastMessage = "";

    public MainViewModel()
    {
        try
        {
            // Фоновая распаковка встроенных бинарников без блокировки запуска окна
            binaryExtractionTask = Task.Run(() => Win32Interop.ExtractEmbeddedBinaries(AppendLog));

            L.PropertyChanged += (_, _) =>
            {
                OnPropertyChanged(nameof(ConnectButtonText));
                OnPropertyChanged(nameof(StatusHeadline));
                OnPropertyChanged(nameof(ServerDisplay));
                OnPropertyChanged(nameof(ConnectionSummaryText));
            };

            runner.OnLog += AppendLog;

            runner.OnStateChanged += state => SafeDispatch(() =>
            {
                IsConnected = state;
                OnPropertyChanged(nameof(ConnectButtonText));
                OnPropertyChanged(nameof(StatusHeadline));
                OnPropertyChanged(nameof(StatusDotColor));

                if (!state)
                {
                    DownloadSpeed = "0 B/s";
                    UploadSpeed = "0 B/s";
                    TrafficStatus = "IDLE";
                    DownloadTotal = "0 B";
                    UploadTotal = "0 B";
                }
            });

            runner.OnTrafficSnapshot += snap => SafeDispatch(() =>
            {
                if (IsConnected != runner.IsRunning)
                {
                    IsConnected = runner.IsRunning;
                    OnPropertyChanged(nameof(ConnectButtonText));
                    OnPropertyChanged(nameof(StatusHeadline));
                    OnPropertyChanged(nameof(StatusDotColor));
                }

                DownloadSpeed = $"{TunnelRunner.FormatBytes(snap.RxSpeed)}/s";
                UploadSpeed = $"{TunnelRunner.FormatBytes(snap.TxSpeed)}/s";
                DownloadTotal = TunnelRunner.FormatBytes(snap.TotalRx);
                UploadTotal = TunnelRunner.FormatBytes(snap.TotalTx);
                TrafficStatus = snap.StatusText;
            });

            LoadFromSettings(AppSettings.Load());
            PropertyChanged += OnAnyViewModelPropertyChanged;
        }
        catch (Exception ex)
        {
            LogText += L.LogInitErr(ex.Message) + Environment.NewLine;
        }
        finally
        {
            isInitializing = false;
        }
    }

    // =========================================================================
    // УПРАВЛЕНИЕ ПРОФИЛЯМИ СЕРВЕРОВ
    // =========================================================================
    partial void OnSelectedProfileChanged(ServerProfile? oldValue, ServerProfile? newValue)
    {
        if (isInitializing || isSwitchingPresetOrProfile) return;

        if (newValue == null)
        {
            if (oldValue != null && Profiles.Contains(oldValue))
            {
                isSwitchingPresetOrProfile = true;
                SelectedProfile = oldValue;
                isSwitchingPresetOrProfile = false;
            }
            return;
        }

        isSwitchingPresetOrProfile = true;
        try
        {
            if (oldValue != null)
                WriteFieldsToProfile(oldValue);

            ApplyProfileToFields(newValue);
            ExportSettings().Save();
        }
        finally
        {
            isSwitchingPresetOrProfile = false;
        }
    }

    private void ApplyProfileToFields(ServerProfile p)
    {
        ProfileNameInput = p.Name;
        Hostname = p.Hostname;
        Addresses = p.Addresses;
        Username = p.Username;
        Password = p.Password;
        ProtocolIndex = Math.Clamp(p.ProtocolIndex, 0, 1);
        AntiDpi = p.AntiDpi;
        SkipVerification = p.SkipVerification;
        ClientRandom = p.ClientRandom;
        Certificate = p.Certificate;
    }

    private void WriteFieldsToProfile(ServerProfile p)
    {
        if (!string.IsNullOrWhiteSpace(ProfileNameInput))
            p.Name = ProfileNameInput.Trim();
        else if (!string.IsNullOrWhiteSpace(Hostname))
            p.Name = Hostname.Trim();

        p.Hostname = Hostname.Trim();
        p.Addresses = Addresses.Trim();
        p.Username = Username.Trim();
        p.Password = Password;
        p.ProtocolIndex = ProtocolIndex;
        p.AntiDpi = AntiDpi;
        p.SkipVerification = SkipVerification;
        p.ClientRandom = ClientRandom.Trim();
        p.Certificate = Certificate.Trim();
    }

    [RelayCommand]
    private void AddProfile()
    {
        if (SelectedProfile != null)
            WriteFieldsToProfile(SelectedProfile);

        var newProf = new ServerProfile
        {
            Name = $"{L.DefaultProfilePrefix} #{Profiles.Count + 1}",
            ProtocolIndex = 1
        };

        isSwitchingPresetOrProfile = true;
        Profiles.Add(newProf);
        SelectedProfile = newProf;
        ApplyProfileToFields(newProf);
        isSwitchingPresetOrProfile = false;

        OnPropertyChanged(nameof(CanDeleteProfile));
        ExportSettings().Save();
        ShowToast(L.ToastNewProfile);
    }

    [RelayCommand]
    private void SaveCurrentProfile()
    {
        if (SelectedProfile == null) return;
        WriteFieldsToProfile(SelectedProfile);

        int idx = Profiles.IndexOf(SelectedProfile);
        if (idx >= 0)
        {
            isSwitchingPresetOrProfile = true;
            var temp = SelectedProfile;
            Profiles[idx] = new ServerProfile
            {
                Id = temp.Id,
                Name = temp.Name,
                Hostname = temp.Hostname,
                Addresses = temp.Addresses,
                Username = temp.Username,
                Password = temp.Password,
                ProtocolIndex = temp.ProtocolIndex,
                AntiDpi = temp.AntiDpi,
                SkipVerification = temp.SkipVerification,
                ClientRandom = temp.ClientRandom,
                Certificate = temp.Certificate
            };
            SelectedProfile = Profiles[idx];
            isSwitchingPresetOrProfile = false;
        }

        ExportSettings().Save();
        ShowToast(L.ToastProfileSaved(SelectedProfile.Name));
    }

    [RelayCommand]
    private void DeleteProfile()
    {
        if (SelectedProfile == null || Profiles.Count <= 1) return;

        string removedName = SelectedProfile.Name;
        isSwitchingPresetOrProfile = true;
        Profiles.Remove(SelectedProfile);
        SelectedProfile = Profiles.FirstOrDefault();
        if (SelectedProfile != null)
            ApplyProfileToFields(SelectedProfile);
        isSwitchingPresetOrProfile = false;

        OnPropertyChanged(nameof(CanDeleteProfile));
        ExportSettings().Save();
        ShowToast(L.ToastProfileDeleted(removedName));
    }

    // =========================================================================
    // УПРАВЛЕНИЕ ПРЕСЕТАМИ МАРШРУТИЗАЦИИ
    // =========================================================================
    partial void OnSelectedRoutingPresetChanged(RoutingPreset? oldValue, RoutingPreset? newValue)
    {
        if (isInitializing || isSwitchingPresetOrProfile) return;

        if (newValue == null)
        {
            if (oldValue != null && RoutingPresets.Contains(oldValue))
            {
                isSwitchingPresetOrProfile = true;
                SelectedRoutingPreset = oldValue;
                isSwitchingPresetOrProfile = false;
            }
            return;
        }

        isSwitchingPresetOrProfile = true;
        try
        {
            if (oldValue != null)
                WriteFieldsToRoutingPreset(oldValue);

            ApplyRoutingPresetToFields(newValue);
            ExportSettings().Save();
        }
        finally
        {
            isSwitchingPresetOrProfile = false;
        }
    }

    private void ApplyRoutingPresetToFields(RoutingPreset r)
    {
        RoutingPresetNameInput = r.Name;
        ModeIndex = Math.Clamp(r.ModeIndex, 0, 2);
        SocksAddress = string.IsNullOrWhiteSpace(r.SocksAddress) ? "127.0.0.1:1080" : r.SocksAddress;
        ChangeSystemDns = r.ChangeSystemDns;
        IncludedRoutes = r.IncludedRoutes;
        ExcludedRoutes = r.ExcludedRoutes;
        AllowList = r.AllowList;
        TargetProcesses = r.TargetProcesses;
        SyncListFromString(r.TargetProcesses);
        DnsServers = r.DnsServers;
    }

    private void WriteFieldsToRoutingPreset(RoutingPreset r)
    {
        if (!string.IsNullOrWhiteSpace(RoutingPresetNameInput))
            r.Name = RoutingPresetNameInput.Trim();

        r.ModeIndex = ModeIndex;
        r.SocksAddress = SocksAddress.Trim();
        r.ChangeSystemDns = ChangeSystemDns;
        r.IncludedRoutes = IncludedRoutes.Trim();
        r.ExcludedRoutes = ExcludedRoutes.Trim();
        r.AllowList = AllowList.Trim();
        r.TargetProcesses = TargetProcesses.Trim();
        r.DnsServers = DnsServers.Trim();
    }

    [RelayCommand]
    private void AddRoutingPreset()
    {
        if (SelectedRoutingPreset != null)
            WriteFieldsToRoutingPreset(SelectedRoutingPreset);

        var newPreset = new RoutingPreset
        {
            Name = $"{L.DefaultPresetPrefix} #{RoutingPresets.Count + 1}",
            ModeIndex = ModeIndex,
            SocksAddress = SocksAddress,
            ChangeSystemDns = ChangeSystemDns,
            IncludedRoutes = IncludedRoutes,
            ExcludedRoutes = ExcludedRoutes,
            AllowList = AllowList,
            TargetProcesses = TargetProcesses,
            DnsServers = DnsServers
        };

        isSwitchingPresetOrProfile = true;
        RoutingPresets.Add(newPreset);
        SelectedRoutingPreset = newPreset;
        ApplyRoutingPresetToFields(newPreset);
        isSwitchingPresetOrProfile = false;

        OnPropertyChanged(nameof(CanDeleteRoutingPreset));
        ExportSettings().Save();
        ShowToast(L.ToastNewPreset);
    }

    [RelayCommand]
    private void SaveCurrentRoutingPreset()
    {
        if (SelectedRoutingPreset == null) return;
        WriteFieldsToRoutingPreset(SelectedRoutingPreset);

        int idx = RoutingPresets.IndexOf(SelectedRoutingPreset);
        if (idx >= 0)
        {
            isSwitchingPresetOrProfile = true;
            var t = SelectedRoutingPreset;
            RoutingPresets[idx] = new RoutingPreset
            {
                Id = t.Id,
                Name = t.Name,
                ModeIndex = t.ModeIndex,
                SocksAddress = t.SocksAddress,
                ChangeSystemDns = t.ChangeSystemDns,
                IncludedRoutes = t.IncludedRoutes,
                ExcludedRoutes = t.ExcludedRoutes,
                AllowList = t.AllowList,
                TargetProcesses = t.TargetProcesses,
                DnsServers = t.DnsServers
            };
            SelectedRoutingPreset = RoutingPresets[idx];
            isSwitchingPresetOrProfile = false;
        }

        ExportSettings().Save();
        ShowToast(L.ToastPresetSaved(SelectedRoutingPreset.Name));
    }

    [RelayCommand]
    private void DeleteRoutingPreset()
    {
        if (SelectedRoutingPreset == null || RoutingPresets.Count <= 1) return;

        string removedName = SelectedRoutingPreset.Name;
        isSwitchingPresetOrProfile = true;
        RoutingPresets.Remove(SelectedRoutingPreset);
        SelectedRoutingPreset = RoutingPresets.FirstOrDefault();
        if (SelectedRoutingPreset != null)
            ApplyRoutingPresetToFields(SelectedRoutingPreset);
        isSwitchingPresetOrProfile = false;

        OnPropertyChanged(nameof(CanDeleteRoutingPreset));
        ExportSettings().Save();
        ShowToast(L.ToastPresetDeleted(removedName));
    }

    // =========================================================================

    partial void OnTargetProcessesChanged(string value)
    {
        if (isSyncingProcesses) return;
        SyncListFromString(value);
    }

    private void SyncListFromString(string raw)
    {
        isSyncingProcesses = true;
        try
        {
            TargetProcessList.Clear();
            var items = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                           .Select(NormalizeExeName)
                           .Where(s => !string.IsNullOrEmpty(s))
                           .Distinct(StringComparer.OrdinalIgnoreCase);

            foreach (var item in items)
                TargetProcessList.Add(item);

            OnPropertyChanged(nameof(HasTargetProcesses));
            OnPropertyChanged(nameof(HasNoTargetProcesses));
        }
        finally
        {
            isSyncingProcesses = false;
        }
    }

    private void SyncStringFromList()
    {
        isSyncingProcesses = true;
        try
        {
            TargetProcesses = string.Join(", ", TargetProcessList);
            OnPropertyChanged(nameof(HasTargetProcesses));
            OnPropertyChanged(nameof(HasNoTargetProcesses));
            if (!isInitializing)
                ExportSettings().Save();
        }
        finally
        {
            isSyncingProcesses = false;
        }
    }

    private static string NormalizeExeName(string input)
    {
        string clean = Path.GetFileName(input.Trim().Trim('"'));
        if (string.IsNullOrWhiteSpace(clean)) return "";
        if (!clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            clean += ".exe";
        return clean.ToLowerInvariant();
    }

    partial void OnAutoStartChanged(bool value)
    {
        if (isInitializing) return;
        if (!Win32Interop.ToggleAutoStartTask(value, out string? err) && err != null)
            AppendLog(L.LogAutoStartErr(err));
    }

    private void AppendLog(string line)
    {
        lock (logBuffer)
        {
            logBuffer.AppendLine(line);
            if (logBuffer.Length > 15000)
            {
                logBuffer.Remove(0, logBuffer.Length - 10000);
            }
        }

        if (isLogFlushPending) return;
        isLogFlushPending = true;

        SafeDispatch(async () =>
        {
            await Task.Delay(150);
            string newText;
            lock (logBuffer)
            {
                newText = logBuffer.ToString();
                isLogFlushPending = false;
            }
            LogText = newText;
        });
    }

    private static void SafeDispatch(Action action)
    {
        try
        {
            if (MainThread.IsMainThread)
                action();
            else
                MainThread.BeginInvokeOnMainThread(action);
        }
        catch { try { action(); } catch { } }
    }

    private async void ShowToast(string message)
    {
        toastCts?.Cancel();
        toastCts = new CancellationTokenSource();
        var token = toastCts.Token;

        await MainThread.InvokeOnMainThreadAsync(() =>
        {
            ToastMessage = message;
            IsToastVisible = true;
        });

        try
        {
            await Task.Delay(2200, token);
            await MainThread.InvokeOnMainThreadAsync(() => IsToastVisible = false);
        }
        catch (TaskCanceledException) { }
    }

    private void LoadFromSettings(AppSettings s)
    {
        s.EnsureDefaults();
        customBinaryPath = s.BinaryPath;
        AutoStart = s.AutoStart;

        isSwitchingPresetOrProfile = true;
        try
        {
            Profiles.Clear();
            foreach (var p in s.Profiles)
                Profiles.Add(p);

            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == s.SelectedProfileId) ?? Profiles.First();
            ApplyProfileToFields(SelectedProfile);

            RoutingPresets.Clear();
            foreach (var r in s.RoutingPresets)
                RoutingPresets.Add(r);

            SelectedRoutingPreset = RoutingPresets.FirstOrDefault(r => r.Id == s.SelectedRoutingPresetId) ?? RoutingPresets.First();
            ApplyRoutingPresetToFields(SelectedRoutingPreset);
        }
        finally
        {
            isSwitchingPresetOrProfile = false;
            OnPropertyChanged(nameof(CanDeleteProfile));
            OnPropertyChanged(nameof(CanDeleteRoutingPreset));
        }
    }

    public AppSettings ExportSettings()
    {
        var activeProf = SelectedProfile ?? Profiles.FirstOrDefault();
        if (activeProf != null)
            WriteFieldsToProfile(activeProf);

        var activePreset = SelectedRoutingPreset ?? RoutingPresets.FirstOrDefault();
        if (activePreset != null)
            WriteFieldsToRoutingPreset(activePreset);

        return new AppSettings
        {
            BinaryPath = customBinaryPath,
            Hostname = Hostname.Trim(),
            Addresses = Addresses.Trim(),
            Username = Username.Trim(),
            Password = Password,
            ProtocolIndex = ProtocolIndex,
            AntiDpi = AntiDpi,
            SkipVerification = SkipVerification,
            ClientRandom = ClientRandom.Trim(),
            Certificate = Certificate.Trim(),
            ModeIndex = ModeIndex,
            SocksAddress = SocksAddress.Trim(),
            ChangeSystemDns = ChangeSystemDns,
            IncludedRoutes = IncludedRoutes.Trim(),
            ExcludedRoutes = ExcludedRoutes.Trim(),
            AllowList = AllowList.Trim(),
            AutoStart = AutoStart,
            TargetProcesses = TargetProcesses.Trim(),
            DnsServers = DnsServers.Trim(),
            SelectedProfileId = activeProf?.Id ?? "",
            Profiles = [.. Profiles],
            SelectedRoutingPresetId = activePreset?.Id ?? "",
            RoutingPresets = [.. RoutingPresets]
        };
    }

    [RelayCommand]
    private void SelectTab(object? parameter)
    {
        if (parameter != null && int.TryParse(parameter.ToString(), out int idx))
            SelectedTabIndex = Math.Clamp(idx, 0, 2);
    }

    [RelayCommand]
    private void SetMode(object? parameter)
    {
        if (parameter != null && int.TryParse(parameter.ToString(), out int idx))
        {
            ModeIndex = Math.Clamp(idx, 0, 2);
            ExportSettings().Save();
        }
    }

    [RelayCommand]
    private void SetProtocol(object? parameter)
    {
        if (parameter != null && int.TryParse(parameter.ToString(), out int idx))
        {
            ProtocolIndex = Math.Clamp(idx, 0, 1);
            ExportSettings().Save();
        }
    }

    [RelayCommand]
    private void SetDnsPreset(string? preset)
    {
        if (!string.IsNullOrWhiteSpace(preset))
        {
            DnsServers = preset;
            ShowToast(L.ToastDnsApplied);
        }
    }

    [RelayCommand]
    private void ToggleAdvancedTls() => IsAdvancedTlsVisible = !IsAdvancedTlsVisible;

    [RelayCommand]
    private void ClearCertificate()
    {
        Certificate = "";
        ShowToast(L.ToastCertCleared);
    }

    [RelayCommand]
    private void AddTargetProcess(string? proc)
    {
        if (string.IsNullOrWhiteSpace(proc)) return;

        var parts = proc.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        bool addedAny = false;

        foreach (var part in parts)
        {
            string normalized = NormalizeExeName(part);
            if (!string.IsNullOrEmpty(normalized) &&
                !TargetProcessList.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                TargetProcessList.Add(normalized);
                addedAny = true;
            }
        }

        if (addedAny) SyncStringFromList();
    }

    [RelayCommand]
    private void AddManualProcess()
    {
        if (string.IsNullOrWhiteSpace(ManualProcessInput)) return;
        AddTargetProcess(ManualProcessInput);
        ManualProcessInput = "";
    }

    [RelayCommand]
    private void RemoveTargetProcess(string? proc)
    {
        if (string.IsNullOrWhiteSpace(proc)) return;
        var existing = TargetProcessList.FirstOrDefault(x => x.Equals(proc, StringComparison.OrdinalIgnoreCase));
        if (existing != null)
        {
            TargetProcessList.Remove(existing);
            SyncStringFromList();
        }
    }

    [RelayCommand]
    private void ClearTargetProcesses()
    {
        TargetProcessList.Clear();
        SyncStringFromList();
    }

    [RelayCommand]
    private void BrowseProcessExe()
    {
        if (isActionBusy) return;
        isActionBusy = true;
        try
        {
            string? path = Win32Interop.PickFileWin32(L.DlgPickExeTitle, L.DlgPickExeFilter);

            if (!string.IsNullOrWhiteSpace(path))
                AddTargetProcess(Path.GetFileName(path));
        }
        finally
        {
            _ = Task.Delay(300).ContinueWith(_ => isActionBusy = false);
        }
    }

    [RelayCommand]
    private void ToggleRunningProcesses()
    {
        IsProcessPickerOpen = !IsProcessPickerOpen;
        if (IsProcessPickerOpen)
        {
            _ = RefreshRunningProcessesAsync();
        }
    }

    [RelayCommand]
    private async Task RefreshRunningProcessesAsync()
    {
        var currentTargets = new HashSet<string>(TargetProcessList, StringComparer.OrdinalIgnoreCase);

        var procs = await Task.Run(() =>
        {
            var result = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        if (p.Id > 4 && !SystemNoiseProcesses.Contains(p.ProcessName) && p.SessionId > 0)
                        {
                            string exeName = $"{p.ProcessName.ToLowerInvariant()}.exe";
                            if (!currentTargets.Contains(exeName))
                                result.Add(exeName);
                        }
                    }
                    catch { }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch { }
            return result.ToList();
        });

        RunningProcesses.Clear();
        foreach (var proc in procs)
            RunningProcesses.Add(proc);
    }

    [RelayCommand]
    private void SelectRunningProcess(string? proc)
    {
        if (string.IsNullOrWhiteSpace(proc)) return;
        AddTargetProcess(proc);
        RunningProcesses.Remove(proc);
    }

    [RelayCommand]
    private async Task CopyLogAsync()
    {
        if (isActionBusy) return;
        isActionBusy = true;
        try
        {
            if (!string.IsNullOrEmpty(LogText))
            {
                await Clipboard.Default.SetTextAsync(LogText);
                ShowToast(L.ToastLogCopied);
            }
        }
        finally { await Task.Delay(300); isActionBusy = false; }
    }

    [RelayCommand]
    private void ClearLog()
    {
        lock (logBuffer) { logBuffer.Clear(); }
        LogText = "";
        ShowToast(L.ToastLogCleared);
    }

    [RelayCommand]
    public async Task ToggleConnectionAsync()
    {
        if (IsConnectionBusy) return;
        IsConnectionBusy = true;

        try
        {
            if (runner.IsRunning)
            {
                runner.Stop();
                ShowToast(L.ToastTunnelStopped);
                return;
            }

            if (binaryExtractionTask != null)
                await binaryExtractionTask;

            string? bin = runner.ResolveBinary(customBinaryPath);
            if (bin == null)
            {
                string? picked = Win32Interop.PickFileWin32(L.DlgPickClientTitle, L.DlgPickClientFilter);

                if (string.IsNullOrWhiteSpace(picked)) return;
                customBinaryPath = picked;
                bin = customBinaryPath;
            }

            var settings = ExportSettings();
            settings.Save();
            lock (logBuffer) { logBuffer.Clear(); }
            LogText = "";
            runner.Start(settings, bin);
        }
        finally
        {
            await Task.Delay(500);
            IsConnectionBusy = false;

            OnPropertyChanged(nameof(ConnectButtonText));
            OnPropertyChanged(nameof(StatusHeadline));
            OnPropertyChanged(nameof(StatusDotColor));
        }
    }

    [RelayCommand]
    private async Task ImportClipboardAsync()
    {
        if (isActionBusy) return;
        isActionBusy = true;
        try
        {
            if (!Clipboard.Default.HasText)
            {
                ShowToast(L.ToastClipboardEmpty);
                return;
            }

            string? raw = await Clipboard.Default.GetTextAsync();
            if (string.IsNullOrEmpty(raw) || string.IsNullOrWhiteSpace(raw)) return;

            var current = ExportSettings();
            if (ConfigParser.TryParseImport(raw, current, out string? err))
            {
                ApplyImportedEndpointToCurrentProfile(current);
                AppendLog(L.LogImportedClipboard);
                ShowToast(L.ToastImportedClipboard);
            }
            else
            {
                AppendLog(L.LogImportErr(err));
                ShowToast(L.ToastImportFailed);
            }
        }
        finally { await Task.Delay(300); isActionBusy = false; }
    }

    [RelayCommand]
    private async Task ImportFileAsync()
    {
        if (isActionBusy) return;
        isActionBusy = true;
        try
        {
            string? filePath = Win32Interop.PickFileWin32(L.DlgImportTitle, L.DlgImportFilter);

            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return;

            string raw = await File.ReadAllTextAsync(filePath);
            var current = ExportSettings();
            string fileName = Path.GetFileName(filePath);

            if (ConfigParser.TryParseImport(raw, current, out string? err))
            {
                ApplyImportedEndpointToCurrentProfile(current, Path.GetFileNameWithoutExtension(fileName));
                AppendLog(L.LogLoadedFile(fileName));
                ShowToast(L.ToastImportedFile(fileName));
            }
            else
            {
                AppendLog(L.LogFileReadErr(fileName, err));
                ShowToast(L.ToastFileFormatErr);
            }
        }
        catch (Exception ex)
        {
            AppendLog(L.LogFileAccessErr(ex.Message));
            ShowToast(L.ToastFileReadErr);
        }
        finally { await Task.Delay(300); isActionBusy = false; }
    }

    private void ApplyImportedEndpointToCurrentProfile(AppSettings imported, string? suggestedName = null)
    {
        Hostname = imported.Hostname;
        Addresses = imported.Addresses;
        Username = imported.Username;
        Password = imported.Password;
        ProtocolIndex = Math.Clamp(imported.ProtocolIndex, 0, 1);
        AntiDpi = imported.AntiDpi;
        SkipVerification = imported.SkipVerification;
        ClientRandom = imported.ClientRandom;
        Certificate = imported.Certificate;

        if (!string.IsNullOrWhiteSpace(suggestedName))
            ProfileNameInput = suggestedName;
        else if (!string.IsNullOrWhiteSpace(Hostname))
            ProfileNameInput = Hostname;

        SaveCurrentProfile();
    }

    public async void SwitchProfileFromTray(ServerProfile profile)
    {
        if (SelectedProfile?.Id == profile.Id) return;
        SelectedProfile = profile;
        ShowToast(L.ToastTrayProfile(profile.Name));

        if (runner.IsRunning)
        {
            await RestartTunnelAsync();
        }
    }

    public async void SwitchRoutingPresetFromTray(RoutingPreset preset)
    {
        if (SelectedRoutingPreset?.Id == preset.Id) return;
        SelectedRoutingPreset = preset;
        ShowToast(L.ToastTrayRouting(preset.Name));

        if (runner.IsRunning)
        {
            await RestartTunnelAsync();
        }
    }

    private async Task RestartTunnelAsync()
    {
        if (IsConnectionBusy) return;
        IsConnectionBusy = true;
        try
        {
            runner.Stop();
            await Task.Delay(400);

            if (binaryExtractionTask != null)
                await binaryExtractionTask;

            string? bin = runner.ResolveBinary(customBinaryPath);
            if (bin != null)
            {
                var settings = ExportSettings();
                settings.Save();
                runner.Start(settings, bin);
            }
        }
        finally
        {
            IsConnectionBusy = false;
        }
    }

    private static readonly HashSet<string> AutoSavableProperties = new(StringComparer.Ordinal)
    {
        nameof(ProfileNameInput), nameof(Hostname), nameof(Addresses), nameof(Username),
        nameof(Password), nameof(ProtocolIndex), nameof(AntiDpi), nameof(SkipVerification),
        nameof(ClientRandom), nameof(Certificate), nameof(RoutingPresetNameInput),
        nameof(ModeIndex), nameof(SocksAddress), nameof(ChangeSystemDns),
        nameof(IncludedRoutes), nameof(ExcludedRoutes), nameof(AllowList),
        nameof(TargetProcesses), nameof(DnsServers), nameof(AutoStart)
    };

    private void OnAnyViewModelPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (isInitializing || isSwitchingPresetOrProfile || e.PropertyName == null)
            return;

        if (!AutoSavableProperties.Contains(e.PropertyName))
            return;

        ScheduleAutoSave();
    }

    private void ScheduleAutoSave()
    {
        autoSaveCts?.Cancel();
        var cts = new CancellationTokenSource();
        autoSaveCts = cts;
        var token = cts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(400, token);
                if (token.IsCancellationRequested) return;

                MainThread.BeginInvokeOnMainThread(() =>
                {
                    try { ExportSettings().Save(); } catch { }
                });
            }
            catch (TaskCanceledException) { }
        }, token);
    }

    public void Shutdown()
    {
        ExportSettings().Save();
        runner.Dispose();
    }
}
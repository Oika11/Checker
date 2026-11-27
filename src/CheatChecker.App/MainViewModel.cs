using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using CheatChecker.Core;
using CheatChecker.Correlation;
using CheatChecker.Reporting;
using CheatChecker.Scanners;
using CheatChecker.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;

namespace CheatChecker.App;

public sealed record InstallationRow(string Game, string Edition, string Path, string Version, string Launcher, string Source, string Running, string Baseline);
public sealed record ProcessRow(string Name, int Pid, string Path, string Version, string Started, string Modules);

public sealed partial class MainViewModel : ObservableObject
{
    private readonly ScanOrchestrator _orchestrator;
    private readonly GameDiscoveryService _discovery;
    private readonly IManifestProvider _manifests;
    private readonly FileFactsService _facts;
    private readonly ISignatureVerifier _signatures;
    private readonly IDetectionClassifier _classifier;
    private readonly VirusTotalClient _vt;
    private readonly ICaseRepository _cases;
    private readonly IEnumerable<IReportExporter> _exporters;
    private CancellationTokenSource? _cts;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Stopwatch _sw = new();

    public MainViewModel(ScanOrchestrator orchestrator, GameDiscoveryService discovery, IManifestProvider manifests, FileFactsService facts,
        ISignatureVerifier signatures, IDetectionClassifier classifier, VirusTotalClient vt, ICaseRepository cases, IEnumerable<IReportExporter> exporters,
        Signatures.SignatureAdminService admin)
    {
        _orchestrator = orchestrator; _discovery = discovery; _manifests = manifests; _facts = facts; _signatures = signatures;
        _classifier = classifier; _vt = vt; _cases = cases; _exporters = exporters;
        Admin = new AdminViewModel(admin, this, App.Services.GetService(typeof(GameIntegrityService)) as GameIntegrityService);
        _timer.Tick += (_, _) => Elapsed = _sw.Elapsed.ToString(@"mm\:ss");
        AppVersion = ScanOrchestrator.AppVersion;
        RefreshEnvironment();
        RefreshRecent();
    }

    public AdminViewModel Admin { get; }
    public string AppVersion { get; }

    // ---------- navigation / general ----------
    [ObservableProperty] private string _page = "0";
    [ObservableProperty] private bool _consentGiven;
    [ObservableProperty] private bool _expertMode;
    [ObservableProperty] private string? _toastText;
    [ObservableProperty] private bool _toastVisible;

    partial void OnExpertModeChanged(bool value) => ApplyFindingFilter();

    public async void Toast(string text)
    {
        ToastText = text; ToastVisible = true;
        await Task.Delay(3000);
        if (ToastText == text) ToastVisible = false;
    }

    [RelayCommand] private void Navigate(string page) => Page = page;
    [RelayCommand] private void Consent() => ConsentGiven = true;
    [RelayCommand] private void Decline() => Application.Current.Shutdown();

    // ---------- case ----------
    public CaseInfo Case { get; private set; } = new() { CaseId = DateTime.Now.ToString("yyyyMMdd-HHmm") };

    // ---------- environment ----------
    [ObservableProperty] private string _gtaStatus = "—";
    [ObservableProperty] private string _rageStatus = "—";
    [ObservableProperty] private string _sessionStatus = "—";
    [ObservableProperty] private string _dbVersion = "—";
    [ObservableProperty] private int _verifiedCount;
    [ObservableProperty] private string _dbMessage = "";
    [ObservableProperty] private string _baselineStatus = "—";
    [ObservableProperty] private bool _gtaFound;
    [ObservableProperty] private bool _rageFound;
    public ObservableCollection<InstallationRow> Installations { get; } = new();
    public ObservableCollection<ProcessRow> Processes { get; } = new();
    private List<GameInstallation> _installs = new();

    [RelayCommand]
    private void RefreshEnvironment()
    {
        var db = _orchestrator.LoadDatabase();
        DbVersion = db.Database.DatabaseVersion; VerifiedCount = _signatures.ActiveCount;
        DbMessage = db.Trust switch
        {
            DatabaseTrust.SignedTrusted => "Подпись базы действительна",
            DatabaseTrust.UnsignedEmpty => "Подтверждённые сигнатуры отсутствуют",
            DatabaseTrust.Missing => "База не найдена",
            _ => "База отклонена: " + db.Message,
        };
        _installs = _discovery.Discover().ToList();
        foreach (var i in _installs) i.ManifestAvailable = i.Game == "GTA V" && _manifests.FindManifest(i) is not null;
        Installations.Clear();
        foreach (var i in _installs)
            Installations.Add(new InstallationRow(i.Game, i.Edition, i.InstallPath, i.GameVersion ?? i.ClientVersion ?? "—", i.Launcher.ToString(), i.DiscoverySource,
                i.IsRunning ? "Запущена" : "Нет", i.Game != "GTA V" ? "—" : i.ManifestAvailable ? "Доступен" : "Эталон недоступен"));
        var gta = _installs.Where(i => i.Game == "GTA V").ToList();
        GtaFound = gta.Count > 0;
        GtaStatus = gta.Count == 0 ? "Не обнаружена" : gta.Count == 1 ? $"Обнаружена ({gta[0].Edition} {gta[0].GameVersion})" : $"Обнаружено установок: {gta.Count}";
        var rage = _installs.FirstOrDefault(i => i.Game == "RAGE Multiplayer");
        RageFound = rage is not null;
        RageStatus = rage is null ? "Не обнаружен" : $"Обнаружен {rage.ClientVersion}";
        BaselineStatus = gta.Count == 0 ? "—" : gta.Any(g => g.ManifestAvailable) ? "Доступен" : "Эталон недоступен";
        Processes.Clear();
        foreach (var p in GameProcessInspector.Inspect())
            Processes.Add(new ProcessRow(p.ProcessName, p.Pid, p.ExecutablePath ?? "—", p.FileVersion ?? "—", p.StartTime?.ToLocalTime().ToString("HH:mm:ss") ?? "—",
                p.ModulesAvailable ? $"{p.Modules.Count} модулей" : p.ModulesUnavailableReason ?? "недоступно"));
        SessionStatus = Processes.Count == 0 ? "Игра не запущена" : "Игровой процесс активен";
    }

    [RelayCommand]
    private void ChooseGameDirectory()
    {
        var d = new OpenFolderDialog { Title = "Выберите папку GTA V" };
        if (d.ShowDialog() == true) { _discovery.AddManualPath(d.FolderName); RefreshEnvironment(); Toast("Директория добавлена"); }
    }

    // ---------- scan mode ----------
    [ObservableProperty] private InspectionMode _mode = InspectionMode.FullGame;
    public bool IsQuick { get => Mode == InspectionMode.Quick; set { if (value) Mode = InspectionMode.Quick; } }
    public bool IsFull { get => Mode == InspectionMode.FullGame; set { if (value) Mode = InspectionMode.FullGame; } }
    public bool IsLive { get => Mode == InspectionMode.Live; set { if (value) Mode = InspectionMode.Live; } }
    public bool IsCustom { get => Mode == InspectionMode.Custom; set { if (value) Mode = InspectionMode.Custom; } }
    [ObservableProperty] private int _liveSeconds = 60;
    public ObservableCollection<string> CustomPaths { get; } = new();

    partial void OnModeChanged(InspectionMode value)
    {
        OnPropertyChanged(nameof(IsQuick)); OnPropertyChanged(nameof(IsFull)); OnPropertyChanged(nameof(IsLive)); OnPropertyChanged(nameof(IsCustom));
        OnPropertyChanged(nameof(ModeScope));
    }

    public string ModeScope => Mode switch
    {
        InspectionMode.Quick => "Область: найденные директории GTA V и RAGE MP (верхний уровень, исполняемые файлы), запущенные игровые процессы и их модули, эталон для исполняемых файлов. Права администратора не требуются.",
        InspectionMode.FullGame => "Область: все файлы игровых директорий GTA V и RAGE MP, целостность по эталону той же версии, игровые процессы и модули, наличие игровых журналов. Права администратора не требуются; файлы с ограниченным доступом будут отмечены как пропущенные.",
        InspectionMode.Live => "Область: только запущенные игровые процессы (GTA5, RAGE MP) и их загруженные модули в течение заданного времени наблюдения. После завершения ничего не остаётся в фоне.",
        _ => "Область: только явно выбранные вами файлы и папки. Ничего за их пределами не читается.",
    };

    [RelayCommand]
    private void AddCustomFolder()
    {
        var d = new OpenFolderDialog { Title = "Выберите игровую папку" };
        if (d.ShowDialog() == true) CustomPaths.Add(d.FolderName);
    }

    [RelayCommand]
    private void AddCustomFile()
    {
        var d = new OpenFileDialog { Multiselect = true, Title = "Выберите файлы" };
        if (d.ShowDialog() == true) foreach (var f in d.FileNames) CustomPaths.Add(f);
    }

    [RelayCommand] private void ClearCustom() => CustomPaths.Clear();

    // ---------- scanning ----------
    [ObservableProperty][NotifyCanExecuteChangedFor(nameof(StartScanCommand))] private bool _isScanning;
    [ObservableProperty] private string _currentModule = "";
    [ObservableProperty] private int _processedObjects;
    [ObservableProperty] private int _confirmedCount;
    [ObservableProperty] private string _elapsed = "00:00";
    [ObservableProperty] private bool _hasResults;
    [ObservableProperty] private ScanSession? _session;
    [ObservableProperty] private int _modificationCount;
    [ObservableProperty] private int _usageCount;
    [ObservableProperty] private int _reviewCount;
    [ObservableProperty] private int _unavailableCount;
    [ObservableProperty] private string _noConfirmedText = "";
    public ObservableCollection<Finding> Findings { get; } = new();
    public ObservableCollection<CheatChecker.Core.Evidence> AllEvidence { get; } = new();
    public ObservableCollection<ModuleCoverage> Coverage { get; } = new();
    public ObservableCollection<string> Recommendations { get; } = new();

    private bool CanStart() => !IsScanning && ConsentGiven;
    partial void OnConsentGivenChanged(bool value) => StartScanCommand.NotifyCanExecuteChanged();

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task StartScan()
    {
        _cts = new CancellationTokenSource();
        IsScanning = true; HasResults = false; ProcessedObjects = 0; ConfirmedCount = 0; CurrentModule = "Подготовка";
        _sw.Restart(); _timer.Start();
        var req = new ScanRequest { Mode = Mode, Case = Case, CustomPaths = CustomPaths.ToList(), LiveObservation = TimeSpan.FromSeconds(Math.Clamp(LiveSeconds, 5, 3600)) };
        var progress = new Progress<ScanProgress>(p => { CurrentModule = p.CurrentModule; ProcessedObjects = p.ProcessedObjects; });
        try
        {
            var s = await Task.Run(() => _orchestrator.RunAsync(req, progress, _cts.Token));
            ShowSession(s);
            try { _cases.Save(s); } catch (Exception ex) { Toast("Кейс не сохранён: " + ex.Message); }
            RefreshRecent();
            Toast(s.Cancelled ? "Проверка отменена — результаты частичные" : "Проверка завершена");
        }
        catch (Exception ex) { Toast("Ошибка проверки: " + ex.Message); }
        finally { _timer.Stop(); _sw.Stop(); IsScanning = false; }
    }

    [RelayCommand] private void CancelScan() => _cts?.Cancel();

    public void ShowSession(ScanSession s)
    {
        Session = s;
        Case = s.Case; OnPropertyChanged(nameof(Case));
        AllEvidence.Clear(); foreach (var e in s.Findings.SelectMany(f => f.Evidence)) AllEvidence.Add(e);
        Coverage.Clear(); foreach (var c in s.Coverage) Coverage.Add(c);
        Recommendations.Clear(); foreach (var r in s.Recommendations) Recommendations.Add(r);
        UpdateCounters();
        ApplyFindingFilter();
        HasResults = true;
    }

    private void UpdateCounters()
    {
        if (Session is null) return;
        var active = Session.Findings.Where(f => !f.MarkedFalsePositive && f.ExclusionReason is null).ToList();
        ConfirmedCount = active.Count(f => f.Classification == Classification.ConfirmedSignature);
        ModificationCount = active.Count(f => f.Classification == Classification.ConfirmedGameModification);
        UsageCount = active.Count(f => f.Usage == UsageStatus.LoadedDuringInspection && f.Classification is Classification.ConfirmedSignature or Classification.PolicyViolation);
        ReviewCount = active.Count(f => f.Classification == Classification.ReviewRequired);
        UnavailableCount = Session.Coverage.Count(c => c.Status != CoverageStatus.Completed);
        NoConfirmedText = ConfirmedCount == 0 ? "В проверенных источниках совпадений с подтверждёнными сигнатурами не обнаружено." : "";
    }

    private void ApplyFindingFilter()
    {
        Findings.Clear();
        if (Session is null) return;
        foreach (var f in Session.Findings.Where(f => ExpertMode || f.Classification is Classification.ConfirmedSignature or Classification.ConfirmedGameModification or Classification.PolicyViolation or Classification.ReviewRequired))
            Findings.Add(f);
    }

    // ---------- finding actions ----------
    [ObservableProperty] private Finding? _selectedFinding;
    [ObservableProperty] private string _noteInput = "";
    [ObservableProperty] private string _exclusionReasonInput = "";
    [ObservableProperty] private string _reputationText = "";

    partial void OnSelectedFindingChanged(Finding? value) { NoteInput = value?.InspectorNote ?? ""; ReputationText = ""; }

    [RelayCommand]
    private void OpenLocation(Finding? f)
    {
        f ??= SelectedFinding; if (f is null || !File.Exists(f.Path)) { Toast("Файл недоступен"); return; }
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{f.Path}\"") { UseShellExecute = false });
    }

    [RelayCommand] private void CopyPath(Finding? f) { f ??= SelectedFinding; if (f is null) return; Clipboard.SetText(f.Path); Toast("Путь скопирован"); }
    [RelayCommand] private void CopySha(Finding? f) { f ??= SelectedFinding; if (f?.Sha256 is null) return; Clipboard.SetText(f.Sha256); Toast("SHA-256 скопирован"); }
    [RelayCommand] private void CopyEvidence(Finding? f) { f ??= SelectedFinding; if (f is null) return; Clipboard.SetText(ShortReport.Evidence(f, AnonymizePaths)); Toast("Доказательство скопировано"); }

    [RelayCommand]
    private void OpenSignatureSource(Finding? f)
    {
        f ??= SelectedFinding;
        if (f?.SignatureSourceUrl is { } url && Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme is "https" or "http")
            Process.Start(new ProcessStartInfo(u.AbsoluteUri) { UseShellExecute = true });
        else Toast("У находки нет источника сигнатуры");
    }

    [RelayCommand]
    private void OpenVirusTotal(Finding? f)
    {
        f ??= SelectedFinding;
        if (f?.Sha256 is { } h && Sha256Format.IsValid(h)) Process.Start(new ProcessStartInfo(VirusTotalClient.GuiUrl(h)) { UseShellExecute = true });
    }

    [RelayCommand]
    private async Task LookupReputation()
    {
        var f = SelectedFinding; if (f?.Sha256 is null) return;
        _vt.Enabled = NetworkEnabled; _vt.ApiKey = VtApiKey;
        var r = await _vt.LookupAsync(f.Sha256, CancellationToken.None);
        ReputationText = r.State == ReputationState.Found
            ? $"VirusTotal: вредоносных {r.Malicious}, подозрительных {r.Suspicious}, безвредных {r.Harmless}, не обнаружено {r.Undetected}. Последний анализ: {r.LastAnalysis:yyyy-MM-dd}.\n" +
              string.Join("\n", r.Verdicts.Where(v => v.Result is not null).Take(15).Select(v => $"• {v.Engine}: {v.Result}")) + "\n" + ReputationResult.Disclaimer
            : $"VirusTotal: {r.Message}";
    }

    [RelayCommand]
    private async Task RecheckFile()
    {
        var f = SelectedFinding; if (f is null) return;
        if (!File.Exists(f.Path)) { Toast("Файл больше не существует"); f.InspectorNote = $"{DateTime.Now:HH:mm} повторная проверка: файл отсутствует"; return; }
        var facts = await _facts.GetAsync(f.Path, null, CancellationToken.None);
        var sig = facts.Sha256 is null ? null : _signatures.MatchVerified(facts.Sha256, facts.Size);
        var cls = _classifier.Classify(new DetectionInput(sig, facts.Sha256 is null ? null : _signatures.MatchAllow(facts.Sha256), null, false));
        var changed = !string.Equals(facts.Sha256, f.Sha256, StringComparison.OrdinalIgnoreCase);
        f.InspectorNote = (f.InspectorNote + $"\n{DateTime.Now:HH:mm} повторная проверка: SHA-256 {(changed ? "ИЗМЕНИЛСЯ → " + facts.Sha256 : "без изменений")}, результат по сигнатурам: {Ru.Of(cls)}").Trim();
        NoteInput = f.InspectorNote;
        Toast("Файл проверен повторно");
    }

    [RelayCommand] private void SaveNote() { if (SelectedFinding is null) return; SelectedFinding.InspectorNote = NoteInput; Toast("Заметка сохранена"); }

    [RelayCommand]
    private void MarkFalsePositive()
    {
        if (SelectedFinding is null) return;
        if (string.IsNullOrWhiteSpace(ExclusionReasonInput)) { Toast("Укажите причину"); return; }
        SelectedFinding.MarkedFalsePositive = true; SelectedFinding.ExclusionReason = "Ложное срабатывание: " + ExclusionReasonInput;
        ExclusionReasonInput = ""; UpdateCounters(); ApplyFindingFilter(); Toast("Отмечено как ложное срабатывание");
    }

    [RelayCommand]
    private void ExcludeFinding()
    {
        if (SelectedFinding is null) return;
        if (string.IsNullOrWhiteSpace(ExclusionReasonInput)) { Toast("Укажите причину исключения"); return; }
        SelectedFinding.ExclusionReason = ExclusionReasonInput; SelectedFinding.IncludeInReport = false;
        ExclusionReasonInput = ""; UpdateCounters(); Toast("Исключено из отчёта");
    }

    [RelayCommand] private void IncludeInReport() { if (SelectedFinding is null) return; SelectedFinding.IncludeInReport = true; SelectedFinding.ExclusionReason = null; Toast("Добавлено в отчёт"); }

    // ---------- file inspector ----------
    [ObservableProperty] private string _inspectorText = "Выберите файл для статического анализа. Файл не запускается.";
    [ObservableProperty] private string? _inspectedSha;
    [ObservableProperty] private string? _inspectedPath;

    [RelayCommand]
    private async Task InspectFile()
    {
        var d = new OpenFileDialog { Title = "Файл для анализа" };
        if (d.ShowDialog() != true) return;
        InspectorText = "Анализ...";
        var path = d.FileName;
        var text = await Task.Run(async () =>
        {
            var sb = new StringBuilder();
            var facts = await _facts.GetAsync(path, null, CancellationToken.None, verifySignature: false);
            var auth = new AuthenticodeVerifier().Verify(path);
            var pe = PeInspector.Inspect(path);
            InspectedSha = facts.Sha256; InspectedPath = path;
            sb.AppendLine($"Файл: {path}");
            sb.AppendLine($"SHA-256: {facts.Sha256 ?? facts.Error}");
            sb.AppendLine($"Размер: {facts.Size:N0} байт");
            sb.AppendLine($"Создан: {facts.CreatedUtc:u}   Изменён: {facts.ModifiedUtc:u}");
            sb.AppendLine($"Реальный формат: {pe.DetectedFormat}");
            if (pe.IsPe)
            {
                sb.AppendLine($"Архитектура: {pe.Machine} ({(pe.Is64Bit == true ? "x64" : "x86")}), {(pe.IsDll == true ? "DLL" : "EXE")}, .NET: {(pe.IsManaged == true ? "да" : "нет")}, подсистема: {pe.Subsystem}");
                sb.AppendLine($"Entry point RVA: 0x{pe.EntryPointRva:X}   Linker timestamp: {pe.LinkerTimestamp:u}");
                sb.AppendLine($"Версия: {facts.FileVersion}");
                sb.AppendLine("Секции: " + string.Join(", ", pe.Sections.Select(s => $"{s.Name}[{s.RawSize}]")));
                sb.AppendLine($"Импорт ({pe.ImportedLibraries.Count}{(pe.ImportsTruncated ? "+" : "")}): " + string.Join(", ", pe.ImportedLibraries));
                sb.AppendLine($"Экспорт ({pe.ExportedFunctions.Count}{(pe.ExportsTruncated ? "+" : "")}): " + string.Join(", ", pe.ExportedFunctions.Take(100)));
            }
            if (pe.Error is not null) sb.AppendLine("Замечание: " + pe.Error);
            sb.AppendLine($"Цифровая подпись: {Ru.Of(auth.Status)} ({auth.Detail})");
            if (auth.Publisher is not null) sb.AppendLine($"Издатель: {auth.Publisher}");
            foreach (var c in auth.CertificateChain) sb.AppendLine("  цепочка: " + c);
            var sig = facts.Sha256 is null ? null : _signatures.MatchVerified(facts.Sha256, facts.Size);
            sb.AppendLine($"Проверенная сигнатура: {(sig is null ? "совпадений нет" : $"{sig.SignatureId} {sig.DisplayName}")}");
            sb.AppendLine("Метаданные объективны и сами по себе не являются доказательством нарушения.");
            return sb.ToString();
        });
        InspectorText = text;
    }

    [RelayCommand] private void CopyInspectedSha() { if (InspectedSha is not null) { Clipboard.SetText(InspectedSha); Toast("SHA-256 скопирован"); } }
    [RelayCommand] private void OpenInspectedLocation() { if (InspectedPath is not null && File.Exists(InspectedPath)) Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{InspectedPath}\"") { UseShellExecute = false }); }

    // ---------- reports ----------
    [ObservableProperty] private bool _anonymizePaths = true;
    [ObservableProperty] private bool _reportIncludeNonConfirmed;
    [ObservableProperty] private string _reportPreview = "";
    [ObservableProperty] private string _compareText = "";
    public ObservableCollection<CaseSummary> Recent { get; } = new();

    private ReportOptions Options => new() { AnonymizePaths = AnonymizePaths, OnlySelectedFindings = true, IncludeNonConfirmed = ReportIncludeNonConfirmed };

    private void RefreshRecent() { Recent.Clear(); try { foreach (var r in _cases.ListRecent(50)) Recent.Add(r); } catch { } }

    [RelayCommand] private void Preview() { if (Session is null) { Toast("Нет результатов"); return; } ReportPreview = _exporters.First(e => e.Format == "TXT").Export(Session, Options); }
    [RelayCommand] private void CopyShort() { if (Session is null) return; Clipboard.SetText(ShortReport.Build(Session, Options)); Toast("Краткий отчёт скопирован"); }
    [RelayCommand] private void CopyMarkdown() { if (Session is null) return; Clipboard.SetText(ShortReport.Markdown(Session, Options)); Toast("Отчёт для Discord скопирован"); }

    [RelayCommand]
    private void Export(string format)
    {
        if (Session is null) { Toast("Нет результатов"); return; }
        var exp = _exporters.First(e => e.Format == format);
        var content = exp.Export(Session, Options);
        ReportPreview = format == "TXT" ? content : ReportPreview;
        var d = new SaveFileDialog { FileName = $"cheatchecker-{Session.Case.CaseId}-{Session.SessionId.ToString()[..8]}{exp.FileExtension}", Filter = $"{format}|*{exp.FileExtension}" };
        if (d.ShowDialog() != true) return;
        File.WriteAllText(d.FileName, content, new UTF8Encoding(false));
        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(d.FileName)));
        Toast($"Сохранено. SHA-256 файла: {hash[..16]}…");
        ReportFileHash = hash;
    }

    [ObservableProperty] private string _reportFileHash = "";

    [RelayCommand]
    private void ImportReport()
    {
        var d = new OpenFileDialog { Filter = "CheatChecker JSON|*.json" };
        if (d.ShowDialog() != true) return;
        try
        {
            if (new FileInfo(d.FileName).Length > JsonReportExporter.MaxReportBytes) throw new InvalidDataException("Файл слишком большой");
            var s = JsonReportExporter.Import(File.ReadAllText(d.FileName));
            _cases.Save(s); RefreshRecent(); ShowSession(s);
            Toast("Отчёт импортирован, контрольная сумма совпадает");
        }
        catch (Exception ex) { Toast("Импорт отклонён: " + ex.Message); }
    }

    [RelayCommand]
    private void OpenRecent(CaseSummary? r)
    {
        if (r is null) return;
        var s = _cases.Get(r.SessionId);
        if (s is not null) { ShowSession(s); Page = "2"; }
    }

    [RelayCommand]
    private void CompareCase()
    {
        if (Session is null || string.IsNullOrWhiteSpace(Session.Case.CaseId)) { Toast("Откройте отчёт кейса"); return; }
        var list = _cases.ListByCase(Session.Case.CaseId);
        if (list.Count < 2) { CompareText = "Для сравнения нужно минимум два отчёта этого кейса."; return; }
        var d = CaseComparer.Compare(list[^2], list[^1]);
        var sb = new StringBuilder();
        sb.AppendLine($"Сравнение: {list[^2].StartedUtc.ToLocalTime():g} → {list[^1].StartedUtc.ToLocalTime():g}");
        sb.AppendLine($"Новые находки: {d.NewFindings.Count}"); foreach (var f in d.NewFindings) sb.AppendLine("  + " + f.DisplayName + " — " + Ru.Of(f.Classification));
        sb.AppendLine($"Исчезнувшие находки: {d.DisappearedFindings.Count}"); foreach (var f in d.DisappearedFindings) sb.AppendLine("  − " + f.DisplayName);
        sb.AppendLine($"Изменившиеся хеши: {d.ChangedHashes.Count}"); foreach (var c in d.ChangedHashes) sb.AppendLine($"  ~ {Path.GetFileName(c.Path)}: {c.OldSha?[..12]} → {c.NewSha?[..12]}");
        foreach (var c in d.CoverageChanges) sb.AppendLine("Покрытие: " + c);
        if (d.DatabaseChange is not null) sb.AppendLine("База: " + d.DatabaseChange);
        if (d.GameVersionChange is not null) sb.AppendLine("Версия игры: " + d.GameVersionChange);
        sb.AppendLine(d.Note);
        CompareText = sb.ToString();
    }

    // ---------- settings ----------
    [ObservableProperty] private bool _networkEnabled;
    [ObservableProperty] private string _vtApiKey = "";
}

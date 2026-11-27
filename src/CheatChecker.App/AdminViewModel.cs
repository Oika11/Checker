using System.Collections.ObjectModel;
using System.IO;
using System.Text.Json;
using System.Windows;
using CheatChecker.Core;
using CheatChecker.Scanners;
using CheatChecker.Signatures;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;

namespace CheatChecker.App;

/// <summary>Signature Management Center + Baseline Manager. Intended for a trusted administrative machine.</summary>
public sealed partial class AdminViewModel : ObservableObject
{
    private readonly SignatureAdminService _svc;
    private readonly MainViewModel _main;
    private readonly GameIntegrityService? _integrity;

    public AdminViewModel(SignatureAdminService svc, MainViewModel main, GameIntegrityService? integrity)
    {
        _svc = svc; _main = main; _integrity = integrity;
        _svc.New();
    }

    public ObservableCollection<SignatureEntry> Signatures { get; } = new();
    public ObservableCollection<string> Issues { get; } = new();
    public ObservableCollection<string> Backups { get; } = new();
    public ObservableCollection<SignatureHistoryEntry> History { get; } = new();
    public Array Statuses { get; } = Enum.GetValues(typeof(SignatureStatus));

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private SignatureStatus? _statusFilter;
    [ObservableProperty] private bool _onlyUnverified;
    [ObservableProperty] private string _dbInfo = "Новая база (не сохранена)";
    [ObservableProperty] private SignatureEntry? _selected;
    [ObservableProperty] private string _actor = Environment.UserName;
    [ObservableProperty] private string _revokeReason = "";
    [ObservableProperty] private string _keyInfo = "";
    [ObservableProperty] private string _baselineInfo = "";

    // Editor fields
    [ObservableProperty] private SignatureEntry _editor = NewEntry();

    private static SignatureEntry NewEntry() => new() { SignatureId = "SIG-" + Guid.NewGuid().ToString("N")[..8].ToUpperInvariant(), Status = SignatureStatus.Draft };

    partial void OnSearchChanged(string value) => Refresh();
    partial void OnOnlyUnverifiedChanged(bool value) => Refresh();
    partial void OnSelectedChanged(SignatureEntry? value)
    {
        if (value is null) return;
        Editor = JsonSerializer.Deserialize<SignatureEntry>(JsonSerializer.Serialize(value))!;
    }

    private void Refresh()
    {
        Signatures.Clear();
        foreach (var s in _svc.Search(Search, null).Where(s => !OnlyUnverified || s.Status != SignatureStatus.Verified)) Signatures.Add(s);
        Issues.Clear();
        foreach (var i in SignatureValidator.Validate(_svc.Database)) Issues.Add($"[{i.Severity}] {i.TargetId}: {i.Message}");
        History.Clear();
        foreach (var h in _svc.Database.History.OrderByDescending(h => h.At).Take(200)) History.Add(h);
        Backups.Clear();
        foreach (var b in SignatureAdminService.Backups()) Backups.Add(b);
        var verified = _svc.Database.Signatures.Count(SignatureEngine.IsUsable);
        DbInfo = $"{_svc.CurrentPath ?? "не сохранена"} · версия {_svc.Database.DatabaseVersion} · записей {_svc.Database.Signatures.Count}, действующих проверенных {verified}" +
                 (_svc.Database.ValidUntil is { } u ? $" · актуальна до {u:yyyy-MM-dd}" : "");
    }

    [RelayCommand] private void NewDb() { _svc.New(); Refresh(); }

    [RelayCommand]
    private void OpenDb()
    {
        var d = new OpenFileDialog { Filter = "Signature DB|*.json" };
        if (d.ShowDialog() != true) return;
        try
        {
            _svc.Open(d.FileName);
            var check = SignatureProvider.LoadFile(d.FileName, SignedJson.EmbeddedTrustedKeys());
            Refresh();
            _main.Toast("Подпись базы: " + check.Message);
        }
        catch (Exception ex) { _main.Toast("Ошибка: " + ex.Message); }
    }

    [RelayCommand] private void NewEntryCmd() { Selected = null; Editor = NewEntry(); }

    [RelayCommand]
    private void SaveEntry()
    {
        try
        {
            if (Editor.Status == SignatureStatus.Verified && Editor.VerifiedAt is null) Editor.VerifiedAt = DateTimeOffset.UtcNow;
            Editor.LastReviewedAt = DateTimeOffset.UtcNow;
            _svc.Upsert(Editor, Actor);
            Editor = NewEntry();
            Refresh();
            _main.Toast("Запись сохранена");
        }
        catch (Exception ex) { _main.Toast(ex.Message); }
    }

    [RelayCommand]
    private void Revoke()
    {
        if (Selected is null || string.IsNullOrWhiteSpace(RevokeReason)) { _main.Toast("Выберите запись и укажите причину отзыва"); return; }
        _svc.Revoke(Selected.SignatureId, RevokeReason, Actor); RevokeReason = ""; Refresh();
    }

    [RelayCommand] private void Dedupe() { _main.Toast($"Удалено дубликатов: {_svc.RemoveDuplicates(Actor)}"); Refresh(); }

    [RelayCommand]
    private void ImportJson()
    {
        var d = new OpenFileDialog { Filter = "JSON|*.json" };
        if (d.ShowDialog() != true) return;
        try
        {
            var other = JsonSerializer.Deserialize<SignatureDatabase>(SignedJson.ReadLimited(d.FileName), SignedJson.Options) ?? throw new InvalidDataException("Пустой JSON");
            int added = 0;
            foreach (var s in other.Signatures)
            {
                if (!Sha256Format.IsValid(s.Sha256)) continue;
                // Imported entries never become Verified automatically.
                if (s.Status == SignatureStatus.Verified) s.Status = SignatureStatus.PendingReview;
                if (_svc.Database.Signatures.Any(x => x.SignatureId == s.SignatureId)) s.SignatureId += "-imp";
                _svc.Upsert(s, Actor); added++;
            }
            Refresh();
            _main.Toast($"Импортировано {added} записей в статусе на проверке");
        }
        catch (Exception ex) { _main.Toast("Импорт отклонён: " + ex.Message); }
    }

    [RelayCommand]
    private void ExportJson()
    {
        var d = new SaveFileDialog { Filter = "JSON|*.json", FileName = "signatures-export.json" };
        if (d.ShowDialog() == true) File.WriteAllText(d.FileName, JsonSerializer.Serialize(_svc.Database, SignedJson.Options));
    }

    [RelayCommand]
    private void SaveDb()
    {
        var d = new SaveFileDialog { Filter = "Signature DB|*.json", FileName = "production.json" };
        if (d.ShowDialog() != true) return;
        string? pem = null;
        if (MessageBox.Show("Подписать базу приватным ключом? Ключ читается только для подписи и нигде не сохраняется.", "Подпись базы", MessageBoxButton.YesNo) == MessageBoxResult.Yes)
        {
            var k = new OpenFileDialog { Filter = "PEM|*.pem", Title = "Приватный ключ (PKCS#8 PEM)" };
            if (k.ShowDialog() == true) pem = File.ReadAllText(k.FileName);
        }
        try
        {
            _svc.Database.DatabaseVersion = DateTime.UtcNow.ToString("yyyy.MM.dd-HHmmss");
            _svc.Save(d.FileName, pem);
            Refresh();
            _main.Toast(pem is null ? "Сохранено без подписи (проверенные записи не будут приняты сканером)" : "Сохранено и подписано");
        }
        catch (Exception ex) { _main.Toast("Ошибка сохранения: " + ex.Message); }
    }

    [RelayCommand]
    private void Rollback(string? backup)
    {
        if (backup is null) return;
        try { _svc.Rollback(backup); Refresh(); _main.Toast("База восстановлена из резервной копии (не забудьте сохранить и подписать)"); }
        catch (Exception ex) { _main.Toast(ex.Message); }
    }

    [RelayCommand]
    private void GenerateKey()
    {
        var d = new SaveFileDialog { Filter = "PEM|*.pem", FileName = "cheatchecker-signing-private.pem", Title = "Куда сохранить ПРИВАТНЫЙ ключ (не в репозиторий!)" };
        if (d.ShowDialog() != true) return;
        var (priv, pub) = SignedJson.GenerateKeyPair();
        File.WriteAllText(d.FileName, priv);
        KeyInfo = "Публичный ключ (добавьте в signatures/trusted_public_keys.json и пересоберите приложение):\n" + pub;
        Clipboard.SetText(pub);
    }

    // ---------- Baseline Manager ----------
    [RelayCommand]
    private async Task BuildBaseline()
    {
        if (_integrity is null) return;
        var f = new OpenFolderDialog { Title = "Папка ЧИСТОЙ проверенной установки GTA V (на доверенной машине)" };
        if (f.ShowDialog() != true) return;
        var exe = new[] { "GTA5.exe", "GTA5_Enhanced.exe" }.Select(x => Path.Combine(f.FolderName, x)).FirstOrDefault(File.Exists);
        if (exe is null) { BaselineInfo = "В папке нет GTA5.exe / GTA5_Enhanced.exe"; return; }
        var inst = new GameInstallation
        {
            Game = "GTA V", InstallPath = f.FolderName,
            Edition = exe.EndsWith("Enhanced.exe", StringComparison.OrdinalIgnoreCase) ? "Enhanced" : "Legacy",
            GameVersion = System.Diagnostics.FileVersionInfo.GetVersionInfo(exe).FileVersion,
            Launcher = MessageBox.Show("Установка из Steam? (Нет — Rockstar/Epic/не указан)", "Лаунчер", MessageBoxButton.YesNo) == MessageBoxResult.Yes ? LauncherType.Steam : LauncherType.Unknown,
        };
        BaselineInfo = "Хеширование файлов… это может занять долгое время.";
        try
        {
            var progress = new Progress<string>(p => BaselineInfo = "Хеширование: " + p);
            var m = await Task.Run(() => _integrity.BuildBaselineAsync(inst, Actor, progress, CancellationToken.None));
            var d = new SaveFileDialog { Filter = "Manifest|*.json", FileName = m.ManifestId + ".json" };
            if (d.ShowDialog() != true) { BaselineInfo = "Отменено"; return; }
            var bytes = JsonSerializer.SerializeToUtf8Bytes(m, SignedJson.Options);
            File.WriteAllBytes(d.FileName, bytes);
            var k = new OpenFileDialog { Filter = "PEM|*.pem", Title = "Приватный ключ для подписи эталона" };
            if (k.ShowDialog() == true) File.WriteAllText(d.FileName + ".sig", SignedJson.Sign(bytes, File.ReadAllText(k.FileName)));
            BaselineInfo = $"Эталон {m.ManifestId}: {m.Files.Count} файлов. {(File.Exists(d.FileName + ".sig") ? "Подписан." : "НЕ подписан — сканер его не примет.")}\nРаспространяйте .json и .sig в папке manifests рядом с EXE или в %LocalAppData%\\CheatChecker\\manifests.";
        }
        catch (Exception ex) { BaselineInfo = "Ошибка: " + ex.Message; }
    }
}

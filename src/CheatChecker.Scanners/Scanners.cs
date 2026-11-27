using System.Diagnostics;
using CheatChecker.Core;
using CheatChecker.Correlation;
using CheatChecker.Windows;

namespace CheatChecker.Scanners;

internal static class Cov
{
    public static ModuleCoverage Start(string module) => new() { Module = module, Status = CoverageStatus.Completed };
}

public sealed class DiscoveryScanner(IGameDiscoveryService discovery, IManifestProvider manifests) : IScanner
{
    public string Name => ModuleNames.Discovery;
    public bool AppliesTo(InspectionMode mode) => true;

    public Task<ModuleCoverage> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var cov = Cov.Start(Name);
        var found = discovery.Discover().ToList();
        foreach (var p in ctx.Request.CustomPaths.Where(Directory.Exists))
            if (!found.Any(f => string.Equals(f.InstallPath, p, StringComparison.OrdinalIgnoreCase)) && GameDiscoveryService.GtaExecutables.Any(e => File.Exists(Path.Combine(p, e))))
                found.Add(new GameInstallation { Game = "GTA V", Edition = File.Exists(Path.Combine(p, "GTA5_Enhanced.exe")) ? "Enhanced" : "Legacy", InstallPath = p, DiscoverySource = "Выбрано вручную",
                    GameVersion = FileVersionInfo.GetVersionInfo(Path.Combine(p, File.Exists(Path.Combine(p, "GTA5.exe")) ? "GTA5.exe" : "GTA5_Enhanced.exe")).FileVersion });
        foreach (var f in found) f.ManifestAvailable = f.Game == "GTA V" && manifests.FindManifest(f) is not null;
        ctx.Installations.AddRange(found);
        ctx.Session.Installations = found;
        ctx.Session.GameVersion = found.FirstOrDefault(f => f.Game == "GTA V")?.GameVersion;
        cov.CheckedCount = found.Count;
        if (found.Count == 0) { cov.Status = CoverageStatus.Partial; cov.SkipReason = "Игровые установки не найдены в известных источниках лаунчеров"; }
        if (found.Count(f => f.Game == "GTA V") > 1) cov.Errors.Add("Обнаружено несколько установок GTA V — проверяются все.");
        return Task.FromResult(cov);
    }
}

public sealed class GameFilesScanner(FileFactsService facts, EvidenceFactory factory) : IScanner
{
    public const long MaxHashBytes = 512L * 1024 * 1024;
    private static readonly HashSet<string> ExecutableLike = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".asi", ".sys", ".ocx", ".cpl", ".scr", ".node" };

    public string Name => ModuleNames.GameFiles;
    public bool AppliesTo(InspectionMode mode) => mode is InspectionMode.Quick or InspectionMode.FullGame;

    public async Task<ModuleCoverage> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var cov = Cov.Start(Name);
        var roots = ctx.Installations.Where(i => i.Game is "GTA V" or "RAGE Multiplayer").ToList();
        if (roots.Count == 0) { cov.Status = CoverageStatus.Unavailable; cov.SkipReason = "Игровые директории не найдены"; return cov; }
        bool full = ctx.Request.Mode == InspectionMode.FullGame;
        foreach (var inst in roots)
        {
            var files = Enumerate(inst.InstallPath, full, cov);
            await ScanFiles(ctx, files, inst.InstallPath, cov, full, ct);
        }
        return cov;
    }

    internal async Task ScanFiles(ScanContext ctx, IEnumerable<string> files, string root, ModuleCoverage cov, bool hashNonPe, CancellationToken ct)
    {
        using var gate = new SemaphoreSlim(Math.Clamp(Environment.ProcessorCount / 2, 1, 4));
        var tasks = new List<Task>();
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            await gate.WaitAsync(ct);
            tasks.Add(Task.Run(async () =>
            {
                try
                {
                    long size; try { size = new FileInfo(file).Length; } catch { lock (cov) cov.SkippedCount++; return; }
                    bool pe = PeInspector.LooksLikePe(file) || ExecutableLike.Contains(Path.GetExtension(file));
                    if (size > MaxHashBytes || (!pe && !hashNonPe)) { lock (cov) { cov.SkippedCount++; cov.SkipReason = $"Не-PE файлы в быстром режиме и файлы > {MaxHashBytes / 1024 / 1024} МБ не хешируются"; } return; }
                    var f = await facts.GetAsync(file, ctx, ct);
                    if (f.Error is not null) { lock (cov) { cov.SkippedCount++; if (cov.Errors.Count < 50) cov.Errors.Add($"{Path.GetFileName(file)}: {f.Error}"); } return; }
                    factory.Create(ctx, f, Name, ArtifactType.GameFile, root, recordUnknown: f.IsPortableExecutable);
                    lock (cov) cov.CheckedCount++;
                    Interlocked.Increment(ref ctx.ProcessedObjects);
                    ctx.Progress.Report(new ScanProgress(Name, ctx.ProcessedObjects, 0, Path.GetFileName(file)));
                }
                finally { gate.Release(); }
            }, ct));
        }
        await Task.WhenAll(tasks);
        if (cov.SkippedCount > 0 && cov.Status == CoverageStatus.Completed) cov.Status = CoverageStatus.Partial;
    }

    internal static IEnumerable<string> Enumerate(string root, bool recursive, ModuleCoverage cov)
    {
        var opts = new EnumerationOptions { RecurseSubdirectories = recursive, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline, ReturnSpecialDirectories = false };
        try { return Directory.EnumerateFiles(root, "*", opts).ToList(); }
        catch (Exception ex) { cov.Status = CoverageStatus.AccessDenied; cov.Errors.Add($"{root}: {ex.Message}"); return []; }
    }
}

public sealed class CustomPathScanner(GameFilesScanner files) : IScanner
{
    public string Name => ModuleNames.Custom;
    public bool AppliesTo(InspectionMode mode) => mode == InspectionMode.Custom;

    public async Task<ModuleCoverage> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var cov = Cov.Start(Name);
        if (ctx.Request.CustomPaths.Count == 0) { cov.Status = CoverageStatus.Skipped; cov.SkipReason = "Пути не выбраны"; return cov; }
        foreach (var p in ctx.Request.CustomPaths)
        {
            if (File.Exists(p)) await files.ScanFiles(ctx, [p], Path.GetDirectoryName(p)!, cov, true, ct);
            else if (Directory.Exists(p)) await files.ScanFiles(ctx, GameFilesScanner.Enumerate(p, true, cov), p, cov, true, ct);
            else { cov.SkippedCount++; cov.Errors.Add($"Путь не найден: {p}"); }
        }
        return cov;
    }
}

public sealed class IntegrityScanner(IGameIntegrityService integrity, IManifestProvider manifests) : IScanner
{
    public string Name => ModuleNames.Integrity;
    public bool AppliesTo(InspectionMode mode) => mode is InspectionMode.Quick or InspectionMode.FullGame;

    public async Task<ModuleCoverage> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var cov = Cov.Start(Name);
        var gtas = ctx.Installations.Where(i => i.Game == "GTA V").ToList();
        if (gtas.Count == 0) { cov.Status = CoverageStatus.Unavailable; cov.SkipReason = "GTA V не обнаружена"; return cov; }
        foreach (var inst in gtas)
        {
            var m = manifests.FindManifest(inst);
            if (m is null) { cov.Status = CoverageStatus.Unavailable; cov.SkipReason = $"Эталон недоступен для {inst.Edition} {inst.GameVersion ?? "(версия не определена)"}"; continue; }
            cov.BaselineSource = $"{m.ManifestId} ({m.CreatedBy}, {m.CreatedAt:yyyy-MM-dd})";
            // Quick mode verifies only executables listed in the baseline; full mode verifies everything.
            var effective = ctx.Request.Mode == InspectionMode.FullGame ? m : new GameManifest
            {
                ManifestId = m.ManifestId, Edition = m.Edition, GameVersion = m.GameVersion, Launcher = m.Launcher, CreatedBy = m.CreatedBy, CreatedAt = m.CreatedAt,
                Files = m.Files.Where(f => f.RelativePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || f.RelativePath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)).ToList(),
            };
            var r = await integrity.CompareAsync(inst, effective, ct);
            cov.CheckedCount += r.CheckedFiles;
            cov.Errors.AddRange(r.Errors.Take(50));
            foreach (var mm in r.Mismatches)
            {
                if (ctx.Request.Mode != InspectionMode.FullGame && mm.Kind == ArtifactType.ExtraFile) continue;
                ctx.Evidence.Add(new Core.Evidence
                {
                    SessionId = ctx.Session.SessionId,
                    SourceModule = Name,
                    ArtifactType = mm.Kind,
                    Path = Path.Combine(inst.InstallPath, mm.RelativePath),
                    RelativePath = mm.RelativePath,
                    Sha256 = mm.ActualSha256,
                    Size = mm.ActualSize,
                    VerificationMethod = $"Сравнение с подписанным эталоном {m.ManifestId} (версия {m.GameVersion})",
                    Classification = mm.Kind == ArtifactType.ExtraFile ? Classification.ReviewRequired : Classification.ConfirmedGameModification,
                    Details = mm.ExpectedSha256 is null ? null : $"Ожидаемый SHA-256: {mm.ExpectedSha256}",
                    EvidenceLimitations = "Несоответствие эталону не означает автоматически использование чита.",
                });
            }
        }
        return cov;
    }
}

public sealed class ProcessModuleScanner(FileFactsService facts, EvidenceFactory factory) : IScanner
{
    public string Name => ModuleNames.Process;
    public bool AppliesTo(InspectionMode mode) => mode is InspectionMode.Quick or InspectionMode.FullGame or InspectionMode.Live;

    public async Task<ModuleCoverage> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var cov = Cov.Start(Name);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sw = Stopwatch.StartNew();
        bool live = ctx.Request.Mode == InspectionMode.Live;
        int rounds = 0;
        do
        {
            rounds++;
            var procs = GameProcessInspector.Inspect();
            if (procs.Count == 0 && rounds == 1) { cov.Status = CoverageStatus.Unavailable; cov.SkipReason = "Игровой процесс не запущен"; if (!live) return cov; }
            foreach (var p in procs)
            {
                ct.ThrowIfCancellationRequested();
                if (p.ExecutablePath is { } exe && seen.Add(exe))
                {
                    var f = await facts.GetAsync(exe, ctx, ct);
                    var e = factory.Create(ctx, f, Name, ArtifactType.ProcessImage, null, recordUnknown: true);
                    if (e is not null) e.Details = $"PID {p.Pid}, запущен {p.StartTime:u}, версия {p.FileVersion}";
                    cov.CheckedCount++;
                }
                if (!p.ModulesAvailable)
                {
                    if (cov.Status == CoverageStatus.Completed) cov.Status = CoverageStatus.AccessDenied;
                    var msg = $"{p.ProcessName} (PID {p.Pid}): {p.ModulesUnavailableReason}";
                    if (!cov.Errors.Contains(msg)) cov.Errors.Add(msg);
                    continue;
                }
                foreach (var m in p.Modules)
                {
                    if (!seen.Add(m.ModulePath)) continue;
                    var f = await facts.GetAsync(m.ModulePath, ctx, ct);
                    if (f.Error is not null) { cov.SkippedCount++; continue; }
                    factory.Create(ctx, f, Name, ArtifactType.LoadedModule, null, recordUnknown: !GameProcessInspector.IsWindowsSystemPath(m.ModulePath));
                    cov.CheckedCount++;
                    Interlocked.Increment(ref ctx.ProcessedObjects);
                    ctx.Progress.Report(new ScanProgress(Name, ctx.ProcessedObjects, 0, m.ModuleName));
                }
            }
            if (live && sw.Elapsed < ctx.Request.LiveObservation) await Task.Delay(TimeSpan.FromSeconds(5), ct);
        } while (live && sw.Elapsed < ctx.Request.LiveObservation);
        if (live) cov.BaselineSource = $"Время наблюдения: {sw.Elapsed:mm\\:ss}, опросов: {rounds}";
        if (cov.CheckedCount > 0 && cov.Status == CoverageStatus.Unavailable) cov.Status = CoverageStatus.Partial;
        return cov;
    }
}

public sealed class LogScanner : IScanner
{
    public string Name => ModuleNames.Logs;
    public bool AppliesTo(InspectionMode mode) => mode == InspectionMode.FullGame;

    public Task<ModuleCoverage> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var cov = Cov.Start(Name);
        int count = 0;
        foreach (var inst in ctx.Installations.Where(i => i.Game is "GTA V" or "RAGE Multiplayer"))
        {
            try
            {
                foreach (var log in Directory.EnumerateFiles(inst.InstallPath, "*.log", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                { count++; }
            }
            catch (Exception ex) { cov.Errors.Add(ex.Message); }
        }
        cov.CheckedCount = count;
        cov.Status = CoverageStatus.Partial;
        cov.SkipReason = "Формат игровых журналов RAGE MP/GTA V публично не документирован: учитывается только наличие журналов, содержимое не интерпретируется и не используется как доказательство.";
        return Task.FromResult(cov);
    }
}

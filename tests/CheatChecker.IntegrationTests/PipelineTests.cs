using CheatChecker.Core;
using CheatChecker.Correlation;
using CheatChecker.Scanners;
using CheatChecker.Signatures;
using CheatChecker.Storage;
using CheatChecker.Tests;
using CheatChecker.Windows;

namespace CheatChecker.IntegrationTests;

/// <summary>End-to-end pipeline on synthetic game directories. Real GTA V / RAGE MP must be tested separately on a game machine.</summary>
public class PipelineTests
{
    private sealed class FakeDiscovery(params GameInstallation[] items) : IGameDiscoveryService
    {
        public IReadOnlyList<GameInstallation> Discover() => items;
    }

    private sealed class FakeSignatures(SignatureDatabase db) : ISignatureProvider
    {
        public LoadedSignatureDatabase Load() => new(db, DatabaseTrust.SignedTrusted, "test", null);
    }

    private sealed class NoManifests : IManifestProvider
    {
        public GameManifest? FindManifest(GameInstallation installation) => null;
        public IReadOnlyList<GameManifest> All() => [];
    }

    private sealed class ThrowingScanner : IScanner
    {
        public string Name => "Сбойный модуль";
        public bool AppliesTo(InspectionMode mode) => true;
        public Task<ModuleCoverage> RunAsync(ScanContext context, CancellationToken ct) => throw new InvalidOperationException("boom");
    }

    private static ScanOrchestrator Build(IGameDiscoveryService discovery, SignatureDatabase db, bool addThrowing = false)
    {
        var engine = new SignatureEngine();
        var facts = new FileFactsService(new FileHashService(), new AuthenticodeVerifier());
        var factory = new EvidenceFactory(engine, new DetectionClassifier());
        var files = new GameFilesScanner(facts, factory);
        var manifests = new NoManifests();
        var scanners = new List<IScanner> { new DiscoveryScanner(discovery, manifests) };
        if (addThrowing) scanners.Add(new ThrowingScanner());
        scanners.Add(files);
        scanners.Add(new IntegrityScanner(new GameIntegrityService(new FileHashService()), manifests));
        scanners.Add(new ProcessModuleScanner(facts, factory));
        scanners.Add(new LogScanner());
        return new ScanOrchestrator(scanners, new FakeSignatures(db), engine, new EvidenceCollector(), new EvidenceCorrelator(), new ScanCoverageTracker());
    }

    private static readonly IProgress<ScanProgress> NoProgress = new Progress<ScanProgress>();

    [Fact]
    public async Task VerifiedSample_IsConfirmed_UnknownIsNot_RenamedStillMatches()
    {
        using var d = new TempDir();
        var sample = TestKit.FakePe(42);
        d.File("GTA5.exe", TestKit.FakePe(1));
        d.File("renamed_innocent_name.txt", sample);   // matched by hash regardless of name/extension
        d.File("cheat_menu.dll", TestKit.FakePe(43));   // suspicious NAME but unknown hash → must not be a detection
        var inst = new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = d.Path, GameVersion = "1.0" };
        var db = new SignatureDatabase { Signatures = { TestKit.VerifiedSig(TestKit.Sha(sample)) } };

        var s = await Build(new FakeDiscovery(inst), db).RunAsync(new ScanRequest { Mode = InspectionMode.FullGame }, NoProgress, default);

        var confirmed = Assert.Single(s.Findings, f => f.Classification == Classification.ConfirmedSignature);
        Assert.EndsWith("renamed_innocent_name.txt", confirmed.Path);
        Assert.Equal(UsageStatus.FilePresentOnly, confirmed.Usage);
        Assert.DoesNotContain(s.Findings, f => f.DisplayName == "cheat_menu.dll" && f.Classification != Classification.Unknown);
        Assert.Contains(s.Coverage, c => c.Module == ModuleNames.Integrity && c.Status == CoverageStatus.Unavailable);
    }

    [Fact]
    public async Task EmptyDatabase_ProducesNoDetections()
    {
        using var d = new TempDir();
        d.File("GTA5.exe", TestKit.FakePe(1)); d.File("a.dll", TestKit.FakePe(2));
        var s = await Build(new FakeDiscovery(new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = d.Path }), new SignatureDatabase())
            .RunAsync(new ScanRequest { Mode = InspectionMode.FullGame }, NoProgress, default);
        Assert.DoesNotContain(s.Findings, f => f.Classification is Classification.ConfirmedSignature or Classification.ConfirmedGameModification or Classification.PolicyViolation);
        Assert.Contains(s.Recommendations, r => r.Contains("подтверждённые сигнатуры отсутствуют"));
    }

    [Fact]
    public async Task NoGta_IsReportedHonestly()
    {
        var s = await Build(new FakeDiscovery(), new SignatureDatabase()).RunAsync(new ScanRequest { Mode = InspectionMode.Quick }, NoProgress, default);
        Assert.Contains(s.Coverage, c => c.Module == ModuleNames.GameFiles && c.Status == CoverageStatus.Unavailable);
        Assert.Contains(s.Recommendations, r => r.Contains("GTA V не обнаружена"));
        Assert.Empty(s.Findings);
    }

    [Fact]
    public async Task MultipleInstallations_AreAllScanned()
    {
        using var d1 = new TempDir(); using var d2 = new TempDir();
        var sample = TestKit.FakePe(77);
        d1.File("GTA5.exe", TestKit.FakePe(1)); d2.File("GTA5.exe", TestKit.FakePe(1)); d2.File("x.asi", sample);
        var disc = new FakeDiscovery(
            new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = d1.Path },
            new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = d2.Path });
        var s = await Build(disc, new SignatureDatabase { Signatures = { TestKit.VerifiedSig(TestKit.Sha(sample)) } })
            .RunAsync(new ScanRequest { Mode = InspectionMode.Quick }, NoProgress, default);
        Assert.Single(s.Findings, f => f.Classification == Classification.ConfirmedSignature);
        Assert.Contains(s.Coverage, c => c.Module == ModuleNames.Discovery && c.Errors.Any(e => e.Contains("несколько установок")));
    }

    [Fact]
    public async Task FailingScanner_IsIsolated()
    {
        using var d = new TempDir();
        d.File("GTA5.exe", TestKit.FakePe(1));
        var s = await Build(new FakeDiscovery(new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = d.Path }), new SignatureDatabase(), addThrowing: true)
            .RunAsync(new ScanRequest { Mode = InspectionMode.Quick }, NoProgress, default);
        Assert.Contains(s.Coverage, c => c.Module == "Сбойный модуль" && c.Status == CoverageStatus.Error);
        Assert.Contains(s.Coverage, c => c.Module == ModuleNames.GameFiles && c.Status is CoverageStatus.Completed or CoverageStatus.Partial);
    }

    [Fact]
    public async Task Cancellation_ProducesPartialCancelledSession()
    {
        using var d = new TempDir();
        for (int i = 0; i < 50; i++) d.File($"f{i}.dll", TestKit.FakePe(i, 200_000));
        using var cts = new CancellationTokenSource(); cts.Cancel();
        var s = await Build(new FakeDiscovery(new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = d.Path }), new SignatureDatabase())
            .RunAsync(new ScanRequest { Mode = InspectionMode.FullGame }, NoProgress, cts.Token);
        Assert.True(s.Cancelled);
        Assert.Contains(s.Coverage, c => c.Status == CoverageStatus.Cancelled);
    }

    [Fact]
    public async Task InaccessibleDirectory_DoesNotCrash()
    {
        var missing = Path.Combine(Path.GetTempPath(), "cc-missing-" + Guid.NewGuid());
        var s = await Build(new FakeDiscovery(new GameInstallation { Game = "GTA V", Edition = "Legacy", InstallPath = missing }), new SignatureDatabase())
            .RunAsync(new ScanRequest { Mode = InspectionMode.FullGame }, NoProgress, default);
        Assert.Contains(s.Coverage, c => c.Module == ModuleNames.GameFiles && c.Status == CoverageStatus.AccessDenied);
    }

    [Fact]
    public void ProcessInspector_RunsWithoutElevation()
    {
        var list = GameProcessInspector.Inspect(); // no game on CI → empty, must not throw
        Assert.NotNull(list);
    }

    [Fact]
    public void RealDiscovery_DoesNotThrow()
    {
        var found = new GameDiscoveryService().Discover();
        Assert.NotNull(found);
    }

    [Fact]
    public void SqliteRepository_RoundTrip()
    {
        using var d = new TempDir();
        var repo = new SqliteCaseRepository(Path.Combine(d.Path, "cases.db"));
        var s = new ScanSession { Case = new CaseInfo { CaseId = "K1", StaticId = "5" }, StartedUtc = DateTimeOffset.UtcNow };
        repo.Save(s);
        Assert.Equal("K1", repo.Get(s.SessionId)!.Case.CaseId);
        Assert.Single(repo.ListByCase("K1"));
        Assert.Single(repo.ListRecent(10));
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
    }
}

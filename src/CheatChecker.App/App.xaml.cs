using System.Net.Http;
using System.Windows;
using System.Windows.Threading;
using CheatChecker.Core;
using CheatChecker.Correlation;
using CheatChecker.Reporting;
using CheatChecker.Scanners;
using CheatChecker.Signatures;
using CheatChecker.Storage;
using CheatChecker.Windows;
using Microsoft.Extensions.DependencyInjection;

namespace CheatChecker.App;

public partial class App : Application
{
    public static IServiceProvider Services { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += OnUnhandled;
        var sc = new ServiceCollection();
        sc.AddSingleton<IFileHashService, FileHashService>();
        sc.AddSingleton<IAuthenticodeVerifier, AuthenticodeVerifier>();
        sc.AddSingleton<GameDiscoveryService>();
        sc.AddSingleton<IGameDiscoveryService>(sp => sp.GetRequiredService<GameDiscoveryService>());
        sc.AddSingleton<FileFactsService>();
        sc.AddSingleton<ISignatureProvider, SignatureProvider>();
        sc.AddSingleton<ISignatureVerifier, SignatureEngine>();
        sc.AddSingleton<IManifestProvider, ManifestProvider>();
        sc.AddSingleton<IDetectionClassifier, DetectionClassifier>();
        sc.AddSingleton<IEvidenceCollector, EvidenceCollector>();
        sc.AddSingleton<IEvidenceCorrelator, EvidenceCorrelator>();
        sc.AddSingleton<IScanCoverageTracker, ScanCoverageTracker>();
        sc.AddSingleton<GameIntegrityService>();
        sc.AddSingleton<IGameIntegrityService>(sp => sp.GetRequiredService<GameIntegrityService>());
        sc.AddSingleton<EvidenceFactory>();
        sc.AddSingleton<GameFilesScanner>();
        sc.AddSingleton<IScanner, DiscoveryScanner>();
        sc.AddSingleton<IScanner>(sp => sp.GetRequiredService<GameFilesScanner>());
        sc.AddSingleton<IScanner, CustomPathScanner>();
        sc.AddSingleton<IScanner, IntegrityScanner>();
        sc.AddSingleton<IScanner, ProcessModuleScanner>();
        sc.AddSingleton<IScanner, LogScanner>();
        sc.AddSingleton<ScanOrchestrator>();
        sc.AddSingleton(new HttpClient { Timeout = TimeSpan.FromSeconds(20) });
        sc.AddSingleton<VirusTotalClient>();
        sc.AddSingleton<IReportExporter, HtmlReportExporter>();
        sc.AddSingleton<IReportExporter, JsonReportExporter>();
        sc.AddSingleton<IReportExporter, TxtReportExporter>();
        sc.AddSingleton<ICaseRepository>(_ =>
        {
            try { return new SqliteCaseRepository(); }
            catch { return new InMemoryCaseRepository(); }
        });
        sc.AddSingleton<SignatureAdminService>();
        sc.AddSingleton<MainViewModel>();
        Services = sc.BuildServiceProvider();

        base.OnStartup(e);
        var w = new MainWindow { DataContext = Services.GetRequiredService<MainViewModel>() };
        w.Show();
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        try
        {
            var dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CheatChecker", "logs");
            System.IO.Directory.CreateDirectory(dir);
            System.IO.File.AppendAllText(System.IO.Path.Combine(dir, "errors.log"), $"{DateTime.UtcNow:O} {e.Exception}\n");
        }
        catch { }
        MessageBox.Show("Произошла ошибка: " + e.Exception.Message, "CheatChecker", MessageBoxButton.OK, MessageBoxImage.Warning);
        e.Handled = true;
    }
}

internal sealed class InMemoryCaseRepository : ICaseRepository
{
    private readonly List<ScanSession> _items = new();
    public void Save(ScanSession s) { _items.RemoveAll(x => x.SessionId == s.SessionId); _items.Add(s); }
    public IReadOnlyList<ScanSession> ListByCase(string caseId) => _items.Where(s => s.Case.CaseId == caseId).ToList();
    public IReadOnlyList<CaseSummary> ListRecent(int max) => _items.OrderByDescending(s => s.StartedUtc).Take(max)
        .Select(s => new CaseSummary(s.SessionId, s.Case.CaseId, s.Case.StaticId, s.StartedUtc, s.Findings.Count(f => f.Classification == Classification.ConfirmedSignature))).ToList();
    public ScanSession? Get(Guid id) => _items.FirstOrDefault(s => s.SessionId == id);
}

using System.Diagnostics;
using CheatChecker.Core;
using CheatChecker.Correlation;

namespace CheatChecker.Scanners;

/// <summary>Runs the scanners for a mode, isolates failures per module, correlates and annotates results.</summary>
public sealed class ScanOrchestrator(
    IEnumerable<IScanner> scanners,
    ISignatureProvider signatureProvider,
    ISignatureVerifier signatureEngine,
    IEvidenceCollector collector,
    IEvidenceCorrelator correlator,
    IScanCoverageTracker coverage)
{
    public static string AppVersion => typeof(ScanOrchestrator).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    public LoadedSignatureDatabase LoadDatabase()
    {
        var db = signatureProvider.Load();
        signatureEngine.Use(db.Database);
        return db;
    }

    public async Task<ScanSession> RunAsync(ScanRequest request, IProgress<ScanProgress> progress, CancellationToken ct)
    {
        collector.Clear(); coverage.Clear();
        var session = new ScanSession { Mode = request.Mode, Case = request.Case, StartedUtc = DateTimeOffset.UtcNow, AppVersion = AppVersion };
        var ctx = new ScanContext { Request = request, Session = session, Evidence = collector, Progress = progress };

        var sigSw = Stopwatch.StartNew();
        var db = LoadDatabase();
        session.DatabaseVersion = db.Database.DatabaseVersion;
        session.DatabaseTrust = db.Trust;
        session.VerifiedSignatureCount = signatureEngine.ActiveCount;
        coverage.Record(new ModuleCoverage
        {
            Module = ModuleNames.Signatures,
            Status = db.Trust is DatabaseTrust.SignedTrusted or DatabaseTrust.UnsignedEmpty ? CoverageStatus.Completed : CoverageStatus.Error,
            CheckedCount = db.Database.Signatures.Count,
            SignatureCount = signatureEngine.ActiveCount,
            SkippedCount = db.Database.Signatures.Count - signatureEngine.ActiveCount,
            SkipReason = db.Database.Signatures.Count > signatureEngine.ActiveCount ? "Неподтверждённые/отозванные записи не используются как доказательства" : null,
            BaselineSource = db.Message,
            Duration = sigSw.Elapsed,
        });

        foreach (var scanner in scanners.Where(s => s.AppliesTo(request.Mode)))
        {
            if (ct.IsCancellationRequested) { coverage.Record(new ModuleCoverage { Module = scanner.Name, Status = CoverageStatus.Cancelled }); continue; }
            progress.Report(new ScanProgress(scanner.Name, ctx.ProcessedObjects, 0, null));
            var sw = Stopwatch.StartNew();
            ModuleCoverage cov;
            try { cov = await scanner.RunAsync(ctx, ct); }
            catch (OperationCanceledException) { cov = new ModuleCoverage { Module = scanner.Name, Status = CoverageStatus.Cancelled }; session.Cancelled = true; }
            catch (Exception ex) { cov = new ModuleCoverage { Module = scanner.Name, Status = CoverageStatus.Error, Errors = { ex.GetType().Name + ": " + ex.Message } }; }
            cov.Duration = sw.Elapsed;
            cov.SignatureCount = signatureEngine.ActiveCount;
            coverage.Record(cov);
        }
        session.Cancelled |= ct.IsCancellationRequested;

        session.Findings = correlator.Correlate(collector.Snapshot()).ToList();
        foreach (var f in session.Findings)
        {
            AdminAssistant.Annotate(f);
            if (f.SignatureId is not null)
            {
                var s = signatureEngine.ActiveSignatures.FirstOrDefault(x => x.SignatureId == f.SignatureId);
                f.SignatureName = s?.DisplayName; f.SignatureSourceUrl = s?.SourceUrl;
            }
        }
        session.Coverage = coverage.Snapshot().ToList();
        session.FinishedUtc = DateTimeOffset.UtcNow;
        session.Recommendations = AdminAssistant.SessionRecommendations(session);
        return session;
    }
}

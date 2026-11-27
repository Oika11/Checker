using System.Collections.Concurrent;

namespace CheatChecker.Core;

public interface IFileHashService
{
    Task<string> ComputeSha256Async(string path, CancellationToken ct);
}

public sealed record AuthenticodeResult(AuthenticodeStatus Status, string? Publisher, IReadOnlyList<string> CertificateChain, string Detail);

public interface IAuthenticodeVerifier
{
    AuthenticodeResult Verify(string path);
}

public interface IGameDiscoveryService
{
    IReadOnlyList<GameInstallation> Discover();
}

public sealed record IntegrityMismatch(string RelativePath, ArtifactType Kind, string? ExpectedSha256, string? ActualSha256, long? ActualSize);
public sealed record IntegrityResult(bool BaselineAvailable, string? ManifestId, int CheckedFiles, IReadOnlyList<IntegrityMismatch> Mismatches, IReadOnlyList<string> Errors);

public interface IGameIntegrityService
{
    Task<IntegrityResult> CompareAsync(GameInstallation installation, GameManifest? manifest, CancellationToken ct);
}

public interface IManifestProvider
{
    GameManifest? FindManifest(GameInstallation installation);
    IReadOnlyList<GameManifest> All();
}

public interface ISignatureProvider
{
    LoadedSignatureDatabase Load();
}

public interface ISignatureVerifier
{
    void Use(SignatureDatabase db);
    int ActiveCount { get; }
    IReadOnlyList<SignatureEntry> ActiveSignatures { get; }
    SignatureEntry? MatchVerified(string sha256, long? size);
    AllowRule? MatchAllow(string sha256);
}

public interface IEvidenceCollector
{
    void Add(Evidence evidence);
    IReadOnlyList<Evidence> Snapshot();
    void Clear();
}

public interface IEvidenceCorrelator
{
    IReadOnlyList<Finding> Correlate(IReadOnlyList<Evidence> evidence);
}

public sealed record DetectionInput(
    SignatureEntry? VerifiedSignatureMatch,
    AllowRule? AllowMatch,
    bool? BaselineMatch,
    bool PolicyViolationVerified);

public interface IDetectionClassifier
{
    Classification Classify(DetectionInput input);
}

public interface IScanner
{
    string Name { get; }
    bool AppliesTo(InspectionMode mode);
    Task<ModuleCoverage> RunAsync(ScanContext context, CancellationToken ct);
}

public interface IScanCoverageTracker
{
    void Record(ModuleCoverage coverage);
    IReadOnlyList<ModuleCoverage> Snapshot();
    void Clear();
}

public sealed class ReportOptions
{
    public bool AnonymizePaths { get; set; } = true;
    public bool OnlySelectedFindings { get; set; } = true;
    public bool IncludeNonConfirmed { get; set; }
}

public interface IReportExporter
{
    string Format { get; }
    string FileExtension { get; }
    string Export(ScanSession session, ReportOptions options);
}

public sealed record CaseSummary(Guid SessionId, string CaseId, string StaticId, DateTimeOffset Started, int ConfirmedCount);

public interface ICaseRepository
{
    void Save(ScanSession session);
    IReadOnlyList<ScanSession> ListByCase(string caseId);
    IReadOnlyList<CaseSummary> ListRecent(int max);
    ScanSession? Get(Guid sessionId);
}

public sealed class ScanContext
{
    public required ScanRequest Request { get; init; }
    public required ScanSession Session { get; init; }
    public required IEvidenceCollector Evidence { get; init; }
    public required IProgress<ScanProgress> Progress { get; init; }
    public List<GameInstallation> Installations { get; } = new();
    public ConcurrentDictionary<string, FileFacts> FileCache { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int ProcessedObjects;
}

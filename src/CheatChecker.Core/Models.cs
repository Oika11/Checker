using System.Text.Json.Serialization;

namespace CheatChecker.Core;

public sealed class SignatureEntry
{
    public string SignatureId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long? FileSize { get; set; }
    public string Category { get; set; } = "";
    public string Game { get; set; } = "GTA V";
    public List<string> SupportedVersions { get; set; } = new();
    public string SourceUrl { get; set; } = "";
    public string EvidenceReference { get; set; } = "";
    public string VerificationMethod { get; set; } = "";
    public string VerifiedBy { get; set; } = "";
    public DateTimeOffset? VerifiedAt { get; set; }
    public DateTimeOffset? LastReviewedAt { get; set; }
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public SignatureStatus Status { get; set; } = SignatureStatus.Draft;
    public string ServerPolicyReference { get; set; } = "";
    public string FalsePositiveNotes { get; set; } = "";
    public int Revision { get; set; } = 1;
    public string? RevocationReason { get; set; }
}

public sealed class AllowRule
{
    public string RuleId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Provenance { get; set; } = "";
    public string VerifiedBy { get; set; } = "";
    public DateTimeOffset? VerifiedAt { get; set; }
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public SignatureStatus Status { get; set; } = SignatureStatus.Draft;
}

public sealed class SignatureHistoryEntry
{
    public DateTimeOffset At { get; set; }
    public string Actor { get; set; } = "";
    public string Action { get; set; } = "";
    public string TargetId { get; set; } = "";
    public string Details { get; set; } = "";
}

public sealed class SignatureDatabase
{
    public const int CurrentSchema = 1;
    public int SchemaVersion { get; set; } = CurrentSchema;
    public string DatabaseVersion { get; set; } = "0.0.0";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ValidUntil { get; set; }
    public bool IsTestDatabase { get; set; }
    public List<SignatureEntry> Signatures { get; set; } = new();
    public List<AllowRule> Allowlist { get; set; } = new();
    public List<SignatureHistoryEntry> History { get; set; } = new();
}

public sealed record LoadedSignatureDatabase(SignatureDatabase Database, DatabaseTrust Trust, string Message, string? SourcePath);

public sealed class GameInstallation
{
    public string Game { get; set; } = "";
    public string Edition { get; set; } = "";
    public string InstallPath { get; set; } = "";
    public string? GameVersion { get; set; }
    public string? ClientVersion { get; set; }
    public LauncherType Launcher { get; set; }
    public string DiscoverySource { get; set; } = "";
    public bool IsRunning { get; set; }
    public bool ManifestAvailable { get; set; }
}

public sealed class ManifestEntry
{
    public string RelativePath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public string? FileVersion { get; set; }
}

public sealed class GameManifest
{
    public int SchemaVersion { get; set; } = 1;
    public string ManifestId { get; set; } = "";
    public string Game { get; set; } = "GTA V";
    public string Edition { get; set; } = "";
    public string GameVersion { get; set; } = "";
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public LauncherType Launcher { get; set; }
    public string? ClientVersion { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public List<ManifestEntry> Files { get; set; } = new();
}

public sealed class FileFacts
{
    public string FullPath { get; set; } = "";
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public string? FileVersion { get; set; }
    public string? Publisher { get; set; }
    public AuthenticodeStatus Authenticode { get; set; } = AuthenticodeStatus.VerificationUnavailable;
    public bool IsPortableExecutable { get; set; }
    public DateTime? CreatedUtc { get; set; }
    public DateTime? ModifiedUtc { get; set; }
    public string? Error { get; set; }
}

public sealed class Evidence
{
    public string EvidenceId { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public Guid SessionId { get; set; }
    public string SourceModule { get; set; } = "";
    public ArtifactType ArtifactType { get; set; }
    public string Path { get; set; } = "";
    public string? RelativePath { get; set; }
    public string? Sha256 { get; set; }
    public long? Size { get; set; }
    public string? Publisher { get; set; }
    public AuthenticodeStatus? Authenticode { get; set; }
    public DateTimeOffset ObservationTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? SourceTimestamp { get; set; }
    public string? SourceTimestampMeaning { get; set; }
    public string? SignatureId { get; set; }
    public string? VerificationMethod { get; set; }
    public Classification Classification { get; set; } = Classification.Unknown;
    public List<string> RelatedEvidenceIds { get; set; } = new();
    public string EvidenceLimitations { get; set; } = "";
    public string? Details { get; set; }
}

public sealed class Finding
{
    public string FindingId { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string DisplayName { get; set; } = "";
    public string Path { get; set; } = "";
    public string? Sha256 { get; set; }
    public Classification Classification { get; set; }
    public UsageStatus Usage { get; set; }
    public string? SignatureId { get; set; }
    public string? SignatureSourceUrl { get; set; }
    public string? SignatureName { get; set; }
    public string Explanation { get; set; } = "";
    public string Recommendation { get; set; } = "";
    public List<Evidence> Evidence { get; set; } = new();
    public bool IncludeInReport { get; set; } = true;
    public bool MarkedFalsePositive { get; set; }
    public string? ExclusionReason { get; set; }
    public string? InspectorNote { get; set; }
}

public sealed class ModuleCoverage
{
    public string Module { get; set; } = "";
    public CoverageStatus Status { get; set; }
    public int CheckedCount { get; set; }
    public int SkippedCount { get; set; }
    public string? SkipReason { get; set; }
    public TimeSpan Duration { get; set; }
    public string? BaselineSource { get; set; }
    public int SignatureCount { get; set; }
    public List<string> Errors { get; set; } = new();
}

public sealed class CaseInfo
{
    public string CaseId { get; set; } = "";
    public string StaticId { get; set; } = "";
    public string Nickname { get; set; } = "";
    public string Server { get; set; } = "";
    public string Inspector { get; set; } = "";
    public string Reason { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Decision { get; set; } = "";
}

public sealed class ScanSession
{
    public Guid SessionId { get; set; } = Guid.NewGuid();
    public string AppVersion { get; set; } = "";
    public InspectionMode Mode { get; set; }
    public CaseInfo Case { get; set; } = new();
    public DateTimeOffset StartedUtc { get; set; }
    public DateTimeOffset? FinishedUtc { get; set; }
    public string? GameVersion { get; set; }
    public string? DatabaseVersion { get; set; }
    public int VerifiedSignatureCount { get; set; }
    public DatabaseTrust DatabaseTrust { get; set; }
    public List<GameInstallation> Installations { get; set; } = new();
    public List<Finding> Findings { get; set; } = new();
    public List<ModuleCoverage> Coverage { get; set; } = new();
    public List<string> Recommendations { get; set; } = new();
    public bool Cancelled { get; set; }
}

public sealed class ScanRequest
{
    public InspectionMode Mode { get; set; }
    public CaseInfo Case { get; set; } = new();
    public List<string> CustomPaths { get; set; } = new();
    public TimeSpan LiveObservation { get; set; } = TimeSpan.FromSeconds(30);
}

public sealed record ScanProgress(string CurrentModule, int ProcessedObjects, int ConfirmedFindings, string? Message);

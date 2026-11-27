using CheatChecker.Core;
using CheatChecker.Correlation;
using CheatChecker.Signatures;
using CheatChecker.Tests;

namespace CheatChecker.UnitTests;

public class SignatureEngineTests
{
    private static SignatureEngine Engine(params SignatureEntry[] sigs) { var e = new SignatureEngine(); e.Use(new SignatureDatabase { Signatures = sigs.ToList() }); return e; }

    [Fact]
    public void ExactVerifiedHash_Matches()
    {
        var sha = TestKit.Sha(TestKit.FakePe(1));
        Assert.NotNull(Engine(TestKit.VerifiedSig(sha)).MatchVerified(sha, null));
    }

    [Fact]
    public void DifferentHash_DoesNotMatch()
    {
        var e = Engine(TestKit.VerifiedSig(TestKit.Sha(TestKit.FakePe(1))));
        Assert.Null(e.MatchVerified(TestKit.Sha(TestKit.FakePe(2)), null));
    }

    [Fact]
    public void SizeMismatch_DoesNotMatch()
    {
        var sha = TestKit.Sha(TestKit.FakePe(1));
        Assert.Null(Engine(TestKit.VerifiedSig(sha, size: 4096)).MatchVerified(sha, 999));
    }

    [Theory]
    [InlineData(SignatureStatus.Draft)]
    [InlineData(SignatureStatus.PendingReview)]
    [InlineData(SignatureStatus.Rejected)]
    [InlineData(SignatureStatus.Revoked)]
    public void NonVerifiedStatuses_NeverMatch(SignatureStatus status)
    {
        var sha = TestKit.Sha(TestKit.FakePe(1));
        var s = TestKit.VerifiedSig(sha); s.Status = status;
        Assert.Null(Engine(s).MatchVerified(sha, null));
    }

    [Fact]
    public void VerifiedWithoutProvenance_IsIgnored()
    {
        var sha = TestKit.Sha(TestKit.FakePe(1));
        var s = TestKit.VerifiedSig(sha); s.SourceUrl = ""; s.EvidenceReference = "";
        var e = Engine(s);
        Assert.Equal(0, e.ActiveCount);
        Assert.Null(e.MatchVerified(sha, null));
    }

    [Fact]
    public void InvalidShaFormat_IsIgnored()
    {
        var s = TestKit.VerifiedSig("not-a-hash");
        Assert.Equal(0, Engine(s).ActiveCount);
    }

    [Fact]
    public void EmptyDatabase_HasNoActiveSignatures() => Assert.Equal(0, Engine().ActiveCount);
}

public class ClassifierTests
{
    private readonly DetectionClassifier _c = new();
    private static readonly SignatureEntry Sig = TestKit.VerifiedSig(new string('a', 64));
    private static readonly AllowRule Allow = new() { RuleId = "A1", Sha256 = new string('a', 64), Provenance = "x", VerifiedBy = "x", VerifiedAt = DateTimeOffset.UtcNow, Status = SignatureStatus.Verified };

    [Fact] public void Signature_IsConfirmed() => Assert.Equal(Classification.ConfirmedSignature, _c.Classify(new(Sig, null, null, false)));
    [Fact] public void AllowAndSignatureConflict_GoesToReview() => Assert.Equal(Classification.ReviewRequired, _c.Classify(new(Sig, Allow, null, false)));
    [Fact] public void BaselineAndSignatureConflict_GoesToReview() => Assert.Equal(Classification.ReviewRequired, _c.Classify(new(Sig, null, true, false)));
    [Fact] public void NoFacts_IsUnknown() => Assert.Equal(Classification.Unknown, _c.Classify(new(null, null, null, false)));
    [Fact] public void BaselineMismatch_IsModificationNotSignature() => Assert.Equal(Classification.ConfirmedGameModification, _c.Classify(new(null, null, false, false)));
    [Fact] public void AllowOnly_IsLegitimate() => Assert.Equal(Classification.VerifiedLegitimate, _c.Classify(new(null, Allow, null, false)));
}

public class CorrelatorTests
{
    [Fact]
    public void SameFileFromDiskAndModuleList_IsOneFindingWithTwoEvidence()
    {
        var sha = new string('b', 64);
        var ev = new List<Evidence>
        {
            new() { SourceModule = "files", ArtifactType = ArtifactType.GameFile, Path = @"C:\g\x.dll", Sha256 = sha, Classification = Classification.ConfirmedSignature, SignatureId = "S1" },
            new() { SourceModule = "proc", ArtifactType = ArtifactType.LoadedModule, Path = @"C:\g\x.dll", Sha256 = sha, Classification = Classification.ConfirmedSignature, SignatureId = "S1" },
        };
        var f = Assert.Single(new EvidenceCorrelator().Correlate(ev));
        Assert.Equal(2, f.Evidence.Count);
        Assert.Equal(UsageStatus.LoadedDuringInspection, f.Usage);
        Assert.Single(f.Evidence[0].RelatedEvidenceIds);
    }

    [Fact]
    public void RepeatedObservationFromSameSource_IsDeduplicated()
    {
        var sha = new string('c', 64);
        var ev = Enumerable.Range(0, 5).Select(_ => new Evidence { SourceModule = "proc", ArtifactType = ArtifactType.LoadedModule, Path = @"C:\a.dll", Sha256 = sha }).ToList();
        Assert.Single(Assert.Single(new EvidenceCorrelator().Correlate(ev)).Evidence);
    }

    [Fact]
    public void FileOnDiskOnly_UsageNotClaimed()
    {
        var f = Assert.Single(new EvidenceCorrelator().Correlate([new Evidence { SourceModule = "files", ArtifactType = ArtifactType.GameFile, Path = "x", Sha256 = new string('d', 64), Classification = Classification.ConfirmedSignature }]));
        Assert.Equal(UsageStatus.FilePresentOnly, f.Usage);
        AdminAssistant.Annotate(f);
        Assert.Contains("Использование в игровой сессии не установлено", f.Recommendation);
    }

    [Fact]
    public void SameNameDifferentContent_AreSeparateFindings()
    {
        var ev = new List<Evidence>
        {
            new() { SourceModule = "files", ArtifactType = ArtifactType.GameFile, Path = @"C:\a\mod.dll", Sha256 = new string('1', 64), Classification = Classification.ConfirmedSignature },
            new() { SourceModule = "files", ArtifactType = ArtifactType.GameFile, Path = @"C:\b\mod.dll", Sha256 = new string('2', 64), Classification = Classification.Unknown },
        };
        var fs = new EvidenceCorrelator().Correlate(ev);
        Assert.Equal(2, fs.Count);
        Assert.Single(fs, f => f.Classification == Classification.ConfirmedSignature);
    }
}

public class AssistantTests
{
    [Fact]
    public void EmptyDatabase_RecommendationIsHonest()
    {
        var s = new ScanSession { VerifiedSignatureCount = 0 };
        var r = AdminAssistant.SessionRecommendations(s);
        Assert.Contains(r, x => x.Contains("подтверждённые сигнатуры отсутствуют"));
        Assert.Contains(r, x => x.Contains("совпадений с подтверждёнными сигнатурами не обнаружено"));
        Assert.DoesNotContain(r, x => x.Contains("чист", StringComparison.OrdinalIgnoreCase));
    }
}

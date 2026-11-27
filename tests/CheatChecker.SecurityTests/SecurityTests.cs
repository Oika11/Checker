using System.Text.Json;
using CheatChecker.Core;
using CheatChecker.Signatures;
using CheatChecker.Tests;

namespace CheatChecker.SecurityTests;

public class SignatureDatabaseTrustTests
{
    [Fact]
    public void SignedDatabase_WithTrustedKey_IsAccepted()
    {
        using var d = new TempDir();
        var (priv, pub) = TestKit.Key();
        var path = TestKit.WriteDb(d, new SignatureDatabase { DatabaseVersion = "1", Signatures = { TestKit.VerifiedSig(new string('a', 64)) } }, priv);
        var r = SignatureProvider.LoadFile(path, [pub]);
        Assert.Equal(DatabaseTrust.SignedTrusted, r.Trust);
    }

    [Fact]
    public void UnsignedDatabase_WithVerifiedEntries_IsRejected()
    {
        using var d = new TempDir();
        var path = TestKit.WriteDb(d, new SignatureDatabase { Signatures = { TestKit.VerifiedSig(new string('a', 64)) } }, null);
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, []).Trust);
    }

    [Fact]
    public void EditedJsonAfterSigning_IsRejected()
    {
        using var d = new TempDir();
        var (priv, pub) = TestKit.Key();
        var path = TestKit.WriteDb(d, new SignatureDatabase { DatabaseVersion = "1" }, priv);
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"Signatures\": []", "\"Signatures\": [{\"SignatureId\":\"X\",\"Sha256\":\"" + new string('b', 64) + "\",\"Status\":\"Verified\"}]"));
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, [pub]).Trust);
    }

    [Fact]
    public void SignatureFromUntrustedKey_IsRejected()
    {
        using var d = new TempDir();
        var (priv, _) = TestKit.Key();
        var (_, otherPub) = TestKit.Key();
        var path = TestKit.WriteDb(d, new SignatureDatabase(), priv);
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, [otherPub]).Trust);
    }

    [Fact]
    public void TestDatabase_IsRejectedInProduction()
    {
        using var d = new TempDir();
        var (priv, pub) = TestKit.Key();
        var path = TestKit.WriteDb(d, new SignatureDatabase { IsTestDatabase = true }, priv);
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, [pub]).Trust);
    }

    [Fact]
    public void CorruptedJson_IsRejected()
    {
        using var d = new TempDir();
        var path = d.File("production.json", "{ broken");
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, []).Trust);
    }

    [Fact]
    public void WrongSchema_IsRejected()
    {
        using var d = new TempDir();
        var path = TestKit.WriteDb(d, new SignatureDatabase { SchemaVersion = 99 }, null);
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, []).Trust);
    }

    [Fact]
    public void OversizedJson_IsRejected()
    {
        using var d = new TempDir();
        var path = d.File("production.json", new byte[SignedJson.MaxJsonBytes + 1]);
        Assert.Equal(DatabaseTrust.Rejected, SignatureProvider.LoadFile(path, []).Trust);
    }

    [Fact]
    public void MissingDatabase_IsReportedAsMissing()
    {
        var p = new SignatureProvider([Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json")], []) { IncludeEmbedded = false };
        Assert.Equal(DatabaseTrust.Missing, p.Load().Trust);
    }

    [Fact]
    public void UnsignedNewerDatabase_CannotDisplaceSigned()
    {
        using var d1 = new TempDir(); using var d2 = new TempDir();
        var (priv, pub) = TestKit.Key();
        var signed = TestKit.WriteDb(d1, new SignatureDatabase { DatabaseVersion = "2026.01", Signatures = { TestKit.VerifiedSig(new string('a', 64)) } }, priv);
        var unsigned = TestKit.WriteDb(d2, new SignatureDatabase { DatabaseVersion = "2099.99" }, null);
        var r = new SignatureProvider([unsigned, signed], [pub]) { IncludeEmbedded = false }.Load();
        Assert.Equal(DatabaseTrust.SignedTrusted, r.Trust);
        Assert.Equal("2026.01", r.Database.DatabaseVersion);
    }

    [Fact]
    public void TamperedManifest_IsRejected()
    {
        using var d = new TempDir();
        var (priv, pub) = TestKit.Key();
        var m = new GameManifest { ManifestId = "m", Edition = "Legacy", GameVersion = "1.0", Files = { new ManifestEntry { RelativePath = "GTA5.exe", Sha256 = new string('a', 64), Size = 1 } } };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(m, SignedJson.Options);
        var path = d.File("m.json", bytes);
        File.WriteAllText(path + ".sig", SignedJson.Sign(bytes, priv));
        Assert.NotNull(ManifestProvider.TryLoad(path, [pub], out _));
        File.WriteAllText(path, File.ReadAllText(path).Replace(new string('a', 64), new string('b', 64)));
        Assert.Null(ManifestProvider.TryLoad(path, [pub], out _));
    }

    [Fact]
    public void UnsignedManifest_IsIgnored()
    {
        using var d = new TempDir();
        var path = d.File("m.json", JsonSerializer.SerializeToUtf8Bytes(new GameManifest { GameVersion = "1" }, SignedJson.Options));
        Assert.Null(ManifestProvider.TryLoad(path, [], out var msg));
        Assert.Contains("нет подписи", msg);
    }

    [Fact]
    public void ManifestWithPathTraversal_IsRejected()
    {
        using var d = new TempDir();
        var (priv, pub) = TestKit.Key();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new GameManifest { GameVersion = "1", Files = { new ManifestEntry { RelativePath = @"..\..\Windows\x.dll", Sha256 = new string('a', 64) } } }, SignedJson.Options);
        var path = d.File("m.json", bytes);
        File.WriteAllText(path + ".sig", SignedJson.Sign(bytes, priv));
        Assert.Null(ManifestProvider.TryLoad(path, [pub], out _));
    }
}

public class AdminServiceTests
{
    [Fact]
    public void VerifiedWithoutProvenance_CannotBeSaved()
    {
        var svc = new SignatureAdminService(); svc.New();
        var s = TestKit.VerifiedSig(new string('a', 64)); s.EvidenceReference = "";
        Assert.Throws<InvalidOperationException>(() => svc.Upsert(s, "t"));
    }

    [Fact]
    public void Revoke_RecordsHistory_AndStopsMatching()
    {
        var svc = new SignatureAdminService(); svc.New();
        svc.Upsert(TestKit.VerifiedSig(new string('a', 64)), "t");
        svc.Revoke("TEST-001", "false positive", "t");
        var e = new SignatureEngine(); e.Use(svc.Database);
        Assert.Equal(0, e.ActiveCount);
        Assert.Contains(svc.Database.History, h => h.Action == "Revoke");
    }

    [Fact]
    public void Validator_ReportsAllowlistConflictAndBadHash()
    {
        var db = new SignatureDatabase
        {
            Signatures = { TestKit.VerifiedSig(new string('a', 64)), new SignatureEntry { SignatureId = "BAD", Sha256 = "zz" } },
            Allowlist = { new AllowRule { RuleId = "A", Sha256 = new string('a', 64), Provenance = "p", VerifiedBy = "v", VerifiedAt = DateTimeOffset.UtcNow, Status = SignatureStatus.Verified } },
        };
        var issues = SignatureValidator.Validate(db);
        Assert.Contains(issues, i => i.Severity == "Conflict");
        Assert.Contains(issues, i => i.TargetId == "BAD");
    }
}

public class RepositoryHygieneTests
{
    [Fact]
    public void ProductionDatabase_IsNotTest_AndHasNoUnsignedVerifiedEntries()
    {
        var root = TestKit.RepoRoot();
        Assert.NotNull(root);
        var path = Path.Combine(root!, "signatures", "production.json");
        var r = SignatureProvider.LoadFile(path, SignedJson.EmbeddedTrustedKeys());
        Assert.NotEqual(DatabaseTrust.Rejected, r.Trust);
        Assert.False(r.Database.IsTestDatabase);
        Assert.DoesNotContain(r.Database.Signatures, s => s.SignatureId.StartsWith("TEST", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Repository_ContainsNoPrivateKeys()
    {
        var root = TestKit.RepoRoot()!;
        var offenders = Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true })
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}.git{Path.DirectorySeparatorChar}") && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}") && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .Where(f => f.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase)
                        || (new FileInfo(f).Length < 2_000_000 && f.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && File.ReadAllText(f).Contains("PRIVATE KEY")))
            .ToList();
        Assert.Empty(offenders);
    }

    [Fact]
    public void AppManifest_DoesNotRequireElevation()
    {
        var manifest = File.ReadAllText(Path.Combine(TestKit.RepoRoot()!, "src", "CheatChecker.App", "app.manifest"));
        Assert.Contains("level=\"asInvoker\"", manifest);
    }
}

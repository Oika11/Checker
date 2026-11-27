using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CheatChecker.Core;
using CheatChecker.Signatures;

namespace CheatChecker.Tests;

/// <summary>Synthetic, harmless test data. Test signatures exist only here and never ship in production.</summary>
public sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "cc-tests-" + Guid.NewGuid().ToString("N")[..8]);
    public TempDir() => Directory.CreateDirectory(Path);
    public string File(string name, byte[] content)
    {
        var p = System.IO.Path.Combine(Path, name);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(p)!);
        System.IO.File.WriteAllBytes(p, content);
        return p;
    }
    public string File(string name, string text) => File(name, Encoding.UTF8.GetBytes(text));
    public void Dispose() { try { Directory.Delete(Path, true); } catch { } }
}

public static class TestKit
{
    public static string Sha(byte[] b) => Convert.ToHexStringLower(SHA256.HashData(b));

    /// <summary>A benign synthetic "PE-looking" file: MZ header + random padding. Not executable.</summary>
    public static byte[] FakePe(int seed, int size = 4096)
    {
        var b = new byte[size];
        new Random(seed).NextBytes(b);
        b[0] = (byte)'M'; b[1] = (byte)'Z';
        return b;
    }

    public static SignatureEntry VerifiedSig(string sha, string id = "TEST-001", long? size = null) => new()
    {
        SignatureId = id,
        DisplayName = "Synthetic test sample",
        Sha256 = sha,
        FileSize = size,
        Category = "Test",
        SourceUrl = "https://example.invalid/test-evidence",
        EvidenceReference = "unit-test",
        VerificationMethod = "synthetic",
        VerifiedBy = "unit-test",
        VerifiedAt = DateTimeOffset.UtcNow,
        Status = SignatureStatus.Verified,
    };

    public static (string PrivatePem, byte[] PublicKey) Key()
    {
        var (priv, pub) = SignedJson.GenerateKeyPair();
        return (priv, Convert.FromBase64String(pub));
    }

    public static string WriteDb(TempDir dir, SignatureDatabase db, string? privatePem, string name = "production.json")
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(db, SignedJson.Options);
        var path = dir.File(name, bytes);
        if (privatePem is not null) System.IO.File.WriteAllText(path + ".sig", SignedJson.Sign(bytes, privatePem));
        return path;
    }

    public static string? RepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !System.IO.File.Exists(System.IO.Path.Combine(d.FullName, "CheatChecker.slnx"))) d = d.Parent;
        return d?.FullName;
    }
}

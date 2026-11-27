using CheatChecker.Core;
using CheatChecker.Scanners;
using CheatChecker.Tests;
using CheatChecker.Windows;

namespace CheatChecker.UnitTests;

public class HashTests
{
    [Fact]
    public async Task Sha256_IsCorrect()
    {
        using var d = new TempDir();
        var bytes = TestKit.FakePe(3, 3_000_000);
        var p = d.File("a.bin", bytes);
        Assert.Equal(TestKit.Sha(bytes), await new FileHashService().ComputeSha256Async(p, default));
    }

    [Fact]
    public async Task RenamedFile_HasSameHash()
    {
        using var d = new TempDir();
        var bytes = TestKit.FakePe(4);
        var a = d.File("original.dll", bytes);
        var b = d.File("renamed.txt", bytes);
        var h = new FileHashService();
        Assert.Equal(await h.ComputeSha256Async(a, default), await h.ComputeSha256Async(b, default));
    }

    [Fact]
    public async Task FileChangedDuringRead_Throws()
    {
        using var d = new TempDir();
        var p = d.File("c.bin", TestKit.FakePe(5));
        var h = new FileHashService { AfterReadHook = path => { File.AppendAllText(path, "x"); return Task.CompletedTask; } };
        await Assert.ThrowsAsync<FileChangedDuringReadException>(() => h.ComputeSha256Async(p, default));
    }

    [Fact]
    public async Task Cancellation_IsHonoured()
    {
        using var d = new TempDir();
        var p = d.File("big.bin", new byte[8_000_000]);
        using var cts = new CancellationTokenSource(); cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new FileHashService().ComputeSha256Async(p, cts.Token));
    }

    [Fact]
    public async Task VanishedFile_ThrowsFileNotFound()
    {
        await Assert.ThrowsAsync<FileNotFoundException>(() => new FileHashService().ComputeSha256Async(Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".bin"), default));
    }
}

public class PeTests
{
    [Fact]
    public void CorruptedPe_DoesNotThrow_AndIsFlagged()
    {
        using var d = new TempDir();
        var p = d.File("broken.dll", TestKit.FakePe(6));
        var r = PeInspector.Inspect(p);
        Assert.True(r.Corrupted || !r.IsPe);
        Assert.Equal("PE/MZ executable", r.DetectedFormat);
    }

    [Fact]
    public void RealManagedAssembly_IsParsed()
    {
        var r = PeInspector.Inspect(typeof(PeInspector).Assembly.Location);
        Assert.True(r.IsPe);
        Assert.True(r.IsDll);
        Assert.True(r.IsManaged);
        Assert.NotEmpty(r.Sections);
    }

    [Fact]
    public void NativeSystemDll_ImportsAndExportsParsed()
    {
        var k32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        if (!File.Exists(k32)) return;
        var r = PeInspector.Inspect(k32);
        Assert.True(r.IsPe);
        Assert.NotEmpty(r.ExportedFunctions);
        Assert.NotEmpty(r.ImportedLibraries);
    }

    [Fact]
    public void FormatDetection_IgnoresExtension()
    {
        using var d = new TempDir();
        var p = d.File("image.png", TestKit.FakePe(7));
        Assert.True(PeInspector.LooksLikePe(p));
        var t = d.File("fake.exe", "{\"json\":true}");
        Assert.False(PeInspector.LooksLikePe(t));
    }
}

public class AuthenticodeTests
{
    [Fact]
    public void UnsignedLegitimateFile_IsUnsigned_AndNotADetection()
    {
        using var d = new TempDir();
        var p = d.File("plain.dll", File.ReadAllBytes(typeof(AuthenticodeTests).Assembly.Location));
        var r = new AuthenticodeVerifier().Verify(p);
        Assert.Equal(AuthenticodeStatus.Unsigned, r.Status);
        // Being unsigned is never an input to the decision engine:
        Assert.Equal(Classification.Unknown, new CheatChecker.Correlation.DetectionClassifier().Classify(new(null, null, null, false)));
    }

    [Fact]
    public void TamperedSignedFile_IsNotValid()
    {
        // Find an embedded-signed Microsoft binary available on any Windows machine / CI runner.
        var candidates = new[] { Environment.ProcessPath, Path.Combine(Environment.SystemDirectory, "ntoskrnl.exe"), Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe") };
        var v = new AuthenticodeVerifier();
        var signed = candidates.FirstOrDefault(c => c is not null && File.Exists(c) && v.Verify(c).Status == AuthenticodeStatus.Valid);
        if (signed is null) return; // no embedded-signed sample in this environment (reported in TEST_REPORT.md)
        using var d = new TempDir();
        var bytes = File.ReadAllBytes(signed);
        bytes[bytes.Length / 3] ^= 0xFF;
        var p = d.File("tampered.exe", bytes);
        Assert.NotEqual(AuthenticodeStatus.Valid, v.Verify(p).Status);
    }

    [Fact]
    public void Map_KnownCodes()
    {
        Assert.Equal(AuthenticodeStatus.Valid, AuthenticodeVerifier.Map(0));
        Assert.Equal(AuthenticodeStatus.Unsigned, AuthenticodeVerifier.Map(unchecked((int)0x800B0100)));
        Assert.Equal(AuthenticodeStatus.Invalid, AuthenticodeVerifier.Map(unchecked((int)0x80096010)));
        Assert.Equal(AuthenticodeStatus.Untrusted, AuthenticodeVerifier.Map(unchecked((int)0x800B0109)));
        Assert.Equal(AuthenticodeStatus.RevocationUnknown, AuthenticodeVerifier.Map(unchecked((int)0x80092013)));
        Assert.Equal(AuthenticodeStatus.VerificationUnavailable, AuthenticodeVerifier.Map(unchecked((int)0x80004005)));
    }
}

public class IntegrityTests
{
    private static GameManifest Manifest(string version, params (string Rel, byte[] Bytes)[] files) => new()
    {
        ManifestId = "m1", Edition = "Legacy", GameVersion = version, CreatedBy = "t", CreatedAt = DateTimeOffset.UtcNow,
        Files = files.Select(f => new ManifestEntry { RelativePath = f.Rel, Sha256 = TestKit.Sha(f.Bytes), Size = f.Bytes.Length }).ToList(),
    };

    [Fact]
    public async Task DetectsModifiedMissingAndExtra()
    {
        using var d = new TempDir();
        var a = TestKit.FakePe(10); var b = TestKit.FakePe(11); var c = TestKit.FakePe(12);
        d.File("GTA5.exe", a);
        d.File(@"x64\b.dll", TestKit.FakePe(99)); // modified
        // c.dll missing
        d.File("extra.asi", TestKit.FakePe(13));
        var inst = new GameInstallation { Game = "GTA V", Edition = "Legacy", GameVersion = "1.0", InstallPath = d.Path };
        var r = await new GameIntegrityService(new FileHashService()).CompareAsync(inst, Manifest("1.0", ("GTA5.exe", a), (@"x64\b.dll", b), ("c.dll", c)), default);
        Assert.True(r.BaselineAvailable);
        Assert.Contains(r.Mismatches, m => m.Kind == ArtifactType.IntegrityMismatch && m.RelativePath == @"x64\b.dll");
        Assert.Contains(r.Mismatches, m => m.Kind == ArtifactType.MissingOriginalFile && m.RelativePath == "c.dll");
        Assert.Contains(r.Mismatches, m => m.Kind == ArtifactType.ExtraFile && m.RelativePath == "extra.asi");
        Assert.DoesNotContain(r.Mismatches, m => m.RelativePath == "GTA5.exe");
    }

    [Fact]
    public async Task VersionMismatch_DoesNotCompare()
    {
        using var d = new TempDir();
        d.File("GTA5.exe", TestKit.FakePe(1));
        var inst = new GameInstallation { Game = "GTA V", Edition = "Legacy", GameVersion = "2.0", InstallPath = d.Path };
        var r = await new GameIntegrityService(new FileHashService()).CompareAsync(inst, Manifest("1.0", ("GTA5.exe", TestKit.FakePe(2))), default);
        Assert.False(r.BaselineAvailable);
        Assert.Empty(r.Mismatches);
    }

    [Fact]
    public async Task NoManifest_IsUnavailable()
    {
        var r = await new GameIntegrityService(new FileHashService()).CompareAsync(new GameInstallation { GameVersion = "1" }, null, default);
        Assert.False(r.BaselineAvailable);
    }
}

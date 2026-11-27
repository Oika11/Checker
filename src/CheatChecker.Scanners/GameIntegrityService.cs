using System.Diagnostics;
using CheatChecker.Core;

namespace CheatChecker.Scanners;

/// <summary>Compares an installation to a same-version signed baseline. Never modifies game files.</summary>
public sealed class GameIntegrityService(IFileHashService hasher) : IGameIntegrityService
{
    public async Task<IntegrityResult> CompareAsync(GameInstallation inst, GameManifest? manifest, CancellationToken ct)
    {
        if (manifest is null) return new(false, null, 0, [], ["Эталон недоступен"]);
        if (!string.Equals(manifest.GameVersion, inst.GameVersion, StringComparison.Ordinal)
            || !string.Equals(manifest.Edition, inst.Edition, StringComparison.OrdinalIgnoreCase))
            return new(false, manifest.ManifestId, 0, [], [$"Версия эталона ({manifest.Edition} {manifest.GameVersion}) не совпадает с игрой ({inst.Edition} {inst.GameVersion}) — сравнение не выполняется"]);

        var mismatches = new List<IntegrityMismatch>();
        var errors = new List<string>();
        int checkedCount = 0;
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in manifest.Files)
        {
            ct.ThrowIfCancellationRequested();
            var rel = Normalize(entry.RelativePath);
            known.Add(rel);
            var full = Path.Combine(inst.InstallPath, rel);
            if (!File.Exists(full)) { mismatches.Add(new(rel, ArtifactType.MissingOriginalFile, entry.Sha256, null, null)); continue; }
            try
            {
                long size = new FileInfo(full).Length;
                string? actual = null;
                if (size == entry.Size) actual = await hasher.ComputeSha256Async(full, ct);
                else actual = size <= GameFilesScanner.MaxHashBytes ? await hasher.ComputeSha256Async(full, ct) : null;
                checkedCount++;
                if (size != entry.Size || !string.Equals(actual, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                    mismatches.Add(new(rel, ArtifactType.IntegrityMismatch, entry.Sha256, actual, size));
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { errors.Add($"{rel}: {ex.Message}"); }
        }

        // Extra files: present in the installation but not in the baseline.
        try
        {
            var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var file in Directory.EnumerateFiles(inst.InstallPath, "*", opts))
            {
                var rel = Normalize(Path.GetRelativePath(inst.InstallPath, file));
                if (known.Contains(rel)) continue;
                string? sha = null; long size = 0;
                try { size = new FileInfo(file).Length; if (size <= 64L * 1024 * 1024) sha = await hasher.ComputeSha256Async(file, ct); }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) { errors.Add($"{rel}: {ex.Message}"); }
                mismatches.Add(new(rel, ArtifactType.ExtraFile, null, sha, size));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { errors.Add(ex.Message); }

        return new(true, manifest.ManifestId, checkedCount, mismatches, errors);
    }

    public static string Normalize(string rel) => rel.Replace('/', '\\').TrimStart('\\');

    /// <summary>Baseline Manager: build a manifest from a pre-verified clean install on a trusted admin machine.</summary>
    public async Task<GameManifest> BuildBaselineAsync(GameInstallation inst, string createdBy, IProgress<string>? progress, CancellationToken ct)
    {
        var m = new GameManifest
        {
            ManifestId = $"{inst.Edition}-{inst.GameVersion}-{inst.Launcher}-{DateTime.UtcNow:yyyyMMddHHmm}".ToLowerInvariant(),
            Edition = inst.Edition, GameVersion = inst.GameVersion ?? throw new InvalidOperationException("Версия игры не определена"),
            Launcher = inst.Launcher, ClientVersion = inst.ClientVersion, CreatedBy = createdBy, CreatedAt = DateTimeOffset.UtcNow,
        };
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var file in Directory.EnumerateFiles(inst.InstallPath, "*", opts))
        {
            ct.ThrowIfCancellationRequested();
            var rel = Normalize(Path.GetRelativePath(inst.InstallPath, file));
            progress?.Report(rel);
            string? ver = null;
            try { ver = FileVersionInfo.GetVersionInfo(file).FileVersion; } catch { }
            m.Files.Add(new ManifestEntry { RelativePath = rel, Sha256 = await hasher.ComputeSha256Async(file, ct), Size = new FileInfo(file).Length, FileVersion = ver });
        }
        return m;
    }
}

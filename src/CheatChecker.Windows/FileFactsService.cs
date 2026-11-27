using System.Diagnostics;
using CheatChecker.Core;

namespace CheatChecker.Windows;

/// <summary>Collects objective file metadata once per scan (cached by full path).</summary>
public sealed class FileFactsService(IFileHashService hasher, IAuthenticodeVerifier authenticode)
{
    public async Task<FileFacts> GetAsync(string path, ScanContext? ctx, CancellationToken ct, bool verifySignature = true)
    {
        var full = Path.GetFullPath(path);
        if (ctx is not null && ctx.FileCache.TryGetValue(full, out var cached)) return cached;
        var facts = new FileFacts { FullPath = full };
        try
        {
            var fi = new FileInfo(full);
            facts.Size = fi.Length;
            facts.CreatedUtc = fi.CreationTimeUtc;
            facts.ModifiedUtc = fi.LastWriteTimeUtc;
            facts.IsPortableExecutable = PeInspector.LooksLikePe(full);
            facts.Sha256 = await hasher.ComputeSha256Async(full, ct).ConfigureAwait(false);
            if (facts.IsPortableExecutable)
            {
                try { facts.FileVersion = FileVersionInfo.GetVersionInfo(full).FileVersion; } catch { }
                if (verifySignature)
                {
                    var a = authenticode.Verify(full);
                    facts.Authenticode = a.Status; facts.Publisher = a.Publisher;
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (UnauthorizedAccessException ex) { facts.Error = "Нет доступа: " + ex.Message; }
        catch (FileNotFoundException) { facts.Error = "Файл исчез во время проверки"; }
        catch (IOException ex) { facts.Error = ex.Message; }
        ctx?.FileCache.TryAdd(full, facts);
        return facts;
    }
}

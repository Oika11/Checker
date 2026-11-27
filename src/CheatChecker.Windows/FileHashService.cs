using System.Security.Cryptography;
using CheatChecker.Core;

namespace CheatChecker.Windows;

public sealed class FileChangedDuringReadException(string path) : IOException($"Файл изменился во время чтения: {path}");

/// <summary>Streaming SHA-256. Never loads the whole file into memory and never executes it.</summary>
public sealed class FileHashService : IFileHashService
{
    private const int BufferSize = 1 << 20;

    /// <summary>Test seam: invoked after reading and before the change-detection check.</summary>
    public Func<string, Task>? AfterReadHook { get; set; }

    public async Task<string> ComputeSha256Async(string path, CancellationToken ct)
    {
        var before = new FileInfo(path);
        if (!before.Exists) throw new FileNotFoundException("Файл исчез до чтения", path);
        long len = before.Length; var mtime = before.LastWriteTimeUtc;

        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[BufferSize];
        int read;
        while ((read = await fs.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            sha.AppendData(buffer, 0, read);

        if (AfterReadHook is not null) await AfterReadHook(path).ConfigureAwait(false);
        var after = new FileInfo(path);
        if (!after.Exists || after.Length != len || after.LastWriteTimeUtc != mtime)
            throw new FileChangedDuringReadException(path);
        return Convert.ToHexStringLower(sha.GetHashAndReset());
    }
}

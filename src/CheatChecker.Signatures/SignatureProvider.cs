using System.Text.Json;
using CheatChecker.Core;

namespace CheatChecker.Signatures;

/// <summary>
/// Loads the production signature database. Rules:
/// - Test databases are always rejected.
/// - A database containing any Verified signature or allow rule must carry a valid detached signature
///   from a key embedded at build time (trusted_public_keys.json). Editing JSON on the inspected PC therefore
///   cannot create an "official" confirmed signature.
/// - An unsigned database is accepted only when it has no Verified entries (honest empty database).
/// - Updates in %LocalAppData%\CheatChecker\signatures override the bundled file only if valid and newer.
/// </summary>
public sealed class SignatureProvider : ISignatureProvider
{
    private readonly IReadOnlyList<string> _candidates;
    private readonly IReadOnlyList<byte[]> _trustedKeys;

    public static string UpdateDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CheatChecker", "signatures");

    public SignatureProvider() : this(
        [Path.Combine(UpdateDirectory, "production.json")],
        SignedJson.EmbeddedTrustedKeys()) { }

    public SignatureProvider(IReadOnlyList<string> candidates, IReadOnlyList<byte[]> trustedKeys)
    {
        _candidates = candidates; _trustedKeys = trustedKeys;
    }

    public LoadedSignatureDatabase Load()
    {
        LoadedSignatureDatabase? best = null;
        var messages = new List<string>();
        var results = new List<(string Label, LoadedSignatureDatabase R)>();
        foreach (var path in _candidates.Where(File.Exists))
            results.Add((path, LoadFile(path, _trustedKeys)));
        if (IncludeEmbedded && EmbeddedBytes("production.json") is { } emb)
        {
            var sig = EmbeddedBytes("production.json.sig");
            results.Add(("встроенная база", LoadBytes(emb, sig is null ? null : System.Text.Encoding.UTF8.GetString(sig), "embedded:production.json", _trustedKeys)));
        }
        foreach (var (label, r) in results)
        {
            messages.Add($"{Path.GetFileName(label)}: {r.Message}");
            if (r.Trust is DatabaseTrust.Rejected) continue;
            // A signed database can never be displaced by an unsigned one (prevents suppressing detections).
            if (best is null
                || (r.Trust == DatabaseTrust.SignedTrusted && best.Trust != DatabaseTrust.SignedTrusted)
                || (r.Trust == best.Trust && Compare(r.Database.DatabaseVersion, best.Database.DatabaseVersion) > 0)) best = r;
        }
        if (best is not null) return best with { Message = string.Join("; ", messages) };
        return new(new SignatureDatabase(), messages.Count == 0 ? DatabaseTrust.Missing : DatabaseTrust.Rejected,
            messages.Count == 0 ? "База сигнатур не найдена" : string.Join("; ", messages), null);
    }

    public bool IncludeEmbedded { get; init; } = true;

    private static byte[]? EmbeddedBytes(string name)
    {
        using var s = typeof(SignatureProvider).Assembly.GetManifestResourceStream(name);
        if (s is null) return null;
        using var ms = new MemoryStream(); s.CopyTo(ms); return ms.ToArray();
    }

    public static LoadedSignatureDatabase LoadFile(string path, IReadOnlyList<byte[]> trustedKeys)
    {
        byte[] bytes;
        try { bytes = SignedJson.ReadLimited(path); }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException) { return Reject(path, "Недоступная база: " + ex.Message); }
        string? sig = null;
        var sigPath = path + ".sig";
        if (File.Exists(sigPath))
        {
            try { sig = File.ReadAllText(sigPath); } catch (Exception ex) { return Reject(path, "Не удалось прочитать подпись: " + ex.Message); }
        }
        return LoadBytes(bytes, sig, path, trustedKeys);
    }

    public static LoadedSignatureDatabase LoadBytes(byte[] bytes, string? signature, string path, IReadOnlyList<byte[]> trustedKeys)
    {
        if (bytes.Length > SignedJson.MaxJsonBytes) return Reject(path, "Превышен размер базы");
        SignatureDatabase? db;
        try { db = JsonSerializer.Deserialize<SignatureDatabase>(bytes, SignedJson.Options); }
        catch (JsonException ex) { return Reject(path, "Повреждённая база: " + ex.Message); }
        if (db is null) return Reject(path, "Пустой JSON");
        if (db.SchemaVersion != SignatureDatabase.CurrentSchema) return Reject(path, $"Несовместимая схема {db.SchemaVersion}");
        if (db.IsTestDatabase) return Reject(path, "Тестовая база запрещена в production");
        if (db.Signatures.Count > 100_000) return Reject(path, "Превышен лимит количества сигнатур");

        if (signature is not null)
        {
            return SignedJson.VerifyDetached(bytes, signature, trustedKeys)
                ? new(db, DatabaseTrust.SignedTrusted, "подпись действительна", path)
                : Reject(path, "Подпись базы недействительна или ключ не доверен");
        }

        bool hasVerified = db.Signatures.Any(s => s.Status == SignatureStatus.Verified)
                           || db.Allowlist.Any(a => a.Status == SignatureStatus.Verified);
        return hasVerified
            ? Reject(path, "База содержит проверенные записи, но не подписана")
            : new(db, DatabaseTrust.UnsignedEmpty, "неподписанная база без подтверждённых записей", path);
    }

    private static LoadedSignatureDatabase Reject(string path, string msg) => new(new SignatureDatabase(), DatabaseTrust.Rejected, msg, path);

    public static int Compare(string a, string b) => string.CompareOrdinal(a, b);
}

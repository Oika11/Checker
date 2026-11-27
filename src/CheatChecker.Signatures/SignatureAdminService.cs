using System.Text.Json;
using CheatChecker.Core;

namespace CheatChecker.Signatures;

public sealed record ValidationIssue(string TargetId, string Severity, string Message);

public static class SignatureValidator
{
    public static IReadOnlyList<ValidationIssue> Validate(SignatureDatabase db)
    {
        var issues = new List<ValidationIssue>();
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in db.Signatures)
        {
            if (!seenIds.Add(s.SignatureId)) issues.Add(new(s.SignatureId, "Error", "Дубликат SignatureId"));
            if (!Sha256Format.IsValid(s.Sha256)) { issues.Add(new(s.SignatureId, "Error", "Некорректный формат SHA-256")); continue; }
            var h = Sha256Format.Normalize(s.Sha256);
            if (s.Status is SignatureStatus.Verified or SignatureStatus.PendingReview)
            {
                if (seenHashes.TryGetValue(h, out var other)) issues.Add(new(s.SignatureId, "Warning", $"Дубликат хеша с {other}"));
                else seenHashes[h] = s.SignatureId;
            }
            if (s.Status == SignatureStatus.Verified && !SignatureEngine.IsUsable(s))
                issues.Add(new(s.SignatureId, "Error", "Verified без обязательных полей происхождения (SourceUrl, EvidenceReference, VerificationMethod, VerifiedBy, VerifiedAt) — запись не будет использоваться"));
            if (db.Allowlist.Any(a => a.Status == SignatureStatus.Verified && string.Equals(Sha256Format.Normalize(a.Sha256), h, StringComparison.Ordinal)))
                issues.Add(new(s.SignatureId, "Conflict", "Хеш одновременно в Allowlist — находка уйдёт на ручную проверку"));
        }
        foreach (var a in db.Allowlist)
        {
            if (!Sha256Format.IsValid(a.Sha256)) issues.Add(new(a.RuleId, "Error", "Allowlist: некорректный SHA-256"));
            if (a.Status == SignatureStatus.Verified && string.IsNullOrWhiteSpace(a.Provenance))
                issues.Add(new(a.RuleId, "Error", "Allowlist: нет происхождения"));
        }
        if (db.ValidUntil is { } until && until < DateTimeOffset.UtcNow)
            issues.Add(new("", "Warning", $"Срок актуальности базы истёк {until:yyyy-MM-dd}"));
        return issues;
    }
}

/// <summary>Admin-side editing with history, backups and rollback. Signing requires a private key held outside the app.</summary>
public sealed class SignatureAdminService
{
    public static string BackupDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CheatChecker", "signature-backups");

    public SignatureDatabase Database { get; private set; } = new();
    public string? CurrentPath { get; private set; }

    public void Open(string path)
    {
        var bytes = SignedJson.ReadLimited(path);
        Database = JsonSerializer.Deserialize<SignatureDatabase>(bytes, SignedJson.Options) ?? throw new InvalidDataException("Пустой JSON");
        if (Database.SchemaVersion != SignatureDatabase.CurrentSchema) throw new InvalidDataException("Несовместимая схема");
        CurrentPath = path;
    }

    public void New() { Database = new SignatureDatabase { DatabaseVersion = DateTime.UtcNow.ToString("yyyy.MM.dd-HHmm") }; CurrentPath = null; }

    public void Upsert(SignatureEntry entry, string actor)
    {
        if (!Sha256Format.IsValid(entry.Sha256)) throw new ArgumentException("Некорректный SHA-256");
        entry.Sha256 = Sha256Format.Normalize(entry.Sha256);
        if (entry.Status == SignatureStatus.Verified && !SignatureEngine.IsUsable(entry))
            throw new InvalidOperationException("Для статуса Verified обязательны SourceUrl, EvidenceReference, VerificationMethod, VerifiedBy и VerifiedAt");
        var existing = Database.Signatures.FindIndex(s => s.SignatureId == entry.SignatureId);
        if (existing >= 0) { entry.Revision = Database.Signatures[existing].Revision + 1; Database.Signatures[existing] = entry; }
        else Database.Signatures.Add(entry);
        Log(actor, existing >= 0 ? "Edit" : "Add", entry.SignatureId, $"{entry.Status} rev {entry.Revision}");
    }

    public void Revoke(string signatureId, string reason, string actor)
    {
        var s = Database.Signatures.FirstOrDefault(x => x.SignatureId == signatureId) ?? throw new KeyNotFoundException(signatureId);
        s.Status = SignatureStatus.Revoked; s.RevocationReason = reason; s.Revision++;
        Log(actor, "Revoke", signatureId, reason);
    }

    public int RemoveDuplicates(string actor)
    {
        var before = Database.Signatures.Count;
        Database.Signatures = Database.Signatures.GroupBy(s => (Sha256Format.Normalize(s.Sha256), s.Status)).Select(g => g.OrderByDescending(x => x.Revision).First()).ToList();
        var removed = before - Database.Signatures.Count;
        if (removed > 0) Log(actor, "Dedupe", "", $"Удалено {removed}");
        return removed;
    }

    public IEnumerable<SignatureEntry> Search(string? text, SignatureStatus? status) =>
        Database.Signatures.Where(s => (status is null || s.Status == status) &&
            (string.IsNullOrWhiteSpace(text) || s.SignatureId.Contains(text, StringComparison.OrdinalIgnoreCase)
             || s.DisplayName.Contains(text, StringComparison.OrdinalIgnoreCase) || s.Sha256.Contains(text, StringComparison.OrdinalIgnoreCase)));

    public void Save(string path, string? privateKeyPem)
    {
        if (File.Exists(path))
        {
            Directory.CreateDirectory(BackupDirectory);
            File.Copy(path, Path.Combine(BackupDirectory, $"{Path.GetFileNameWithoutExtension(path)}-{DateTime.UtcNow:yyyyMMddHHmmss}.json"), true);
        }
        var bytes = JsonSerializer.SerializeToUtf8Bytes(Database, SignedJson.Options);
        File.WriteAllBytes(path, bytes);
        var sigPath = path + ".sig";
        if (!string.IsNullOrWhiteSpace(privateKeyPem)) File.WriteAllText(sigPath, SignedJson.Sign(bytes, privateKeyPem));
        else if (File.Exists(sigPath)) File.Delete(sigPath); // stale signature would be invalid anyway
        CurrentPath = path;
    }

    public static IReadOnlyList<string> Backups() =>
        Directory.Exists(BackupDirectory) ? Directory.GetFiles(BackupDirectory, "*.json").OrderByDescending(f => f).ToList() : [];

    public void Rollback(string backupPath) => Open(backupPath);

    private void Log(string actor, string action, string target, string details) =>
        Database.History.Add(new SignatureHistoryEntry { At = DateTimeOffset.UtcNow, Actor = actor, Action = action, TargetId = target, Details = details });
}

using CheatChecker.Core;

namespace CheatChecker.Signatures;

/// <summary>Exact-match signature engine. Only complete Verified entries can ever match.</summary>
public sealed class SignatureEngine : ISignatureVerifier
{
    private Dictionary<string, SignatureEntry> _active = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, AllowRule> _allow = new(StringComparer.OrdinalIgnoreCase);

    public int ActiveCount => _active.Count;
    public IReadOnlyList<SignatureEntry> ActiveSignatures => _active.Values.ToList();

    public void Use(SignatureDatabase db)
    {
        var active = new Dictionary<string, SignatureEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in db.Signatures.Where(IsUsable))
            active.TryAdd(Sha256Format.Normalize(s.Sha256), s);
        var allow = new Dictionary<string, AllowRule>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in db.Allowlist.Where(IsUsable))
            allow.TryAdd(Sha256Format.Normalize(a.Sha256), a);
        _active = active; _allow = allow;
    }

    public static bool IsUsable(SignatureEntry s) =>
        s.Status == SignatureStatus.Verified
        && Sha256Format.IsValid(s.Sha256)
        && !string.IsNullOrWhiteSpace(s.SignatureId)
        && !string.IsNullOrWhiteSpace(s.SourceUrl)
        && !string.IsNullOrWhiteSpace(s.EvidenceReference)
        && !string.IsNullOrWhiteSpace(s.VerificationMethod)
        && !string.IsNullOrWhiteSpace(s.VerifiedBy)
        && s.VerifiedAt is not null;

    public static bool IsUsable(AllowRule a) =>
        a.Status == SignatureStatus.Verified
        && Sha256Format.IsValid(a.Sha256)
        && !string.IsNullOrWhiteSpace(a.Provenance)
        && !string.IsNullOrWhiteSpace(a.VerifiedBy)
        && a.VerifiedAt is not null;

    public SignatureEntry? MatchVerified(string sha256, long? size)
    {
        if (!Sha256Format.IsValid(sha256)) return null;
        if (!_active.TryGetValue(sha256, out var s)) return null;
        if (s.FileSize is long expected && size is long actual && expected != actual) return null;
        return s;
    }

    public AllowRule? MatchAllow(string sha256) =>
        Sha256Format.IsValid(sha256) && _allow.TryGetValue(sha256, out var a) ? a : null;
}

using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CheatChecker.Signatures;

/// <summary>Detached ECDSA P-256 / SHA-256 signatures for JSON databases and manifests (file + ".sig", base64).</summary>
public static class SignedJson
{
    public const long MaxJsonBytes = 10 * 1024 * 1024;

    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        MaxDepth = 32,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    public static IReadOnlyList<byte[]> EmbeddedTrustedKeys()
    {
        var asm = typeof(SignedJson).Assembly;
        using var s = asm.GetManifestResourceStream("trusted_public_keys.json");
        if (s is null) return [];
        using var doc = JsonDocument.Parse(s);
        var list = new List<byte[]>();
        if (doc.RootElement.TryGetProperty("keys", out var keys))
            foreach (var k in keys.EnumerateArray())
                if (k.GetString() is { Length: > 0 } b64) { try { list.Add(Convert.FromBase64String(b64)); } catch { } }
        return list;
    }

    public static bool VerifyDetached(byte[] content, string signatureBase64, IEnumerable<byte[]> trustedKeys)
    {
        byte[] sig;
        try { sig = Convert.FromBase64String(signatureBase64.Trim()); } catch { return false; }
        foreach (var key in trustedKeys)
        {
            try
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(key, out _);
                if (ecdsa.VerifyData(content, sig, HashAlgorithmName.SHA256)) return true;
            }
            catch (CryptographicException) { }
        }
        return false;
    }

    public static string Sign(byte[] content, string privateKeyPem)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(privateKeyPem);
        return Convert.ToBase64String(ecdsa.SignData(content, HashAlgorithmName.SHA256));
    }

    public static (string PrivatePem, string PublicSpkiBase64) GenerateKeyPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (ecdsa.ExportPkcs8PrivateKeyPem(), Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo()));
    }

    public static byte[] ReadLimited(string path)
    {
        var fi = new FileInfo(path);
        if (fi.Length > MaxJsonBytes) throw new InvalidDataException($"Файл превышает лимит {MaxJsonBytes / 1024 / 1024} МБ");
        return File.ReadAllBytes(path);
    }
}

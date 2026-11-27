using CheatChecker.Core;
using CheatChecker.Windows;

namespace CheatChecker.Scanners;

/// <summary>Turns objective file facts into classified evidence using only the decision engine.</summary>
public sealed class EvidenceFactory(ISignatureVerifier signatures, IDetectionClassifier classifier)
{
    public Evidence? Create(ScanContext ctx, FileFacts facts, string module, ArtifactType type, string? root, bool recordUnknown)
    {
        SignatureEntry? sig = null; AllowRule? allow = null;
        if (facts.Sha256 is not null)
        {
            sig = signatures.MatchVerified(facts.Sha256, facts.Size);
            allow = signatures.MatchAllow(facts.Sha256);
        }
        var cls = facts.Sha256 is null ? Classification.NotChecked : classifier.Classify(new DetectionInput(sig, allow, null, false));
        if (!recordUnknown && cls is Classification.Unknown or Classification.NotChecked or Classification.VerifiedLegitimate) return null;

        var e = new Evidence
        {
            SessionId = ctx.Session.SessionId,
            SourceModule = module,
            ArtifactType = type,
            Path = facts.FullPath,
            RelativePath = root is null ? null : Path.GetRelativePath(root, facts.FullPath),
            Sha256 = facts.Sha256,
            Size = facts.Size,
            Publisher = facts.Publisher,
            Authenticode = facts.IsPortableExecutable ? facts.Authenticode : null,
            SourceTimestamp = facts.ModifiedUtc is { } m ? new DateTimeOffset(m, TimeSpan.Zero) : null,
            SourceTimestampMeaning = "Время последней записи файла (NTFS LastWriteTime). Не является временем запуска.",
            SignatureId = sig?.SignatureId,
            VerificationMethod = sig is not null ? "Exact SHA-256" + (sig.FileSize is not null ? " + размер" : "") : allow is not null ? "Allowlist SHA-256" : null,
            Classification = cls,
            Details = facts.Error,
            EvidenceLimitations = type switch
            {
                ArtifactType.LoadedModule => "Модуль наблюдался в списке модулей игрового процесса в момент проверки.",
                ArtifactType.ProcessImage => "Исполняемый файл запущенного игрового процесса.",
                _ => "Подтверждает только наличие файла на диске. Использование в игровой сессии не установлено.",
            },
        };
        if (sig is not null) e.Details = $"Сигнатура {sig.SignatureId} «{sig.DisplayName}», источник: {sig.SourceUrl}";
        ctx.Evidence.Add(e);
        return e;
    }
}

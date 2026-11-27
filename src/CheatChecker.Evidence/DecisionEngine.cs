using System.Collections.Concurrent;
using CheatChecker.Core;

namespace CheatChecker.Correlation;

/// <summary>
/// Central decision engine. Only facts that are verifiable produce non-Unknown classes:
/// verified exact signature, verified allow rule, same-version signed baseline, verified server policy.
/// File name, extension, location, timestamps, missing signature, entropy, imports, strings and AV reputation
/// are intentionally NOT inputs — they can never produce a detection.
/// </summary>
public sealed class DetectionClassifier : IDetectionClassifier
{
    public Classification Classify(DetectionInput i)
    {
        if (i.VerifiedSignatureMatch is not null && (i.AllowMatch is not null || i.BaselineMatch == true))
            return Classification.ReviewRequired; // conflict between trusted and prohibiting sources → manual review
        if (i.VerifiedSignatureMatch is not null) return Classification.ConfirmedSignature;
        if (i.PolicyViolationVerified) return Classification.PolicyViolation;
        if (i.BaselineMatch == false) return Classification.ConfirmedGameModification;
        if (i.AllowMatch is not null || i.BaselineMatch == true) return Classification.VerifiedLegitimate;
        return Classification.Unknown;
    }

    public static int Severity(Classification c) => c switch
    {
        Classification.ConfirmedSignature => 6,
        Classification.PolicyViolation => 5,
        Classification.ConfirmedGameModification => 4,
        Classification.ReviewRequired => 3,
        Classification.Unknown => 2,
        Classification.VerifiedLegitimate => 1,
        _ => 0,
    };
}

public sealed class EvidenceCollector : IEvidenceCollector
{
    private readonly ConcurrentQueue<Evidence> _items = new();
    public void Add(Evidence evidence) => _items.Enqueue(evidence);
    public IReadOnlyList<Evidence> Snapshot() => _items.ToList();
    public void Clear() => _items.Clear();
}

public sealed class ScanCoverageTracker : IScanCoverageTracker
{
    private readonly ConcurrentQueue<ModuleCoverage> _items = new();
    public void Record(ModuleCoverage coverage) => _items.Enqueue(coverage);
    public IReadOnlyList<ModuleCoverage> Snapshot() => _items.ToList();
    public void Clear() => _items.Clear();
}

/// <summary>Merges observations of the same artifact into one finding; repeated observations are not independent proof.</summary>
public sealed class EvidenceCorrelator : IEvidenceCorrelator
{
    public IReadOnlyList<Finding> Correlate(IReadOnlyList<Evidence> evidence)
    {
        var findings = new List<Finding>();
        var groups = evidence.GroupBy(e => e.Sha256 is { Length: > 0 } h ? "sha:" + h.ToLowerInvariant() : "path:" + e.Path.ToLowerInvariant());
        foreach (var g in groups)
        {
            var unique = g.GroupBy(e => (e.SourceModule, e.ArtifactType, Path: e.Path.ToLowerInvariant())).Select(x => x.First()).ToList();
            var ids = unique.Select(e => e.EvidenceId).ToList();
            foreach (var e in unique) e.RelatedEvidenceIds = ids.Where(id => id != e.EvidenceId).ToList();

            var top = unique.OrderByDescending(e => DetectionClassifier.Severity(e.Classification)).First();
            var usage = unique.Any(e => e.ArtifactType is ArtifactType.LoadedModule or ArtifactType.ProcessImage) ? UsageStatus.LoadedDuringInspection
                : unique.Any(e => e.ArtifactType is ArtifactType.GameFile or ArtifactType.ExtraFile or ArtifactType.IntegrityMismatch) ? UsageStatus.FilePresentOnly
                : UsageStatus.UsageNotEstablished;
            findings.Add(new Finding
            {
                DisplayName = Path.GetFileName(top.Path),
                Path = top.Path,
                Sha256 = top.Sha256,
                Classification = top.Classification,
                Usage = usage,
                SignatureId = unique.FirstOrDefault(e => e.SignatureId is not null)?.SignatureId,
                Evidence = unique,
            });
        }
        return findings.OrderByDescending(f => DetectionClassifier.Severity(f.Classification)).ThenBy(f => f.DisplayName).ToList();
    }
}

/// <summary>Deterministic assistant: explanations and next steps derived only from actual results.</summary>
public static class AdminAssistant
{
    public static void Annotate(Finding f)
    {
        (f.Explanation, f.Recommendation) = f.Classification switch
        {
            Classification.ConfirmedSignature => ("SHA-256 файла точно совпадает с действующей проверенной сигнатурой.",
                "Обнаружен файл, идентичный подтверждённому запрещённому компоненту. Откройте источник сигнатуры и проверьте наличие доказательств использования."),
            Classification.ConfirmedGameModification when f.Evidence.Any(e => e.ArtifactType == ArtifactType.MissingOriginalFile) => (
                "Оригинальный файл из эталона этой версии игры отсутствует.",
                "Уточните причину отсутствия файла. Отсутствие файла само по себе не доказывает использование чита."),
            Classification.ConfirmedGameModification when f.Evidence.Any(e => e.ArtifactType == ArtifactType.ExtraFile) => (
                "Файл отсутствует в эталоне этой версии игры (дополнительный файл в игровой директории).",
                "Уточните назначение файла. Дополнительный файл не является доказательством чита."),
            Classification.ConfirmedGameModification => ("Файл отличается от эталона соответствующей версии игры.",
                "Файл отличается от эталона соответствующей версии игры. Уточните причину изменения."),
            Classification.PolicyViolation => ("Компонент достоверно идентифицирован и запрещён документированной политикой сервера.", "Сверьтесь с пунктом политики сервера."),
            Classification.ReviewRequired => ("Противоречие между доверенным и запрещающим источником.", "Требуется ручная проверка администратором. Автоматический вывод не делается."),
            Classification.VerifiedLegitimate => ("Совпадает с доверенным эталоном или проверенным разрешающим правилом.", ""),
            _ => ("Недостаточно данных для классификации.", "Неизвестный файл не является доказательством нарушения."),
        };
        if (f.Classification is Classification.ConfirmedSignature or Classification.ConfirmedGameModification && f.Usage != UsageStatus.LoadedDuringInspection)
            f.Recommendation += " Подтверждено наличие файла. Использование в игровой сессии не установлено.";
    }

    public static List<string> SessionRecommendations(ScanSession s)
    {
        var r = new List<string>();
        if (s.VerifiedSignatureCount == 0) r.Add("Проверка известных читов ограничена: подтверждённые сигнатуры отсутствуют.");
        if (s.Coverage.Any(c => c.Module == ModuleNames.Process && c.Status != CoverageStatus.Completed))
            r.Add("Анализ загруженных модулей не выполнен или выполнен частично — подробности в разделе покрытия.");
        if (s.Coverage.Any(c => c.Module == ModuleNames.Integrity && c.Status is CoverageStatus.Unavailable or CoverageStatus.Skipped))
            r.Add("Эталон недоступен: проверка целостности игровых файлов не выполнялась.");
        if (s.Findings.Any(f => f.Classification == Classification.ConfirmedGameModification))
            r.Add("После фиксации результатов рекомендуется запустить официальную проверку целостности файлов в лаунчере игры.");
        if (!s.Findings.Any(f => f.Classification == Classification.ConfirmedSignature))
            r.Add("В проверенных источниках совпадений с подтверждёнными сигнатурами не обнаружено.");
        if (s.Installations.All(i => i.Game != "GTA V"))
            r.Add("GTA V не обнаружена автоматически. Укажите директорию игры вручную в режиме «Выборочная проверка».");
        return r;
    }
}

public static class ModuleNames
{
    public const string Discovery = "Обнаружение игровой среды";
    public const string Signatures = "База сигнатур";
    public const string GameFiles = "Игровые файлы";
    public const string Integrity = "Целостность игры";
    public const string Process = "Игровые процессы и модули";
    public const string Logs = "Игровые журналы";
    public const string Custom = "Выбранные пути";
}

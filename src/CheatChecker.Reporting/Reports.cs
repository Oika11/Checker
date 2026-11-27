using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using CheatChecker.Core;

namespace CheatChecker.Reporting;

public static partial class PathAnonymizer
{
    [GeneratedRegex(@"(?i)([A-Z]:\\Users\\)[^\\]+")]
    private static partial Regex UserDir();

    public static string Apply(string? path, bool enabled) => path is null ? "" : enabled ? UserDir().Replace(path, "$1<user>") : path;
}

internal static class Select
{
    public static IEnumerable<Finding> Findings(ScanSession s, ReportOptions o) => s.Findings.Where(f =>
        (!o.OnlySelectedFindings || f.IncludeInReport) && !f.MarkedFalsePositive && f.ExclusionReason is null &&
        (o.IncludeNonConfirmed || f.Classification is Classification.ConfirmedSignature or Classification.ConfirmedGameModification or Classification.PolicyViolation or Classification.ReviewRequired));

    public static string Dur(ScanSession s) => s.FinishedUtc is { } f ? (f - s.StartedUtc).ToString(@"hh\:mm\:ss") : "—";
    public static int Count(ScanSession s, Classification c) => s.Findings.Count(f => f.Classification == c && !f.MarkedFalsePositive && f.ExclusionReason is null);
}

public static class ShortReport
{
    public static string Build(ScanSession s, ReportOptions o)
    {
        var c = s.Case;
        var sb = new StringBuilder();
        sb.AppendLine("CHEATCHECKER — РЕЗУЛЬТАТ ПРОВЕРКИ");
        sb.AppendLine($"Кейс: {c.CaseId}");
        sb.AppendLine($"Игрок: {c.Nickname}");
        sb.AppendLine($"Static ID: {c.StaticId}");
        sb.AppendLine($"Сервер: {c.Server}");
        sb.AppendLine($"Проверяющий: {c.Inspector}");
        sb.AppendLine($"Дата: {s.StartedUtc.ToLocalTime():dd.MM.yyyy HH:mm}");
        sb.AppendLine($"Версия игры: {s.GameVersion ?? "не определена"}");
        sb.AppendLine($"Версия базы: {s.DatabaseVersion} (проверенных сигнатур: {s.VerifiedSignatureCount})");
        sb.AppendLine($"Длительность: {Select.Dur(s)}");
        sb.AppendLine($"Подтверждённые совпадения: {Select.Count(s, Classification.ConfirmedSignature)}");
        sb.AppendLine($"Нарушения целостности: {Select.Count(s, Classification.ConfirmedGameModification)}");
        sb.AppendLine($"Нарушения политики сервера: {Select.Count(s, Classification.PolicyViolation)}");
        sb.AppendLine($"Доказательства использования: {s.Findings.Count(f => f.Usage is UsageStatus.LoadedDuringInspection or UsageStatus.ExecutionEvidenceAvailable && f.Classification is Classification.ConfirmedSignature or Classification.PolicyViolation)}");
        var unavailable = s.Coverage.Where(x => x.Status is not CoverageStatus.Completed).Select(x => $"{x.Module} ({Ru.Of(x.Status)})").ToList();
        sb.AppendLine($"Недоступные проверки: {(unavailable.Count == 0 ? "нет" : string.Join(", ", unavailable))}");
        sb.AppendLine($"Решение проверяющего: {c.Decision}");
        sb.AppendLine($"Примечания: {c.Notes}");
        foreach (var f in Select.Findings(s, o).Where(f => f.Classification == Classification.ConfirmedSignature))
        {
            sb.AppendLine();
            sb.AppendLine($"[{f.SignatureId}] {f.SignatureName}");
            sb.AppendLine($"  Файл: {PathAnonymizer.Apply(f.Path, o.AnonymizePaths)}");
            sb.AppendLine($"  SHA-256: {f.Sha256}");
            sb.AppendLine($"  Источник сигнатуры: {f.SignatureSourceUrl}");
            sb.AppendLine($"  Метод: {f.Evidence.FirstOrDefault(e => e.VerificationMethod is not null)?.VerificationMethod}");
            sb.AppendLine($"  Наблюдение: {f.Evidence.Min(e => e.ObservationTimeUtc):u}; {Ru.Of(f.Usage)}");
            sb.AppendLine($"  Ограничения: {string.Join(" ", f.Evidence.Select(e => e.EvidenceLimitations).Distinct())}");
        }
        if (Select.Count(s, Classification.ConfirmedSignature) == 0)
        {
            sb.AppendLine();
            sb.AppendLine("В проверенных источниках совпадений с подтверждёнными сигнатурами не обнаружено.");
        }
        sb.AppendLine($"Session: {s.SessionId}");
        return sb.ToString();
    }

    public static string Markdown(ScanSession s, ReportOptions o) => "```\n" + Build(s, o).Replace("```", "'''") + "```";

    public static string Evidence(Finding f, bool anonymize) =>
        $"{f.DisplayName} — {Ru.Of(f.Classification)}\nПуть: {PathAnonymizer.Apply(f.Path, anonymize)}\nSHA-256: {f.Sha256}\nСигнатура: {f.SignatureId ?? "—"} {f.SignatureSourceUrl}\nИспользование: {Ru.Of(f.Usage)}\nДоказательства: {string.Join("; ", f.Evidence.Select(e => $"{e.EvidenceId} {e.SourceModule} {e.ArtifactType} {e.ObservationTimeUtc:u}"))}";
}

public sealed class TxtReportExporter : IReportExporter
{
    public string Format => "TXT";
    public string FileExtension => ".txt";
    public string Export(ScanSession s, ReportOptions o)
    {
        var sb = new StringBuilder(ShortReport.Build(s, o));
        sb.AppendLine().AppendLine("ПОКРЫТИЕ ПРОВЕРКИ");
        foreach (var c in s.Coverage) sb.AppendLine($"- {c.Module}: {Ru.Of(c.Status)}; проверено {c.CheckedCount}, пропущено {c.SkippedCount}{(c.SkipReason is null ? "" : "; " + c.SkipReason)}; {c.Duration:mm\\:ss}");
        sb.AppendLine().AppendLine("НАХОДКИ");
        foreach (var f in Select.Findings(s, o)) sb.AppendLine(ShortReport.Evidence(f, o.AnonymizePaths)).AppendLine($"Заметка: {f.InspectorNote}").AppendLine();
        sb.AppendLine().AppendLine("РЕКОМЕНДАЦИИ");
        foreach (var r in s.Recommendations) sb.AppendLine("- " + r);
        return sb.ToString();
    }
}

public sealed class ReportEnvelope
{
    public const string FormatId = "cheatchecker-report";
    public string Format { get; set; } = FormatId;
    public int SchemaVersion { get; set; } = 1;
    public string PayloadSha256 { get; set; } = "";
    public string Note { get; set; } = "Контрольная сумма выявляет случайное повреждение, но не доказывает подлинность отчёта, созданного на недоверенном компьютере.";
    public ScanSession Payload { get; set; } = new();
}

public sealed class JsonReportExporter : IReportExporter
{
    public static readonly JsonSerializerOptions Options = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() }, MaxDepth = 32 };
    public string Format => "JSON";
    public string FileExtension => ".json";

    public string Export(ScanSession s, ReportOptions o)
    {
        var copy = JsonSerializer.Deserialize<ScanSession>(JsonSerializer.Serialize(s, Options), Options)!;
        copy.Findings = Select.Findings(copy, o).ToList();
        foreach (var f in copy.Findings)
        {
            f.Path = PathAnonymizer.Apply(f.Path, o.AnonymizePaths);
            foreach (var e in f.Evidence) e.Path = PathAnonymizer.Apply(e.Path, o.AnonymizePaths);
        }
        foreach (var i in copy.Installations) i.InstallPath = PathAnonymizer.Apply(i.InstallPath, o.AnonymizePaths);
        var env = new ReportEnvelope { Payload = copy, PayloadSha256 = Hash(JsonSerializer.Serialize(copy, Options)) };
        return JsonSerializer.Serialize(env, Options);
    }

    public static string Hash(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    public const int MaxReportBytes = 20 * 1024 * 1024;

    /// <summary>Imports and validates a report. Throws InvalidDataException on corruption or format mismatch.</summary>
    public static ScanSession Import(string json)
    {
        if (json.Length > MaxReportBytes) throw new InvalidDataException("Отчёт превышает допустимый размер");
        ReportEnvelope? env;
        try { env = JsonSerializer.Deserialize<ReportEnvelope>(json, Options); }
        catch (JsonException ex) { throw new InvalidDataException("Повреждённый JSON отчёта: " + ex.Message, ex); }
        if (env is null || env.Format != ReportEnvelope.FormatId || env.SchemaVersion != 1) throw new InvalidDataException("Неизвестный формат отчёта");
        if (!string.Equals(Hash(JsonSerializer.Serialize(env.Payload, Options)), env.PayloadSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Контрольная сумма отчёта не совпадает: файл изменён или повреждён");
        return env.Payload;
    }
}

public sealed class HtmlReportExporter : IReportExporter
{
    public string Format => "HTML";
    public string FileExtension => ".html";

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public string Export(ScanSession s, ReportOptions o)
    {
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
        sb.Append("<title>CheatChecker — отчёт</title><style>body{background:#0B0E14;color:#F1F5F9;font:14px Segoe UI,sans-serif;margin:24px}h1,h2{font-weight:600}.card{background:#161B25;border:1px solid #252D3A;border-radius:10px;padding:16px;margin:12px 0}.muted{color:#94A3B8}.det{color:#EF4444}.warn{color:#F59E0B}.ok{color:#22C55E}code{word-break:break-all}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #252D3A;padding:6px;text-align:left}</style></head><body>");
        sb.Append($"<h1>CheatChecker — результат проверки</h1><div class=\"card\"><pre>{E(ShortReport.Build(s, o))}</pre></div>");
        sb.Append("<h2>Покрытие проверки</h2><div class=\"card\"><table><tr><th>Модуль</th><th>Статус</th><th>Проверено</th><th>Пропущено</th><th>Причина</th></tr>");
        foreach (var c in s.Coverage) sb.Append($"<tr><td>{E(c.Module)}</td><td>{E(Ru.Of(c.Status))}</td><td>{c.CheckedCount}</td><td>{c.SkippedCount}</td><td class=\"muted\">{E(c.SkipReason)} {E(string.Join("; ", c.Errors.Take(5)))}</td></tr>");
        sb.Append("</table></div><h2>Находки</h2>");
        foreach (var f in Select.Findings(s, o))
        {
            var cls = f.Classification == Classification.ConfirmedSignature ? "det" : f.Classification is Classification.ConfirmedGameModification or Classification.PolicyViolation ? "warn" : "muted";
            sb.Append($"<div class=\"card\"><h3>{E(f.DisplayName)}</h3><div class=\"{cls}\">{E(Ru.Of(f.Classification))}</div><p>{E(f.Explanation)}</p><p class=\"muted\">{E(f.Recommendation)}</p>");
            sb.Append($"<div>Путь: <code>{E(PathAnonymizer.Apply(f.Path, o.AnonymizePaths))}</code></div><div>SHA-256: <code>{E(f.Sha256)}</code></div><div>Использование: {E(Ru.Of(f.Usage))}</div>");
            if (f.SignatureId is not null) sb.Append($"<div>Сигнатура: {E(f.SignatureId)} — {E(f.SignatureName)} — <code>{E(f.SignatureSourceUrl)}</code></div>");
            sb.Append("<table><tr><th>Evidence ID</th><th>Модуль</th><th>Тип</th><th>Наблюдение (UTC)</th><th>Ограничения</th></tr>");
            foreach (var e in f.Evidence) sb.Append($"<tr><td>{E(e.EvidenceId)}</td><td>{E(e.SourceModule)}</td><td>{e.ArtifactType}</td><td>{e.ObservationTimeUtc:u}</td><td class=\"muted\">{E(e.EvidenceLimitations)}</td></tr>");
            sb.Append("</table>");
            if (!string.IsNullOrWhiteSpace(f.InspectorNote)) sb.Append($"<p>Заметка: {E(f.InspectorNote)}</p>");
            sb.Append("</div>");
        }
        sb.Append("<h2>Рекомендации</h2><div class=\"card\"><ul>");
        foreach (var r in s.Recommendations) sb.Append($"<li>{E(r)}</li>");
        sb.Append($"</ul></div><p class=\"muted\">Session {s.SessionId} · CheatChecker {E(s.AppVersion)} · Отсутствие находок не гарантирует отсутствие читов.</p></body></html>");
        return sb.ToString();
    }
}

public sealed record CaseDiff(
    IReadOnlyList<Finding> NewFindings,
    IReadOnlyList<Finding> DisappearedFindings,
    IReadOnlyList<(string Path, string? OldSha, string? NewSha)> ChangedHashes,
    IReadOnlyList<string> CoverageChanges,
    string? DatabaseChange,
    string? GameVersionChange,
    string Note);

public static class CaseComparer
{
    public static CaseDiff Compare(ScanSession older, ScanSession newer)
    {
        if (!string.Equals(older.Case.CaseId, newer.Case.CaseId, StringComparison.Ordinal))
            throw new InvalidOperationException("Сравниваются только отчёты одного кейса");
        static string Key(Finding f) => (f.Path ?? "").ToLowerInvariant();
        var oldMap = older.Findings.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var newMap = newer.Findings.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var added = newMap.Where(kv => !oldMap.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();
        var gone = oldMap.Where(kv => !newMap.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();
        var changed = newMap.Where(kv => oldMap.TryGetValue(kv.Key, out var o) && !string.Equals(o.Sha256, kv.Value.Sha256, StringComparison.OrdinalIgnoreCase))
            .Select(kv => (kv.Value.Path, oldMap[kv.Key].Sha256, kv.Value.Sha256)).ToList();
        var cov = newer.Coverage.Select(n => (n, o: older.Coverage.FirstOrDefault(x => x.Module == n.Module)))
            .Where(p => p.o is null || p.o.Status != p.n.Status).Select(p => $"{p.n.Module}: {(p.o is null ? "—" : Ru.Of(p.o.Status))} → {Ru.Of(p.n.Status)}").ToList();
        return new(added, gone, changed, cov,
            older.DatabaseVersion == newer.DatabaseVersion ? null : $"{older.DatabaseVersion} → {newer.DatabaseVersion}",
            older.GameVersion == newer.GameVersion ? null : $"{older.GameVersion} → {newer.GameVersion}",
            "Исчезновение файла из последующего отчёта не является автоматическим доказательством намеренного сокрытия.");
    }
}

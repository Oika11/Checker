using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using CheatChecker.Core;

namespace CheatChecker.Scanners;

public enum ReputationState { Found, NotFound, RateLimited, Unauthorized, NetworkError, Disabled, InvalidHash }

public sealed record VendorVerdict(string Engine, string Category, string? Result);

public sealed record ReputationResult(ReputationState State, string Sha256, DateTimeOffset? LastAnalysis, int Malicious, int Suspicious, int Harmless, int Undetected,
    IReadOnlyList<VendorVerdict> Verdicts, string ReportUrl, string? Message)
{
    public const string Disclaimer = "Репутация VirusTotal — дополнительный источник. Детекты HackTool/Generic/Suspicious/Trojan не являются доказательством использования чита.";
}

/// <summary>
/// VirusTotal API v3 hash lookup (GET /api/v3/files/{sha256}). Only existing reports are requested;
/// file contents are never uploaded. Disabled unless an API key is supplied by the user for the session.
/// </summary>
public sealed class VirusTotalClient(HttpClient http)
{
    private readonly ConcurrentDictionary<string, ReputationResult> _cache = new(StringComparer.OrdinalIgnoreCase);
    public string? ApiKey { get; set; }
    public bool Enabled { get; set; }

    public static string GuiUrl(string sha256) => $"https://www.virustotal.com/gui/file/{sha256.ToLowerInvariant()}";

    public async Task<ReputationResult> LookupAsync(string sha256, CancellationToken ct)
    {
        if (!Sha256Format.IsValid(sha256)) return Empty(ReputationState.InvalidHash, sha256, "Некорректный SHA-256");
        if (!Enabled || string.IsNullOrWhiteSpace(ApiKey)) return Empty(ReputationState.Disabled, sha256, "Сетевые проверки отключены");
        if (_cache.TryGetValue(sha256, out var cached)) return cached;

        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256.ToLowerInvariant()}");
        req.Headers.Add("x-apikey", ApiKey);
        HttpResponseMessage resp;
        try { resp = await http.SendAsync(req, ct); }
        catch (HttpRequestException ex) { return Empty(ReputationState.NetworkError, sha256, "Нет подключения: " + ex.Message); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return Empty(ReputationState.NetworkError, sha256, "Тайм-аут запроса"); }
        using (resp)
        {
            if (resp.StatusCode == HttpStatusCode.NotFound) return _cache[sha256] = Empty(ReputationState.NotFound, sha256, "Отчёт по этому хешу отсутствует");
            if (resp.StatusCode == (HttpStatusCode)429) return Empty(ReputationState.RateLimited, sha256, "Превышен лимит запросов API. Повторите позже.");
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) return Empty(ReputationState.Unauthorized, sha256, "API-ключ отклонён");
            if (!resp.IsSuccessStatusCode) return Empty(ReputationState.NetworkError, sha256, $"HTTP {(int)resp.StatusCode}");
            var body = await resp.Content.ReadAsStringAsync(ct);
            if (body.Length > 5_000_000) return Empty(ReputationState.NetworkError, sha256, "Слишком большой ответ");
            return _cache[sha256] = Parse(sha256, body);
        }
    }

    public static ReputationResult Parse(string sha256, string json)
    {
        using var doc = JsonDocument.Parse(json);
        var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
        DateTimeOffset? last = attr.TryGetProperty("last_analysis_date", out var d) && d.ValueKind == JsonValueKind.Number ? DateTimeOffset.FromUnixTimeSeconds(d.GetInt64()) : null;
        int Get(string n) => attr.TryGetProperty("last_analysis_stats", out var s) && s.TryGetProperty(n, out var v) ? v.GetInt32() : 0;
        var verdicts = new List<VendorVerdict>();
        if (attr.TryGetProperty("last_analysis_results", out var res))
            foreach (var p in res.EnumerateObject())
                verdicts.Add(new VendorVerdict(p.Name, p.Value.TryGetProperty("category", out var c) ? c.GetString() ?? "" : "", p.Value.TryGetProperty("result", out var r) ? r.GetString() : null));
        return new(ReputationState.Found, sha256, last, Get("malicious"), Get("suspicious"), Get("harmless"), Get("undetected"), verdicts, GuiUrl(sha256), null);
    }

    private static ReputationResult Empty(ReputationState s, string sha, string msg) => new(s, sha, null, 0, 0, 0, 0, [], GuiUrl(sha), msg);
}

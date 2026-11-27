using System.Net;
using CheatChecker.Core;
using CheatChecker.Reporting;
using CheatChecker.Scanners;

namespace CheatChecker.UnitTests;

public class VirusTotalTests
{
    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> f) : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct) { Calls++; return Task.FromResult(f(r)); }
    }

    private static readonly string Sha = new('a', 64);

    [Fact]
    public async Task DisabledByDefault_NoRequest()
    {
        var h = new Handler(_ => throw new InvalidOperationException());
        var r = await new VirusTotalClient(new HttpClient(h)).LookupAsync(Sha, default);
        Assert.Equal(ReputationState.Disabled, r.State);
        Assert.Equal(0, h.Calls);
    }

    [Fact]
    public async Task RateLimit_IsReported()
    {
        var vt = new VirusTotalClient(new HttpClient(new Handler(_ => new HttpResponseMessage((HttpStatusCode)429)))) { Enabled = true, ApiKey = "k" };
        Assert.Equal(ReputationState.RateLimited, (await vt.LookupAsync(Sha, default)).State);
    }

    [Fact]
    public async Task NoInternet_IsReported()
    {
        var vt = new VirusTotalClient(new HttpClient(new Handler(_ => throw new HttpRequestException("offline")))) { Enabled = true, ApiKey = "k" };
        Assert.Equal(ReputationState.NetworkError, (await vt.LookupAsync(Sha, default)).State);
    }

    [Fact]
    public async Task NotFound_AndCached()
    {
        var h = new Handler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var vt = new VirusTotalClient(new HttpClient(h)) { Enabled = true, ApiKey = "k" };
        Assert.Equal(ReputationState.NotFound, (await vt.LookupAsync(Sha, default)).State);
        await vt.LookupAsync(Sha, default);
        Assert.Equal(1, h.Calls);
    }

    [Fact]
    public async Task OnlyHashLookup_GetRequest_NoBody()
    {
        HttpRequestMessage? seen = null;
        var vt = new VirusTotalClient(new HttpClient(new Handler(r => { seen = r; return new HttpResponseMessage(HttpStatusCode.NotFound); }))) { Enabled = true, ApiKey = "k" };
        await vt.LookupAsync(Sha, default);
        Assert.Equal(HttpMethod.Get, seen!.Method);
        Assert.Null(seen.Content);
        Assert.EndsWith("/api/v3/files/" + Sha, seen.RequestUri!.AbsoluteUri);
    }

    [Fact]
    public void Parse_ReadsStatsAndVerdicts()
    {
        var json = """{"data":{"attributes":{"last_analysis_date":1700000000,"last_analysis_stats":{"malicious":2,"suspicious":1,"harmless":0,"undetected":60},"last_analysis_results":{"EngineA":{"category":"malicious","result":"HackTool.X"}}}}}""";
        var r = VirusTotalClient.Parse(Sha, json);
        Assert.Equal(2, r.Malicious);
        Assert.Single(r.Verdicts);
    }
}

public class ReportTests
{
    private static ScanSession Session()
    {
        var s = new ScanSession { Case = new CaseInfo { CaseId = "C1", StaticId = "1" }, StartedUtc = DateTimeOffset.UtcNow, FinishedUtc = DateTimeOffset.UtcNow, AppVersion = "1.0.0", DatabaseVersion = "d1" };
        s.Findings.Add(new Finding { DisplayName = "x.dll", Path = @"C:\Users\Ivan\Games\x.dll", Sha256 = new string('e', 64), Classification = Classification.ConfirmedSignature, SignatureId = "S1",
            Evidence = { new Evidence { SourceModule = "m", VerificationMethod = "Exact SHA-256", EvidenceLimitations = "lim" } } });
        s.Findings.Add(new Finding { DisplayName = "u.dll", Path = @"C:\u.dll", Classification = Classification.Unknown });
        return s;
    }

    [Fact]
    public void Json_RoundTrip_ValidatesChecksum()
    {
        var json = new JsonReportExporter().Export(Session(), new ReportOptions());
        var s = JsonReportExporter.Import(json);
        Assert.Equal("C1", s.Case.CaseId);
        Assert.DoesNotContain("Ivan", json);
    }

    [Fact]
    public void TamperedReport_IsRejected()
    {
        var json = new JsonReportExporter().Export(Session(), new ReportOptions()).Replace("\"C1\"", "\"C2\"");
        Assert.Throws<InvalidDataException>(() => JsonReportExporter.Import(json));
    }

    [Fact]
    public void CorruptedReport_IsRejected() => Assert.Throws<InvalidDataException>(() => JsonReportExporter.Import("{ not json"));

    [Fact]
    public void WrongFormat_IsRejected() => Assert.Throws<InvalidDataException>(() => JsonReportExporter.Import("{\"Format\":\"other\",\"SchemaVersion\":1}"));

    [Fact]
    public void Html_IsSelfContained()
    {
        var html = new HtmlReportExporter().Export(Session(), new ReportOptions());
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("src=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<link", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Security-Policy", html);
    }

    [Fact]
    public void Html_EscapesUntrustedContent()
    {
        var s = Session(); s.Findings[0].DisplayName = "<script>alert(1)</script>";
        Assert.DoesNotContain("<script>alert", new HtmlReportExporter().Export(s, new ReportOptions()));
    }

    [Fact]
    public void Short_UsesTemplate_AndDefaultExcludesUnknown()
    {
        var txt = ShortReport.Build(Session(), new ReportOptions());
        Assert.StartsWith("CHEATCHECKER — РЕЗУЛЬТАТ ПРОВЕРКИ", txt);
        Assert.Contains("Подтверждённые совпадения: 1", txt);
        Assert.DoesNotContain("u.dll", new TxtReportExporter().Export(Session(), new ReportOptions()));
    }

    [Fact]
    public void ExcludedFinding_NotExported()
    {
        var s = Session(); s.Findings[0].ExclusionReason = "test"; s.Findings[0].IncludeInReport = false;
        Assert.DoesNotContain("x.dll", new TxtReportExporter().Export(s, new ReportOptions()));
    }

    [Fact]
    public void CaseComparison_FindsChanges()
    {
        var a = Session(); var b = Session();
        b.Findings[0].Sha256 = new string('f', 64);
        b.Findings.RemoveAt(1);
        var d = CaseComparer.Compare(a, b);
        Assert.Single(d.ChangedHashes);
        Assert.Single(d.DisappearedFindings);
        Assert.Contains("не является автоматическим доказательством", d.Note);
    }

    [Fact]
    public void CaseComparison_RejectsDifferentCases()
    {
        var a = Session(); var b = Session(); b.Case.CaseId = "other";
        Assert.Throws<InvalidOperationException>(() => CaseComparer.Compare(a, b));
    }
}

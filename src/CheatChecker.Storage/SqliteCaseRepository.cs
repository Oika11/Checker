using System.Text.Json;
using System.Text.Json.Serialization;
using CheatChecker.Core;
using Microsoft.Data.Sqlite;

namespace CheatChecker.Storage;

/// <summary>Local administrative case storage (%LocalAppData%\CheatChecker\cases.db). Nothing is sent anywhere.</summary>
public sealed class SqliteCaseRepository : ICaseRepository
{
    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };
    private readonly string _cs;

    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CheatChecker", "cases.db");

    public SqliteCaseRepository() : this(DefaultPath) { }

    public SqliteCaseRepository(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        _cs = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate }.ToString();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, case_id TEXT, static_id TEXT, started TEXT, confirmed INTEGER, json TEXT NOT NULL);" +
                          "CREATE INDEX IF NOT EXISTS ix_case ON sessions(case_id);";
        cmd.ExecuteNonQuery();
    }

    private SqliteConnection Open() { var c = new SqliteConnection(_cs); c.Open(); return c; }

    public void Save(ScanSession s)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO sessions VALUES ($id,$case,$sid,$start,$conf,$json)";
        cmd.Parameters.AddWithValue("$id", s.SessionId.ToString());
        cmd.Parameters.AddWithValue("$case", s.Case.CaseId ?? "");
        cmd.Parameters.AddWithValue("$sid", s.Case.StaticId ?? "");
        cmd.Parameters.AddWithValue("$start", s.StartedUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$conf", s.Findings.Count(f => f.Classification == Classification.ConfirmedSignature));
        cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(s, Json));
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<ScanSession> ListByCase(string caseId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT json FROM sessions WHERE case_id=$c ORDER BY started";
        cmd.Parameters.AddWithValue("$c", caseId);
        var list = new List<ScanSession>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) if (JsonSerializer.Deserialize<ScanSession>(r.GetString(0), Json) is { } s) list.Add(s);
        return list;
    }

    public IReadOnlyList<CaseSummary> ListRecent(int max)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT session_id, case_id, static_id, started, confirmed FROM sessions ORDER BY started DESC LIMIT $m";
        cmd.Parameters.AddWithValue("$m", max);
        var list = new List<CaseSummary>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new CaseSummary(Guid.Parse(r.GetString(0)), r.GetString(1), r.GetString(2), DateTimeOffset.Parse(r.GetString(3)), r.GetInt32(4)));
        return list;
    }

    public ScanSession? Get(Guid id)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT json FROM sessions WHERE session_id=$id";
        cmd.Parameters.AddWithValue("$id", id.ToString());
        return cmd.ExecuteScalar() is string json ? JsonSerializer.Deserialize<ScanSession>(json, Json) : null;
    }
}

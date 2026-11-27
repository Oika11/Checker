using System.Text.Json;
using CheatChecker.Core;

namespace CheatChecker.Signatures;

/// <summary>
/// Loads trusted baseline manifests. Every manifest must carry a valid detached signature from an embedded
/// trusted key; unsigned manifests are ignored so an inspected player cannot supply their own baseline.
/// A manifest is used only for the exact same edition + game version (+ launcher when known).
/// </summary>
public sealed class ManifestProvider : IManifestProvider
{
    private readonly IReadOnlyList<string> _dirs;
    private readonly IReadOnlyList<byte[]> _keys;
    private List<GameManifest>? _cache;
    public List<string> Messages { get; } = new();

    public static string UpdateDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CheatChecker", "manifests");

    public ManifestProvider() : this([Path.Combine(AppContext.BaseDirectory, "manifests"), UpdateDirectory], SignedJson.EmbeddedTrustedKeys()) { }
    public ManifestProvider(IReadOnlyList<string> dirs, IReadOnlyList<byte[]> keys) { _dirs = dirs; _keys = keys; }

    public IReadOnlyList<GameManifest> All()
    {
        if (_cache is not null) return _cache;
        var list = new List<GameManifest>();
        foreach (var dir in _dirs.Where(Directory.Exists))
        {
            foreach (var file in Directory.GetFiles(dir, "*.json"))
            {
                var m = TryLoad(file, _keys, out var msg);
                Messages.Add($"{Path.GetFileName(file)}: {msg}");
                if (m is not null) list.Add(m);
            }
        }
        return _cache = list;
    }

    public static GameManifest? TryLoad(string file, IReadOnlyList<byte[]> keys, out string message)
    {
        try
        {
            var bytes = SignedJson.ReadLimited(file);
            var sigPath = file + ".sig";
            if (!File.Exists(sigPath)) { message = "нет подписи — эталон не используется"; return null; }
            if (!SignedJson.VerifyDetached(bytes, File.ReadAllText(sigPath), keys)) { message = "подпись недействительна — эталон отклонён"; return null; }
            var m = JsonSerializer.Deserialize<GameManifest>(bytes, SignedJson.Options);
            if (m is null || m.SchemaVersion != 1 || string.IsNullOrWhiteSpace(m.GameVersion)) { message = "некорректный формат"; return null; }
            if (m.Files.Any(f => !Sha256Format.IsValid(f.Sha256) || f.RelativePath.Contains("..", StringComparison.Ordinal))) { message = "некорректные записи"; return null; }
            message = "подпись действительна"; return m;
        }
        catch (Exception ex) when (ex is JsonException or IOException or InvalidDataException or UnauthorizedAccessException)
        { message = "ошибка чтения: " + ex.Message; return null; }
    }

    public GameManifest? FindManifest(GameInstallation inst) =>
        string.IsNullOrWhiteSpace(inst.GameVersion) ? null :
        All().FirstOrDefault(m => m.GameVersion == inst.GameVersion
                                  && string.Equals(m.Edition, inst.Edition, StringComparison.OrdinalIgnoreCase)
                                  && (m.Launcher == LauncherType.Unknown || inst.Launcher == LauncherType.Unknown || m.Launcher == inst.Launcher));
}

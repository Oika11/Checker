using System.Diagnostics;
using System.Text.Json;
using CheatChecker.Core;
using Microsoft.Win32;

namespace CheatChecker.Windows;

/// <summary>
/// Locates game installations from launcher-owned registry keys and manifests only.
/// Never scans whole drives. All locations are listed in RESEARCH.md and need verification on a real game machine.
/// </summary>
public sealed class GameDiscoveryService : IGameDiscoveryService
{
    public static readonly string[] GtaExecutables = ["GTA5.exe", "GTA5_Enhanced.exe"];
    public static readonly string[] GameProcessNames = ["GTA5", "GTA5_Enhanced", "PlayGTAV", "ragemp_v", "ragemp_game_ui"];

    private readonly List<string> _manualPaths = new();
    public void AddManualPath(string path) { if (Directory.Exists(path)) _manualPaths.Add(path); }

    public IReadOnlyList<GameInstallation> Discover()
    {
        var found = new List<GameInstallation>();
        var running = RunningProcessPaths();

        void AddGta(string? path, LauncherType launcher, string source)
        {
            if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path)) return;
            foreach (var exe in GtaExecutables)
            {
                var full = Path.Combine(path, exe);
                if (!File.Exists(full)) continue;
                if (found.Any(f => string.Equals(Path.GetFullPath(f.InstallPath), Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase) && f.Edition == EditionOf(exe))) return;
                found.Add(new GameInstallation
                {
                    Game = "GTA V",
                    Edition = EditionOf(exe),
                    InstallPath = path,
                    GameVersion = SafeVersion(full),
                    Launcher = launcher,
                    DiscoverySource = source,
                    IsRunning = running.Contains(Path.GetFullPath(full)),
                });
            }
        }

        AddGta(ReadReg(RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V", "InstallFolder"), LauncherType.Rockstar, "Реестр Rockstar Games");
        AddGta(ReadReg(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 271590", "InstallLocation"), LauncherType.Steam, "Steam App 271590");
        AddGta(ReadReg(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 3240220", "InstallLocation"), LauncherType.Steam, "Steam App 3240220");
        foreach (var epic in EpicLocations()) AddGta(epic, LauncherType.Epic, "Epic Games manifest");
        foreach (var manual in _manualPaths) AddGta(manual, LauncherType.Unknown, "Выбрано вручную");

        var rage = ReadReg(RegistryHive.CurrentUser, @"Software\RAGE-MP", "rage_mp_path");
        if (!string.IsNullOrWhiteSpace(rage) && Directory.Exists(rage))
        {
            var exe = Path.Combine(rage, "ragemp_v.exe");
            found.Add(new GameInstallation
            {
                Game = "RAGE Multiplayer",
                Edition = "Client",
                InstallPath = rage,
                ClientVersion = File.Exists(exe) ? SafeVersion(exe) : null,
                DiscoverySource = "Реестр RAGE-MP (HKCU)",
                IsRunning = File.Exists(exe) && running.Contains(Path.GetFullPath(exe)),
            });
        }

        var rgl = ReadReg(RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Rockstar Games\Launcher", "InstallFolder");
        if (!string.IsNullOrWhiteSpace(rgl) && Directory.Exists(rgl))
            found.Add(new GameInstallation { Game = "Rockstar Games Launcher", InstallPath = rgl, Launcher = LauncherType.Rockstar, DiscoverySource = "Реестр Rockstar Games" });

        return found;
    }

    private static string EditionOf(string exe) => exe.Contains("Enhanced", StringComparison.OrdinalIgnoreCase) ? "Enhanced" : "Legacy";

    private static string? SafeVersion(string file)
    {
        try { return FileVersionInfo.GetVersionInfo(file).FileVersion; } catch { return null; }
    }

    private static string? ReadReg(RegistryHive hive, string key, string value)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var k = root.OpenSubKey(key);
            return k?.GetValue(value) as string;
        }
        catch { return null; }
    }

    private static List<string> EpicLocations()
    {
        var result = new List<string>();
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Epic", "EpicGamesLauncher", "Data", "Manifests");
        if (!Directory.Exists(dir)) return result;
        string[] files;
        try { files = Directory.GetFiles(dir, "*.item"); } catch { return result; }
        foreach (var f in files)
        {
            string? loc = null;
            try
            {
                if (new FileInfo(f).Length > 1_000_000) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(f));
                var name = doc.RootElement.TryGetProperty("DisplayName", out var dn) ? dn.GetString() : null;
                if (name is not null && name.Contains("Grand Theft Auto V", StringComparison.OrdinalIgnoreCase)
                    && doc.RootElement.TryGetProperty("InstallLocation", out var il)) loc = il.GetString();
            }
            catch { }
            if (loc is not null) result.Add(loc);
        }
        return result;
    }

    private static HashSet<string> RunningProcessPaths()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in GameProcessNames)
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                try { var f = p.MainModule?.FileName; if (f is not null) set.Add(Path.GetFullPath(f)); }
                catch { }
                finally { p.Dispose(); }
            }
        }
        return set;
    }
}

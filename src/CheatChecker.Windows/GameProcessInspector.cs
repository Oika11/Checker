using System.ComponentModel;
using System.Diagnostics;

namespace CheatChecker.Windows;

public sealed class GameModuleInfo
{
    public string ModuleName { get; init; } = "";
    public string ModulePath { get; init; } = "";
}

public sealed class GameProcessInfo
{
    public string ProcessName { get; init; } = "";
    public int Pid { get; init; }
    public string? ExecutablePath { get; set; }
    public string? FileVersion { get; set; }
    public DateTime? StartTime { get; set; }
    public bool ModulesAvailable { get; set; }
    public string? ModulesUnavailableReason { get; set; }
    public List<GameModuleInfo> Modules { get; } = new();
}

/// <summary>
/// Enumerates only game-related processes and their loaded modules via documented APIs
/// (Process.Modules → Toolhelp/PSAPI). Does not read process memory, inject or hook.
/// </summary>
public static class GameProcessInspector
{
    public static IReadOnlyList<GameProcessInfo> Inspect()
    {
        var list = new List<GameProcessInfo>();
        foreach (var name in GameDiscoveryService.GameProcessNames)
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                using (p)
                {
                    var info = new GameProcessInfo { ProcessName = p.ProcessName, Pid = p.Id };
                    try { info.StartTime = p.StartTime.ToUniversalTime(); } catch { }
                    try
                    {
                        info.ExecutablePath = p.MainModule?.FileName;
                        info.FileVersion = p.MainModule?.FileVersionInfo.FileVersion;
                        foreach (ProcessModule m in p.Modules)
                            info.Modules.Add(new GameModuleInfo { ModuleName = m.ModuleName, ModulePath = m.FileName });
                        info.ModulesAvailable = true;
                    }
                    catch (Win32Exception ex) when (ex.NativeErrorCode == 5)
                    { info.ModulesUnavailableReason = "Отказано в доступе (процесс защищён или запущен с более высокими правами)"; }
                    catch (Win32Exception ex) when (ex.NativeErrorCode == 299)
                    { info.ModulesUnavailableReason = "Неполное чтение списка модулей (ERROR_PARTIAL_COPY)"; }
                    catch (Exception ex)
                    { info.ModulesUnavailableReason = ex.GetType().Name + ": " + ex.Message; }
                    list.Add(info);
                }
            }
        }
        return list;
    }

    public static bool IsWindowsSystemPath(string path)
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return path.StartsWith(win + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }
}

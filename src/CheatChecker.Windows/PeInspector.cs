using System.Reflection.PortableExecutable;
using System.Text;

namespace CheatChecker.Windows;

public sealed class PeSection
{
    public string Name { get; init; } = "";
    public int VirtualAddress { get; init; }
    public int VirtualSize { get; init; }
    public int RawSize { get; init; }
    public string Characteristics { get; init; } = "";
}

public sealed class PeReport
{
    public string DetectedFormat { get; set; } = "Unknown";
    public bool IsPe { get; set; }
    public bool Corrupted { get; set; }
    public string? Error { get; set; }
    public string? Machine { get; set; }
    public bool? Is64Bit { get; set; }
    public bool? IsDll { get; set; }
    public bool? IsManaged { get; set; }
    public string? Subsystem { get; set; }
    public int? EntryPointRva { get; set; }
    public DateTimeOffset? LinkerTimestamp { get; set; }
    public List<PeSection> Sections { get; } = new();
    public List<string> ImportedLibraries { get; } = new();
    public List<string> ExportedFunctions { get; } = new();
    public bool ImportsTruncated { get; set; }
    public bool ExportsTruncated { get; set; }
}

/// <summary>Static, read-only PE parser. Never maps the image for execution.</summary>
public static class PeInspector
{
    private const int MaxNames = 2048;

    public static string DetectFormat(ReadOnlySpan<byte> head)
    {
        if (head.Length >= 2 && head[0] == 'M' && head[1] == 'Z') return "PE/MZ executable";
        if (head.Length >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4) return "ZIP archive";
        if (head.Length >= 4 && head[0] == 0x52 && head[1] == 0x50 && head[2] == 0x46) return "RAGE RPF archive";
        if (head.Length >= 4 && head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') return "ELF";
        if (head.Length >= 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF) return "Text (UTF-8 BOM)";
        if (head.Length >= 1 && (head[0] == '{' || head[0] == '[')) return "Text/JSON";
        if (head.Length >= 5 && head[0] == '<') return "Text/XML";
        return "Unknown binary/text";
    }

    public static bool LooksLikePe(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> b = stackalloc byte[2];
            return fs.Read(b) == 2 && b[0] == 'M' && b[1] == 'Z';
        }
        catch { return false; }
    }

    public static PeReport Inspect(string path)
    {
        var report = new PeReport();
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var head = new byte[16];
            int n = fs.Read(head, 0, head.Length);
            report.DetectedFormat = DetectFormat(head.AsSpan(0, n));
            if (n < 2 || head[0] != 'M' || head[1] != 'Z') return report;
            fs.Position = 0;
            using var pe = new PEReader(fs, PEStreamOptions.LeaveOpen);
            var h = pe.PEHeaders;
            if (h.PEHeader is null) { report.Corrupted = true; report.Error = "Отсутствует optional header"; return report; }
            report.IsPe = true;
            report.Machine = h.CoffHeader.Machine.ToString();
            report.Is64Bit = h.PEHeader.Magic == PEMagic.PE32Plus;
            report.IsDll = h.IsDll;
            report.IsManaged = h.CorHeader is not null;
            report.Subsystem = h.PEHeader.Subsystem.ToString();
            report.EntryPointRva = h.PEHeader.AddressOfEntryPoint;
            report.LinkerTimestamp = DateTimeOffset.FromUnixTimeSeconds((uint)h.CoffHeader.TimeDateStamp);
            foreach (var s in h.SectionHeaders)
                report.Sections.Add(new PeSection { Name = s.Name, VirtualAddress = s.VirtualAddress, VirtualSize = s.VirtualSize, RawSize = s.SizeOfRawData, Characteristics = s.SectionCharacteristics.ToString() });
            TryReadImports(pe, h, report);
            TryReadExports(pe, h, report);
        }
        catch (BadImageFormatException ex) { report.Corrupted = true; report.Error = "Повреждённый PE: " + ex.Message; }
        catch (InvalidOperationException ex) { report.Corrupted = true; report.Error = "Повреждённый PE: " + ex.Message; }
        catch (IOException ex) { report.Error = ex.Message; }
        catch (UnauthorizedAccessException ex) { report.Error = "Нет доступа: " + ex.Message; }
        return report;
    }

    private static string? ReadAsciiZ(PEReader pe, int rva)
    {
        var block = pe.GetSectionData(rva);
        if (block.Length <= 0) return null;
        var r = block.GetReader();
        var sb = new StringBuilder();
        while (r.RemainingBytes > 0 && sb.Length < 512)
        {
            byte c = r.ReadByte();
            if (c == 0) break;
            sb.Append(c is >= 0x20 and < 0x7F ? (char)c : '?');
        }
        return sb.ToString();
    }

    private static void TryReadImports(PEReader pe, PEHeaders h, PeReport report)
    {
        try
        {
            var dir = h.PEHeader!.ImportTableDirectory;
            if (dir.RelativeVirtualAddress == 0) return;
            var block = pe.GetSectionData(dir.RelativeVirtualAddress);
            var r = block.GetReader();
            while (r.RemainingBytes >= 20)
            {
                int oft = r.ReadInt32(); r.ReadInt32(); r.ReadInt32(); int nameRva = r.ReadInt32(); int ft = r.ReadInt32();
                if (oft == 0 && nameRva == 0 && ft == 0) break;
                if (report.ImportedLibraries.Count >= MaxNames) { report.ImportsTruncated = true; break; }
                var name = ReadAsciiZ(pe, nameRva);
                if (!string.IsNullOrEmpty(name)) report.ImportedLibraries.Add(name);
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException or InvalidOperationException)
        { report.Corrupted = true; report.Error ??= "Таблица импорта повреждена"; }
    }

    private static void TryReadExports(PEReader pe, PEHeaders h, PeReport report)
    {
        try
        {
            var dir = h.PEHeader!.ExportTableDirectory;
            if (dir.RelativeVirtualAddress == 0) return;
            var r = pe.GetSectionData(dir.RelativeVirtualAddress).GetReader();
            if (r.RemainingBytes < 40) return;
            r.Offset = 24; int numberOfNames = r.ReadInt32();
            r.Offset = 32; int addressOfNames = r.ReadInt32();
            if (numberOfNames <= 0 || addressOfNames == 0) return;
            var names = pe.GetSectionData(addressOfNames).GetReader();
            for (int i = 0; i < numberOfNames && names.RemainingBytes >= 4; i++)
            {
                if (i >= MaxNames) { report.ExportsTruncated = true; break; }
                var n = ReadAsciiZ(pe, names.ReadInt32());
                if (!string.IsNullOrEmpty(n)) report.ExportedFunctions.Add(n);
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException or InvalidOperationException)
        { report.Corrupted = true; report.Error ??= "Таблица экспорта повреждена"; }
    }
}

using System.Text.RegularExpressions;

namespace CheatChecker.Core;

public static partial class Sha256Format
{
    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex HexRegex();

    public static bool IsValid(string? value) => value is not null && HexRegex().IsMatch(value);

    public static string Normalize(string value) => value.Trim().ToLowerInvariant();
}

public static class Ru
{
    public static string Of(Classification c) => c switch
    {
        Classification.ConfirmedSignature => "Подтверждённая сигнатура",
        Classification.ConfirmedGameModification => "Изменение игрового файла",
        Classification.PolicyViolation => "Нарушение политики сервера",
        Classification.ReviewRequired => "Требует изучения",
        Classification.VerifiedLegitimate => "Проверенный легитимный",
        Classification.Unknown => "Недостаточно данных",
        _ => "Не проверено",
    };

    public static string Of(UsageStatus u) => u switch
    {
        UsageStatus.LoadedDuringInspection => "Загружен во время проверки",
        UsageStatus.ExecutionEvidenceAvailable => "Есть сведения о запуске",
        UsageStatus.FilePresentOnly => "Файл присутствует",
        _ => "Использование не установлено",
    };

    public static string Of(CoverageStatus s) => s switch
    {
        CoverageStatus.Completed => "Выполнено",
        CoverageStatus.Partial => "Частично",
        CoverageStatus.AccessDenied => "Нет доступа",
        CoverageStatus.Unavailable => "Недоступно",
        CoverageStatus.Skipped => "Пропущено",
        CoverageStatus.Error => "Ошибка",
        _ => "Отменено",
    };

    public static string Of(AuthenticodeStatus s) => s switch
    {
        AuthenticodeStatus.Valid => "Действительна",
        AuthenticodeStatus.Invalid => "Недействительна",
        AuthenticodeStatus.Unsigned => "Нет встроенной подписи",
        AuthenticodeStatus.Untrusted => "Недоверенная",
        AuthenticodeStatus.RevocationUnknown => "Статус отзыва неизвестен",
        _ => "Проверка недоступна",
    };
}

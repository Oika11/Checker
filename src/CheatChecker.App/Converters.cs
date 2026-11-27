using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using CheatChecker.Core;

namespace CheatChecker.App;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }
    public object Convert(object value, Type t, object p, CultureInfo c) => (value is true) ^ Invert ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class PageVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value?.ToString() == p?.ToString() ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class RuConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        Classification x => Ru.Of(x),
        UsageStatus x => Ru.Of(x),
        CoverageStatus x => Ru.Of(x),
        AuthenticodeStatus x => Ru.Of(x),
        null => "—",
        _ => value.ToString() ?? "",
    };
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

/// <summary>Red is reserved for confirmed verified-signature matches only.</summary>
public sealed class ClassificationBrushConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        Classification.ConfirmedSignature => Application.Current.Resources["Detection"],
        Classification.ConfirmedGameModification or Classification.PolicyViolation => Application.Current.Resources["Warning"],
        Classification.VerifiedLegitimate => Application.Current.Resources["Success"],
        _ => Application.Current.Resources["Text2"],
    } ?? Brushes.Gray;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

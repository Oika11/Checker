using System.Globalization;
using System.IO;
using System.Windows;
using CheatChecker.App;
using CheatChecker.Core;

namespace CheatChecker.UiTests;

/// <summary>Presentation-logic tests. Full automated UI interaction tests are not implemented (see DEVELOPMENT_STATUS.md).</summary>
public class ConverterTests
{
    [Fact]
    public void Ru_TranslatesClassifications()
    {
        var c = new RuConverter();
        Assert.Equal("Недостаточно данных", c.Convert(Classification.Unknown, typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("Подтверждённая сигнатура", c.Convert(Classification.ConfirmedSignature, typeof(string), null!, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void PageVisibility_ShowsOnlyMatchingPage()
    {
        var c = new PageVisibilityConverter();
        Assert.Equal(Visibility.Visible, c.Convert("2", typeof(Visibility), "2", CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Collapsed, c.Convert("1", typeof(Visibility), "2", CultureInfo.InvariantCulture));
    }

    [Fact]
    public void BoolVisibility_Inverts()
    {
        Assert.Equal(Visibility.Collapsed, new BoolToVisibilityConverter { Invert = true }.Convert(true, typeof(Visibility), null!, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void MainWindowXaml_DoesNotUseRedForNonConfirmed()
    {
        // Red (#EF4444 / Detection) must be reserved for confirmed signature matches.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CheatChecker.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var xaml = File.ReadAllText(Path.Combine(dir!.FullName, "src", "CheatChecker.App", "MainWindow.xaml"));
        var uses = System.Text.RegularExpressions.Regex.Matches(xaml, "StaticResource Detection").Count;
        Assert.Equal(1, uses); // only the "Подтверждённые сигнатуры" counter
    }
}

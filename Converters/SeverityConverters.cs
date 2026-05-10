using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using BiesenbergerIT.EndpointSicherheitscheck.Models;

namespace BiesenbergerIT.EndpointSicherheitscheck.Converters;

public sealed class SeverityBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            Severity.Ok => new SolidColorBrush(Color.FromRgb(24, 128, 78)),
            Severity.Warnung => new SolidColorBrush(Color.FromRgb(176, 112, 0)),
            Severity.Kritisch => new SolidColorBrush(Color.FromRgb(190, 49, 45)),
            string text when text.Equals("OK", StringComparison.OrdinalIgnoreCase) => new SolidColorBrush(Color.FromRgb(24, 128, 78)),
            string text when text.Equals("Warnung", StringComparison.OrdinalIgnoreCase) => new SolidColorBrush(Color.FromRgb(176, 112, 0)),
            string text when text.Equals("Kritisch", StringComparison.OrdinalIgnoreCase) => new SolidColorBrush(Color.FromRgb(190, 49, 45)),
            _ => new SolidColorBrush(Color.FromRgb(76, 88, 96))
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

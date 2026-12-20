using System.Globalization;
using System.Reflection;
using PdfSharp.Drawing;
using PdfSharp.Fonts;
using PdfSharp.Pdf;
using PdfSharp.Pdf.IO;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Domain.Exceptions;

namespace QrDocAuth.Infrastructure.Pdf;

/// <summary>Работа с PDF через PdfSharp 6.x; для кириллицы используется встроенный шрифт PT Sans.</summary>
internal sealed class PdfService : IPdfService
{
    private const string FontFamily = "PT Sans";

    private static readonly CultureInfo Ru = new("ru-RU");
    private static readonly XPdfFontOptions UnicodeFont = new(PdfFontEncoding.Unicode);

    static PdfService()
    {
        GlobalFontSettings.FontResolver ??= new EmbeddedFontResolver();
    }

    public byte[] EmbedQrCode(byte[] pdfBytes, string qrImageBase64, double sizeMm = 30.0)
    {
        if (sizeMm is < 15 or > 80)
            throw new ArgumentOutOfRangeException(nameof(sizeMm), "Размер QR-кода должен быть от 15 до 80 мм.");

        using var input = new MemoryStream(pdfBytes);
        PdfDocument document;
        try
        {
            document = PdfReader.Open(input, PdfDocumentOpenMode.Modify);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw new DomainException("Не удалось прочитать PDF: файл повреждён или защищён паролем.");
        }
        using var _ = document;
        var page = document.Pages[document.PageCount - 1];
        var side = MmToPoints(sizeMm);

        using (var gfx = XGraphics.FromPdfPage(page))
        {
            DrawQr(gfx, qrImageBase64, page.Width.Point - side - 20, page.Height.Point - side - 20, side);
        }

        using var output = new MemoryStream();
        document.Save(output);
        return output.ToArray();
    }

    public byte[] CreateCertificate(PdfCertificateModel m)
    {
        using var document = new PdfDocument();
        document.Info.Title = m.Title;
        document.Info.Creator = "QR Doc Auth";

        var page = document.AddPage();
        page.Size = PdfSharp.PageSize.A4;
        using (var gfx = XGraphics.FromPdfPage(page))
        {
            var ink = XColor.FromArgb(0x27, 0x25, 0x1E);
            var graphite = XColor.FromArgb(0x72, 0x70, 0x6B);
            var left = 56.0;
            var width = page.Width.Point - 2 * left;

            var caption = new XFont(FontFamily, 11, XFontStyleEx.Regular, UnicodeFont);
            var body = new XFont(FontFamily, 14, XFontStyleEx.Regular, UnicodeFont);
            var title = new XFont(FontFamily, 24, XFontStyleEx.Bold, UnicodeFont);

            var y = 72.0;
            gfx.DrawString(m.IssuerName.ToUpper(Ru), caption, new XSolidBrush(graphite), new XRect(left, y, width, 16), XStringFormats.TopLeft);
            y += 24;

            var wrap = new PdfSharp.Drawing.Layout.XTextFormatter(gfx);
            wrap.DrawString(m.Title, title, new XSolidBrush(ink), new XRect(left, y, width, 70), XStringFormats.TopLeft);
            y += 84;

            void Row(string label, string value)
            {
                gfx.DrawString(label, caption, new XSolidBrush(graphite), new XRect(left, y, width, 14), XStringFormats.TopLeft);
                wrap.DrawString(value, body, new XSolidBrush(ink), new XRect(left, y + 14, width, 36), XStringFormats.TopLeft);
                y += 56;
            }

            Row("Владелец", m.HolderName);
            if (!string.IsNullOrWhiteSpace(m.Number)) Row("Номер", m.Number!);
            Row("Дата выдачи", m.IssuedAt.ToString("d MMMM yyyy", Ru));
            Row("Действителен до", m.ExpiresAt.ToString("d MMMM yyyy", Ru));

            var side = MmToPoints(46);
            var qrTop = page.Height.Point - side - 110;
            DrawQr(gfx, m.QrImageBase64, left, qrTop, side);

            var note = "Чтобы убедиться в подлинности, отсканируйте QR-код в сервисе проверки и сверьте реквизиты на экране с теми, что напечатаны выше.";
            var tf = new PdfSharp.Drawing.Layout.XTextFormatter(gfx);
            tf.DrawString(note, caption, new XSolidBrush(graphite),
                new XRect(left + side + 18, qrTop + 4, width - side - 18, side), XStringFormats.TopLeft);
        }

        using var output = new MemoryStream();
        document.Save(output);
        return output.ToArray();
    }

    private static void DrawQr(XGraphics gfx, string qrImageBase64, double x, double y, double side)
    {
        using var stream = new MemoryStream(Convert.FromBase64String(qrImageBase64));
        using var image = XImage.FromStream(stream);
        gfx.DrawImage(image, x, y, side, side);
    }

    private static double MmToPoints(double mm) => mm * 72.0 / 25.4;
}

/// <summary>Отдаёт PdfSharp шрифты PT Sans, вшитые в сборку; на сервере не нужны системные шрифты.</summary>
file sealed class EmbeddedFontResolver : IFontResolver
{
    private const string Regular = "PtSans-Regular";
    private const string Bold = "PtSans-Bold";

    public FontResolverInfo? ResolveTypeface(string familyName, bool isBold, bool isItalic) =>
        new(isBold ? Bold : Regular);

    public byte[]? GetFont(string faceName)
    {
        var resource = faceName == Bold ? "PT_Sans-Web-Bold.ttf" : "PT_Sans-Web-Regular.ttf";
        var assembly = Assembly.GetExecutingAssembly();
        var name = assembly.GetManifestResourceNames().First(n => n.EndsWith(resource, StringComparison.Ordinal));
        using var stream = assembly.GetManifestResourceStream(name)!;
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }
}

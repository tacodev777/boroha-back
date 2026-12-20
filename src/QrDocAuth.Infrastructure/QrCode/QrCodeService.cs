using System.Text;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Domain.Exceptions;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SixLabors.ImageSharp.Processing;
using ZXing;
using ZXing.Common;
using ZXing.QrCode.Internal;

namespace QrDocAuth.Infrastructure.QrCode;

/// <summary>Генерация и декодирование QR-кодов: кодирование - ZXing.Net, растеризация и чтение файлов - ImageSharp.</summary>
internal sealed class QrCodeService : IQrCodeService
{
    private const int QuietZone = 4;
    private const int MinModulePixels = 6;
    private const int TargetImagePixels = 720;

    public string GenerateQrBase64(string payload, char errorCorrection = 'M')
    {
        var qr = Encode(payload, errorCorrection);
        var matrix = qr.Matrix;
        var modules = matrix.Width;
        var total = modules + 2 * QuietZone;
        var scale = Math.Max(MinModulePixels, TargetImagePixels / total);
        var side = total * scale;

        using var image = new Image<L8>(side, side, new L8(255));
        image.ProcessPixelRows(rows =>
        {
            for (var y = 0; y < side; y++)
            {
                var row = rows.GetRowSpan(y);
                var my = y / scale - QuietZone;
                if (my < 0 || my >= modules) continue;
                for (var x = 0; x < side; x++)
                {
                    var mx = x / scale - QuietZone;
                    if (mx >= 0 && mx < modules && matrix[mx, my] == 1)
                        row[x] = new L8(0);
                }
            }
        });

        using var ms = new MemoryStream();
        image.SaveAsPng(ms);
        return Convert.ToBase64String(ms.ToArray());
    }

    public QrCodeInfo Analyze(string payload, char errorCorrection = 'M')
    {
        var qr = Encode(payload, errorCorrection);
        return new QrCodeInfo(qr.Version.VersionNumber, qr.Matrix.Width, Encoding.UTF8.GetByteCount(payload), char.ToUpperInvariant(errorCorrection));
    }

    public string DecodeQrBase64(string imageBase64) => Decode(imageBase64, allowPure: true);

    /// <summary>
    /// Читает QR-код. Режим <paramref name="allowPure"/> быстро справляется с «чистыми» PNG, выданными самой системой;
    /// остальные проходы повторяют работу камеры: две бинаризации, увеличение мелких снимков и инверсия.
    /// </summary>
    internal string Decode(string imageBase64, bool allowPure)
    {
        byte[] bytes;
        try { bytes = Convert.FromBase64String(imageBase64); }
        catch (System.FormatException) { throw new QrCodeException("Изображение передано в неверной кодировке."); }

        Image<L8> image;
        try { image = Image.Load<L8>(bytes); }
        catch (Exception e) when (e is UnknownImageFormatException or InvalidImageContentException)
        {
            throw new QrCodeException("Файл не похож на изображение (нужен PNG или JPEG).", e);
        }

        using (image)
        {
            var text = (allowPure ? TryDecode(image, DecodeMode.Pure) : null)
                       ?? TryDecode(image, DecodeMode.Hybrid)
                       ?? TryDecode(image, DecodeMode.Global);

            if (text is null && image.Width < 1200)
            {
                foreach (var factor in new[] { 2, 3 })
                {
                    using var big = image.Clone(x => x.Resize(image.Width * factor, image.Height * factor, KnownResamplers.Bicubic));
                    text = TryDecode(big, DecodeMode.Hybrid) ?? TryDecode(big, DecodeMode.Global);
                    if (text is not null) break;
                }
            }

            return text ?? TryDecode(image, DecodeMode.HybridInverted)
                   ?? throw new QrCodeException("QR-код на изображении не найден.");
        }
    }

    private enum DecodeMode { Pure, Hybrid, Global, HybridInverted }

    private static string? TryDecode(Image<L8> image, DecodeMode mode)
    {
        var gray = new byte[image.Width * image.Height];
        image.CopyPixelDataTo(gray);
        LuminanceSource source = new RGBLuminanceSource(gray, image.Width, image.Height, RGBLuminanceSource.BitmapFormat.Gray8);
        if (mode == DecodeMode.HybridInverted) source = source.invert();

        var hints = new Dictionary<DecodeHintType, object> { [DecodeHintType.CHARACTER_SET] = "UTF-8" };
        if (mode == DecodeMode.Pure) hints[DecodeHintType.PURE_BARCODE] = true; else hints[DecodeHintType.TRY_HARDER] = true;
        Binarizer binarizer = mode == DecodeMode.Global ? new GlobalHistogramBinarizer(source) : new HybridBinarizer(source);

        try
        {
            return new ZXing.QrCode.QRCodeReader().decode(new BinaryBitmap(binarizer), hints)?.Text;
        }
        catch (ReaderException)
        {
            return null;
        }
    }

    private static ZXing.QrCode.Internal.QRCode Encode(string payload, char errorCorrection)
    {
        var level = char.ToUpperInvariant(errorCorrection) switch
        {
            'L' => ErrorCorrectionLevel.L,
            'M' => ErrorCorrectionLevel.M,
            'Q' => ErrorCorrectionLevel.Q,
            'H' => ErrorCorrectionLevel.H,
            _ => throw new ArgumentOutOfRangeException(nameof(errorCorrection), "Допустимы уровни L, M, Q, H."),
        };

        var hints = new Dictionary<EncodeHintType, object> { [EncodeHintType.CHARACTER_SET] = "UTF-8" };
        try
        {
            return ZXing.QrCode.Internal.Encoder.encode(payload, level, hints);
        }
        catch (WriterException e)
        {
            throw new QrCodeException("Данные не помещаются в QR-код.", e);
        }
    }
}

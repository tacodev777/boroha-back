namespace QrDocAuth.Application.Abstractions;

/// <summary>Данные для печатного листа с QR-кодом.</summary>
public sealed record PdfCertificateModel(
    string Title,
    string? Number,
    string HolderName,
    string IssuerName,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    string QrImageBase64);

/// <summary>Сервис работы с PDF: печатный лист и встраивание QR-кода.</summary>
public interface IPdfService
{
    /// <summary>Встраивает QR-код в правый нижний угол последней страницы существующего PDF.</summary>
    /// <param name="pdfBytes">Исходный PDF.</param>
    /// <param name="qrImageBase64">PNG QR-кода в base64.</param>
    /// <param name="sizeMm">Размер QR в миллиметрах.</param>
    byte[] EmbedQrCode(byte[] pdfBytes, string qrImageBase64, double sizeMm = 30.0);

    /// <summary>Создаёт одностраничный лист с реквизитами документа и QR-кодом.</summary>
    byte[] CreateCertificate(PdfCertificateModel model);
}

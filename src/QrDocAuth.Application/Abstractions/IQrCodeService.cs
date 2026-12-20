namespace QrDocAuth.Application.Abstractions;

/// <summary>Параметры сформированного QR-кода.</summary>
/// <param name="Version">Версия QR (1–40).</param>
/// <param name="Modules">Число модулей по стороне без «тихой зоны».</param>
/// <param name="PayloadBytes">Размер данных в байтах (UTF-8).</param>
/// <param name="ErrorCorrection">Уровень коррекции ошибок: L, M, Q или H.</param>
public readonly record struct QrCodeInfo(int Version, int Modules, int PayloadBytes, char ErrorCorrection);

/// <summary>Сервис генерации и декодирования QR-кодов.</summary>
public interface IQrCodeService
{
    /// <summary>Генерирует PNG QR-кода для переданных данных и возвращает его в base64.</summary>
    /// <param name="payload">Содержимое кода.</param>
    /// <param name="errorCorrection">Уровень коррекции ошибок: L, M, Q или H.</param>
    string GenerateQrBase64(string payload, char errorCorrection = 'M');

    /// <summary>Определяет версию и размер QR-кода, не создавая изображение.</summary>
    QrCodeInfo Analyze(string payload, char errorCorrection = 'M');

    /// <summary>Декодирует QR-код из PNG или JPEG (base64) и возвращает его содержимое.</summary>
    string DecodeQrBase64(string imageBase64);
}

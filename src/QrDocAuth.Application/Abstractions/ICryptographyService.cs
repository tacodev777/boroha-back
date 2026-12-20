namespace QrDocAuth.Application.Abstractions;

/// <summary>Сервис криптографических операций (хеширование, подпись и проверка).</summary>
public interface ICryptographyService
{
    /// <summary>Вычисляет SHA-256 данных и возвращает hex-строку в нижнем регистре.</summary>
    string ComputeHash(byte[] data);

    /// <summary>Подписывает сообщение выбранным алгоритмом (хеширование выполняется внутри).</summary>
    /// <param name="message">Подписываемые байты.</param>
    /// <param name="privateKey">Приватный ключ в base64.</param>
    /// <param name="algorithm">RSA2048 | ECDSA_P256 | GOST3410_2012_256.</param>
    /// <returns>Подпись в base64.</returns>
    string Sign(byte[] message, string privateKey, string algorithm);

    /// <summary>Проверяет подпись; при некорректном формате ключа или подписи возвращает false.</summary>
    bool Verify(byte[] message, string signatureBase64, string publicKey, string algorithm);

    /// <summary>Создаёт ключевую пару и возвращает публичный и приватный ключи в base64.</summary>
    (string PublicKey, string PrivateKey) GenerateKeyPair(string algorithm);

    /// <summary>Короткий отпечаток публичного ключа (первые 8 байт SHA-256, hex с разделителями).</summary>
    string Fingerprint(string publicKey);
}

using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using QrDocAuth.Application.Abstractions;

namespace QrDocAuth.Infrastructure.Crypto;

/// <summary>Параметры шифрования приватных ключей.</summary>
public sealed class KeyProtectionOptions
{
    public const string Section = "KeyProtection";

    /// <summary>Мастер-ключ AES-256 в base64 (32 байта). В промышленной среде задаётся переменной окружения.</summary>
    public string MasterKey { get; set; } = string.Empty;
}

/// <summary>Шифрование приватных ключей алгоритмом AES-256-GCM; формат значения: nonce(12) || tag(16) || шифртекст.</summary>
internal sealed class AesGcmKeyProtector : IKeyProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly byte[] _key;

    public AesGcmKeyProtector(IOptions<KeyProtectionOptions> options)
    {
        var raw = options.Value.MasterKey;
        try { _key = Convert.FromBase64String(raw); }
        catch (FormatException) { throw new InvalidOperationException("KeyProtection:MasterKey должен быть строкой base64."); }
        if (_key.Length != 32)
            throw new InvalidOperationException("KeyProtection:MasterKey должен содержать ровно 32 байта (base64).");
    }

    public string Protect(string plain)
    {
        var data = Encoding.UTF8.GetBytes(plain);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipher = new byte[data.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(nonce, data, cipher, tag);

        return Convert.ToBase64String([.. nonce, .. tag, .. cipher]);
    }

    public string Unprotect(string protectedValue)
    {
        var blob = Convert.FromBase64String(protectedValue);
        if (blob.Length < NonceSize + TagSize)
            throw new CryptographicException("Защищённое значение повреждено.");

        var nonce = blob.AsSpan(0, NonceSize);
        var tag = blob.AsSpan(NonceSize, TagSize);
        var cipher = blob.AsSpan(NonceSize + TagSize);
        var plain = new byte[cipher.Length];

        using var aes = new AesGcm(_key, TagSize);
        aes.Decrypt(nonce, cipher, tag, plain);
        return Encoding.UTF8.GetString(plain);
    }
}

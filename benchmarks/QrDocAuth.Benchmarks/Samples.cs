using System.Text;
using QrDocAuth.Application.Payload;
using QrDocAuth.Infrastructure.Crypto;

namespace QrDocAuth.Benchmarks;

/// <summary>Типовой документ и ключи для всех экспериментов, чтобы алгоритмы сравнивались на одних и тех же реквизитах.</summary>
internal static class Samples
{
    public static readonly CryptographyService Crypto = new();
    public static readonly string[] Algorithms = [SignatureAlgorithms.Rsa2048, SignatureAlgorithms.EcdsaP256, SignatureAlgorithms.Gost2012_256];

    public static string Label(string algorithm) => algorithm switch
    {
        SignatureAlgorithms.Rsa2048 => "RSA-2048",
        SignatureAlgorithms.EcdsaP256 => "ECDSA P-256",
        _ => "ГОСТ Р 34.10-2012",
    };

    /// <summary>Подписанный payload со средними по длине реквизитами (диплом магистра).</summary>
    public static QrPayload Build(string algorithm, (string Pub, string Priv) keys, bool embedKey, int variant = 0)
    {
        var now = DateTimeOffset.UtcNow;
        var unsigned = new QrPayload
        {
            DocumentId = Guid.NewGuid(),
            KeyId = Guid.NewGuid(),
            Algorithm = algorithm,
            Issuer = "Донецкий национальный университет",
            Title = "Диплом магистра",
            Number = $"М № {100000 + variant}",
            Holder = "Иванов Иван Иванович",
            ContentHash = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant(),
            IssuedAt = now.ToUnixTimeSeconds(),
            ExpiresAt = now.AddYears(5).ToUnixTimeSeconds(),
            Nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12)).ToLowerInvariant(),
        };
        var sig = Crypto.Sign(Encoding.UTF8.GetBytes(unsigned.CanonicalMessage()), keys.Priv, algorithm);
        return unsigned with { Signature = sig, PublicKey = embedKey ? keys.Pub : null };
    }

    public static (string Pub, string Priv) NewKeys(string algorithm) => Crypto.GenerateKeyPair(algorithm);
}

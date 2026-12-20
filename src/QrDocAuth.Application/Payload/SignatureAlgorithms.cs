namespace QrDocAuth.Application.Payload;

/// <summary>Идентификаторы поддерживаемых алгоритмов подписи.</summary>
public static class SignatureAlgorithms
{
    public const string Rsa2048 = "RSA2048";
    public const string EcdsaP256 = "ECDSA_P256";
    public const string Gost2012_256 = "GOST3410_2012_256";

    public static readonly IReadOnlyList<string> All = [Rsa2048, EcdsaP256, Gost2012_256];

    public static bool IsSupported(string? algorithm) =>
        algorithm is not null && All.Contains(algorithm, StringComparer.Ordinal);
}

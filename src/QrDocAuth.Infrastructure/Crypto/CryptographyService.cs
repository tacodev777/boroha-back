using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.Payload;

namespace QrDocAuth.Infrastructure.Crypto;

/// <summary>
/// Реализация криптографических операций.
/// RSA-2048 (PSS, SHA-256) и ECDSA P-256 (SHA-256, формат r||s) - System.Security.Cryptography.
/// ГОСТ Р 34.10-2012 (256 бит, хеш Стрибог-256) - BouncyCastle.
/// Ключи хранятся в base64: SPKI/PKCS#8 для RSA и ECDSA, X||Y и D (по 32 байта) для ГОСТ.
/// </summary>
internal sealed class CryptographyService : ICryptographyService
{
    private static readonly DerObjectIdentifier GostCurveA = new("1.2.643.7.1.2.1.1.1");

    public string ComputeHash(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    public string Sign(byte[] message, string privateKey, string algorithm) => algorithm switch
    {
        SignatureAlgorithms.Rsa2048 => SignRsa(message, privateKey),
        SignatureAlgorithms.EcdsaP256 => SignEcdsa(message, privateKey),
        SignatureAlgorithms.Gost2012_256 => SignGost(message, privateKey),
        _ => throw new NotSupportedException($"Алгоритм {algorithm} не поддерживается."),
    };

    public bool Verify(byte[] message, string signatureBase64, string publicKey, string algorithm)
    {
        try
        {
            return algorithm switch
            {
                SignatureAlgorithms.Rsa2048 => VerifyRsa(message, signatureBase64, publicKey),
                SignatureAlgorithms.EcdsaP256 => VerifyEcdsa(message, signatureBase64, publicKey),
                SignatureAlgorithms.Gost2012_256 => VerifyGost(message, signatureBase64, publicKey),
                _ => false,
            };
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException or InvalidOperationException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    public (string PublicKey, string PrivateKey) GenerateKeyPair(string algorithm) => algorithm switch
    {
        SignatureAlgorithms.Rsa2048 => GenerateRsa(),
        SignatureAlgorithms.EcdsaP256 => GenerateEcdsa(),
        SignatureAlgorithms.Gost2012_256 => GenerateGost(),
        _ => throw new NotSupportedException($"Алгоритм {algorithm} не поддерживается."),
    };

    public string Fingerprint(string publicKey)
    {
        var digest = SHA256.HashData(Convert.FromBase64String(publicKey));
        return string.Join(':', digest.Take(8).Select(b => b.ToString("X2")));
    }

    private static string SignRsa(byte[] message, string privateKey)
    {
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(privateKey), out _);
        return Convert.ToBase64String(rsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }

    private static bool VerifyRsa(byte[] message, string signatureBase64, string publicKey)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKey), out _);
        return rsa.VerifyData(message, Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    private static (string, string) GenerateRsa()
    {
        using var rsa = RSA.Create(2048);
        return (Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()), Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()));
    }

    private static string SignEcdsa(byte[] message, string privateKey)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(privateKey), out _);
        return Convert.ToBase64String(ecdsa.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    private static bool VerifyEcdsa(byte[] message, string signatureBase64, string publicKey)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKey), out _);
        return ecdsa.VerifyData(message, Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static (string, string) GenerateEcdsa()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo()), Convert.ToBase64String(ecdsa.ExportPkcs8PrivateKey()));
    }

    private static ECNamedDomainParameters GostDomain()
    {
        var x9 = ECGost3410NamedCurves.GetByOid(GostCurveA);
        return new ECNamedDomainParameters(GostCurveA, x9.Curve, x9.G, x9.N, x9.H);
    }

    private static byte[] Streebog256(byte[] message)
    {
        var digest = new Gost3411_2012_256Digest();
        digest.BlockUpdate(message, 0, message.Length);
        var hash = new byte[digest.GetDigestSize()];
        digest.DoFinal(hash, 0);
        return hash;
    }

    private static string SignGost(byte[] message, string privateKey)
    {
        var d = new BigInteger(1, Convert.FromBase64String(privateKey));
        var signer = new ECGost3410Signer();
        signer.Init(true, new ParametersWithRandom(new ECPrivateKeyParameters("ECGOST3410", d, GostDomain()), new SecureRandom()));
        var rs = signer.GenerateSignature(Streebog256(message));

        var bytes = new byte[64];
        PadTo32(rs[0], bytes, 0);
        PadTo32(rs[1], bytes, 32);
        return Convert.ToBase64String(bytes);
    }

    private static bool VerifyGost(byte[] message, string signatureBase64, string publicKey)
    {
        var domain = GostDomain();
        var pub = Convert.FromBase64String(publicKey);
        var sig = Convert.FromBase64String(signatureBase64);
        if (pub.Length != 64 || sig.Length != 64) return false;

        var point = domain.Curve.CreatePoint(new BigInteger(1, pub[..32]), new BigInteger(1, pub[32..]));
        if (point.IsInfinity || !point.IsValid()) return false;

        var signer = new ECGost3410Signer();
        signer.Init(false, new ECPublicKeyParameters("ECGOST3410", point, domain));
        return signer.VerifySignature(Streebog256(message), new BigInteger(1, sig[..32]), new BigInteger(1, sig[32..]));
    }

    private static (string, string) GenerateGost()
    {
        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(GostDomain(), new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        var priv = (ECPrivateKeyParameters)pair.Private;
        var pub = (ECPublicKeyParameters)pair.Public;

        var d = new byte[32];
        PadTo32(priv.D, d, 0);
        var q = new byte[64];
        PadTo32(pub.Q.AffineXCoord.ToBigInteger(), q, 0);
        PadTo32(pub.Q.AffineYCoord.ToBigInteger(), q, 32);
        return (Convert.ToBase64String(q), Convert.ToBase64String(d));
    }

    private static void PadTo32(BigInteger n, byte[] dest, int offset)
    {
        var src = n.ToByteArrayUnsigned();
        var len = Math.Min(src.Length, 32);
        Array.Copy(src, src.Length - len, dest, offset + 32 - len, len);
    }
}

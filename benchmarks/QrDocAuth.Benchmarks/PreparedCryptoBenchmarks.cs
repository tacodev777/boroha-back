using System.Security.Cryptography;
using System.Text;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using QrDocAuth.Application.Payload;

namespace QrDocAuth.Benchmarks;

/// <summary>
/// Чистая стоимость самих алгоритмов: ключ разобран один раз, замеряется только подпись или проверка.
/// Разница с <see cref="CryptoBenchmarks"/> показывает, сколько времени сервис тратит на разбор ключа при каждом запросе.
/// </summary>
[MemoryDiagnoser]
[SimpleJob(warmupCount: 3, iterationCount: 15)]
public class PreparedCryptoBenchmarks
{
    private byte[] _message = null!;

    private RSA _rsa = null!;
    private byte[] _rsaSig = null!;

    private ECDsa _ec = null!;
    private byte[] _ecSig = null!;

    private ECGost3410Signer _gostSigner = null!, _gostVerifier = null!;
    private byte[] _gostDigest = null!;
    private BigInteger _gostR = null!, _gostS = null!;

    [GlobalSetup]
    public void Setup()
    {
        _message = Encoding.UTF8.GetBytes(Samples.Build(SignatureAlgorithms.EcdsaP256, Samples.NewKeys(SignatureAlgorithms.EcdsaP256), false).CanonicalMessage());

        _rsa = RSA.Create(2048);
        _rsaSig = _rsa.SignData(_message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        _ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _ecSig = _ec.SignData(_message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        var oid = new DerObjectIdentifier("1.2.643.7.1.2.1.1.1");
        var x9 = ECGost3410NamedCurves.GetByOid(oid);
        var domain = new ECNamedDomainParameters(oid, x9.Curve, x9.G, x9.N, x9.H);
        var gen = new Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator();
        gen.Init(new ECKeyGenerationParameters(domain, new SecureRandom()));
        var pair = gen.GenerateKeyPair();

        var digest = new Gost3411_2012_256Digest();
        digest.BlockUpdate(_message, 0, _message.Length);
        _gostDigest = new byte[digest.GetDigestSize()];
        digest.DoFinal(_gostDigest, 0);

        _gostSigner = new ECGost3410Signer();
        _gostSigner.Init(true, new ParametersWithRandom(pair.Private, new SecureRandom()));
        var rs = _gostSigner.GenerateSignature(_gostDigest);
        (_gostR, _gostS) = (rs[0], rs[1]);

        _gostVerifier = new ECGost3410Signer();
        _gostVerifier.Init(false, pair.Public);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _rsa.Dispose();
        _ec.Dispose();
    }

    [Benchmark] public byte[] Sign_Rsa() => _rsa.SignData(_message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    [Benchmark] public byte[] Sign_Ecdsa() => _ec.SignData(_message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    [Benchmark] public BigInteger[] Sign_Gost() => _gostSigner.GenerateSignature(_gostDigest);

    [Benchmark] public bool Verify_Rsa() => _rsa.VerifyData(_message, _rsaSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    [Benchmark] public bool Verify_Ecdsa() => _ec.VerifyData(_message, _ecSig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    [Benchmark] public bool Verify_Gost() => _gostVerifier.VerifySignature(_gostDigest, _gostR, _gostS);
}

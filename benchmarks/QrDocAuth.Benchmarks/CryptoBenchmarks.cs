using System.Text;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Order;
using QrDocAuth.Application.Payload;
using QrDocAuth.Infrastructure.Crypto;
using QrDocAuth.Infrastructure.QrCode;

namespace QrDocAuth.Benchmarks;

/// <summary>
/// Эксперимент 2. Скорость операций подписи, проверки и формирования QR для трёх алгоритмов.
/// Запуск: dotnet run -c Release --project benchmarks/QrDocAuth.Benchmarks -- bench
/// </summary>
[MemoryDiagnoser]
[Orderer(SummaryOrderPolicy.Declared)]
[SimpleJob(warmupCount: 3, iterationCount: 15)]
public class CryptoBenchmarks
{
    private readonly CryptographyService _crypto = new();
    private readonly QrCodeService _qr = new();
    private byte[] _message = null!;
    private (string Pub, string Priv) _rsa, _ec, _gost;
    private string _rsaSig = null!, _ecSig = null!, _gostSig = null!;
    private string _rsaJson = null!, _ecJson = null!, _gostJson = null!;
    private byte[] _1Kb = null!, _1Mb = null!;

    [GlobalSetup]
    public void Setup()
    {
        _rsa = Samples.NewKeys(SignatureAlgorithms.Rsa2048);
        _ec = Samples.NewKeys(SignatureAlgorithms.EcdsaP256);
        _gost = Samples.NewKeys(SignatureAlgorithms.Gost2012_256);

        var payload = Samples.Build(SignatureAlgorithms.EcdsaP256, _ec, false);
        _message = Encoding.UTF8.GetBytes(payload.CanonicalMessage());

        _rsaSig = _crypto.Sign(_message, _rsa.Priv, SignatureAlgorithms.Rsa2048);
        _ecSig = _crypto.Sign(_message, _ec.Priv, SignatureAlgorithms.EcdsaP256);
        _gostSig = _crypto.Sign(_message, _gost.Priv, SignatureAlgorithms.Gost2012_256);

        _rsaJson = Samples.Build(SignatureAlgorithms.Rsa2048, _rsa, false).ToJson();
        _ecJson = Samples.Build(SignatureAlgorithms.EcdsaP256, _ec, false).ToJson();
        _gostJson = Samples.Build(SignatureAlgorithms.Gost2012_256, _gost, false).ToJson();

        _1Kb = new byte[1024];
        _1Mb = new byte[1024 * 1024];
    }

    [Benchmark, BenchmarkCategory("Sign")] public string Sign_Rsa() => _crypto.Sign(_message, _rsa.Priv, SignatureAlgorithms.Rsa2048);
    [Benchmark, BenchmarkCategory("Sign")] public string Sign_Ecdsa() => _crypto.Sign(_message, _ec.Priv, SignatureAlgorithms.EcdsaP256);
    [Benchmark, BenchmarkCategory("Sign")] public string Sign_Gost() => _crypto.Sign(_message, _gost.Priv, SignatureAlgorithms.Gost2012_256);

    [Benchmark, BenchmarkCategory("Verify")] public bool Verify_Rsa() => _crypto.Verify(_message, _rsaSig, _rsa.Pub, SignatureAlgorithms.Rsa2048);
    [Benchmark, BenchmarkCategory("Verify")] public bool Verify_Ecdsa() => _crypto.Verify(_message, _ecSig, _ec.Pub, SignatureAlgorithms.EcdsaP256);
    [Benchmark, BenchmarkCategory("Verify")] public bool Verify_Gost() => _crypto.Verify(_message, _gostSig, _gost.Pub, SignatureAlgorithms.Gost2012_256);

    [Benchmark, BenchmarkCategory("KeyGen")] public (string, string) KeyGen_Rsa() => _crypto.GenerateKeyPair(SignatureAlgorithms.Rsa2048);
    [Benchmark, BenchmarkCategory("KeyGen")] public (string, string) KeyGen_Ecdsa() => _crypto.GenerateKeyPair(SignatureAlgorithms.EcdsaP256);
    [Benchmark, BenchmarkCategory("KeyGen")] public (string, string) KeyGen_Gost() => _crypto.GenerateKeyPair(SignatureAlgorithms.Gost2012_256);

    [Benchmark, BenchmarkCategory("QrRender")] public string QrRender_Rsa() => _qr.GenerateQrBase64(_rsaJson);
    [Benchmark, BenchmarkCategory("QrRender")] public string QrRender_Ecdsa() => _qr.GenerateQrBase64(_ecJson);
    [Benchmark, BenchmarkCategory("QrRender")] public string QrRender_Gost() => _qr.GenerateQrBase64(_gostJson);

    private string? _rsaPng, _ecPng, _gostPng;

    [Benchmark, BenchmarkCategory("QrDecode")] public string QrDecode_Rsa() => _qr.DecodeQrBase64(_rsaPng ??= _qr.GenerateQrBase64(_rsaJson));
    [Benchmark, BenchmarkCategory("QrDecode")] public string QrDecode_Ecdsa() => _qr.DecodeQrBase64(_ecPng ??= _qr.GenerateQrBase64(_ecJson));
    [Benchmark, BenchmarkCategory("QrDecode")] public string QrDecode_Gost() => _qr.DecodeQrBase64(_gostPng ??= _qr.GenerateQrBase64(_gostJson));

    [Benchmark, BenchmarkCategory("Hash")] public string Sha256_1Kb() => _crypto.ComputeHash(_1Kb);
    [Benchmark, BenchmarkCategory("Hash")] public string Sha256_1Mb() => _crypto.ComputeHash(_1Mb);
}

using System.Text;
using QrDocAuth.Infrastructure.Crypto;

namespace QrDocAuth.Tests;

public class CryptographyServiceTests
{
    private readonly CryptographyService _sut = new();
    private static readonly byte[] Message = Encoding.UTF8.GetBytes("реквизиты документа");

    public static TheoryData<string> AllAlgorithms => new(Harness.Algorithms);

    [Theory, MemberData(nameof(AllAlgorithms))]
    public void SignThenVerify_ReturnsTrue(string algorithm)
    {
        var (pub, priv) = _sut.GenerateKeyPair(algorithm);

        var signature = _sut.Sign(Message, priv, algorithm);

        Assert.True(_sut.Verify(Message, signature, pub, algorithm));
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public void Verify_ChangedMessage_ReturnsFalse(string algorithm)
    {
        var (pub, priv) = _sut.GenerateKeyPair(algorithm);
        var signature = _sut.Sign(Message, priv, algorithm);

        Assert.False(_sut.Verify(Encoding.UTF8.GetBytes("реквизиты документа."), signature, pub, algorithm));
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public void Verify_ForeignKey_ReturnsFalse(string algorithm)
    {
        var (_, priv) = _sut.GenerateKeyPair(algorithm);
        var (otherPub, _) = _sut.GenerateKeyPair(algorithm);
        var signature = _sut.Sign(Message, priv, algorithm);

        Assert.False(_sut.Verify(Message, signature, otherPub, algorithm));
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public void Verify_CorruptedSignatureOrKey_ReturnsFalseWithoutThrowing(string algorithm)
    {
        var (pub, priv) = _sut.GenerateKeyPair(algorithm);
        var signature = _sut.Sign(Message, priv, algorithm);

        Assert.False(_sut.Verify(Message, "не-base64!", pub, algorithm));
        Assert.False(_sut.Verify(Message, signature, "AAAA", algorithm));
        Assert.False(_sut.Verify(Message, Convert.ToBase64String(new byte[10]), pub, algorithm));
    }

    [Theory]
    [InlineData("RSA2048", 256)]
    [InlineData("ECDSA_P256", 64)]
    [InlineData("GOST3410_2012_256", 64)]
    public void Sign_ProducesExpectedSignatureLength(string algorithm, int expectedBytes)
    {
        var (_, priv) = _sut.GenerateKeyPair(algorithm);

        Assert.Equal(expectedBytes, Convert.FromBase64String(_sut.Sign(Message, priv, algorithm)).Length);
    }

    [Fact]
    public void Verify_AlgorithmMismatch_ReturnsFalse()
    {
        var (pub, priv) = _sut.GenerateKeyPair("ECDSA_P256");
        var signature = _sut.Sign(Message, priv, "ECDSA_P256");

        Assert.False(_sut.Verify(Message, signature, pub, "RSA2048"));
        Assert.False(_sut.Verify(Message, signature, pub, "GOST3410_2012_256"));
    }

    [Fact]
    public void Sign_UnknownAlgorithm_Throws() =>
        Assert.Throws<NotSupportedException>(() => _sut.Sign(Message, "AAAA", "MD5"));

    [Fact]
    public void ComputeHash_IsSha256Hex() =>
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", _sut.ComputeHash([]));

    [Fact]
    public void Fingerprint_IsStableAndKeySpecific()
    {
        var (a, _) = _sut.GenerateKeyPair("ECDSA_P256");
        var (b, _) = _sut.GenerateKeyPair("ECDSA_P256");

        Assert.Equal(_sut.Fingerprint(a), _sut.Fingerprint(a));
        Assert.NotEqual(_sut.Fingerprint(a), _sut.Fingerprint(b));
        Assert.Matches("^([0-9A-F]{2}:){7}[0-9A-F]{2}$", _sut.Fingerprint(a));
    }
}

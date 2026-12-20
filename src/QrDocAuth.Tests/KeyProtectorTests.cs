using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using QrDocAuth.Infrastructure.Crypto;

namespace QrDocAuth.Tests;

public class KeyProtectorTests
{
    private static AesGcmKeyProtector Create(byte seed = 1) =>
        new(Options.Create(new KeyProtectionOptions { MasterKey = Convert.ToBase64String(Enumerable.Repeat(seed, 32).ToArray()) }));

    [Fact]
    public void ProtectThenUnprotect_ReturnsOriginal()
    {
        var sut = Create();

        Assert.Equal("секретный ключ", sut.Unprotect(sut.Protect("секретный ключ")));
    }

    [Fact]
    public void Protect_IsRandomisedAndHidesPlaintext()
    {
        var sut = Create();

        var a = sut.Protect("ключ");
        var b = sut.Protect("ключ");

        Assert.NotEqual(a, b);
        Assert.DoesNotContain("ключ", a);
    }

    [Fact]
    public void Unprotect_WrongMasterKey_Throws()
    {
        var blob = Create(1).Protect("ключ");

        Assert.ThrowsAny<CryptographicException>(() => Create(2).Unprotect(blob));
    }

    [Fact]
    public void Unprotect_TamperedBlob_Throws()
    {
        var sut = Create();
        var bytes = Convert.FromBase64String(sut.Protect("ключ"));
        bytes[^1] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() => sut.Unprotect(Convert.ToBase64String(bytes)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("не base64")]
    [InlineData("AAAA")]
    public void Constructor_InvalidMasterKey_Throws(string key) =>
        Assert.Throws<InvalidOperationException>(() =>
            new AesGcmKeyProtector(Options.Create(new KeyProtectionOptions { MasterKey = key })));
}

using QrDocAuth.Application.Payload;

namespace QrDocAuth.Tests;

public class QrPayloadTests
{
    private static QrPayload Sample() => new()
    {
        DocumentId = Guid.Parse("11111111-1111-1111-1111-111111111111"),
        KeyId = Guid.Parse("22222222-2222-2222-2222-222222222222"),
        Algorithm = "ECDSA_P256",
        Issuer = "Донецкий национальный университет",
        Title = "Диплом магистра",
        Number = "М № 001",
        Holder = "Петров П. П.",
        ContentHash = new string('a', 64),
        IssuedAt = 1_700_000_000,
        ExpiresAt = 1_800_000_000,
        Nonce = "abc",
        Signature = "c2ln",
    };

    [Fact]
    public void Json_RoundTrip_PreservesAllFields()
    {
        var original = Sample();

        Assert.True(QrPayload.TryParse(original.ToJson(), out var parsed));
        Assert.Equal(original, parsed);
    }

    [Fact]
    public void Json_KeepsCyrillicUnescaped()
    {
        var json = Sample().ToJson();

        Assert.Contains("Донецкий национальный университет", json);
        Assert.DoesNotContain("\\u", json);
    }

    [Fact]
    public void Json_OmitsEmptyOptionalFields()
    {
        var json = (Sample() with { Number = null }).ToJson();

        Assert.DoesNotContain("\"n\"", json);
        Assert.DoesNotContain("\"pk\"", json);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("не json")]
    [InlineData("[1,2,3]")]
    [InlineData("{\"v\":\"один\"}")]
    public void TryParse_Garbage_ReturnsFalse(string text) =>
        Assert.False(QrPayload.TryParse(text, out _));

    [Fact]
    public void TryParse_Oversized_ReturnsFalse() =>
        Assert.False(QrPayload.TryParse("{\"t\":\"" + new string('x', 9000) + "\"}", out _));

    [Fact]
    public void CanonicalMessage_ChangesWithEverySignedField()
    {
        var baseline = Sample().CanonicalMessage();
        var variants = new[]
        {
            Sample() with { Title = "Диплом бакалавра" },
            Sample() with { Holder = "Сидоров С. С." },
            Sample() with { Number = "М № 002" },
            Sample() with { Issuer = "Другой вуз" },
            Sample() with { ContentHash = new string('b', 64) },
            Sample() with { ExpiresAt = 1_900_000_000 },
            Sample() with { IssuedAt = 1_600_000_000 },
            Sample() with { Nonce = "xyz" },
            Sample() with { Algorithm = "RSA2048" },
            Sample() with { KeyId = Guid.NewGuid() },
            Sample() with { DocumentId = Guid.NewGuid() },
        };

        Assert.All(variants, v => Assert.NotEqual(baseline, v.CanonicalMessage()));
    }

    [Fact]
    public void CanonicalMessage_IgnoresSignatureAndEmbeddedKey()
    {
        var baseline = Sample().CanonicalMessage();

        Assert.Equal(baseline, (Sample() with { Signature = "другая", PublicKey = "ключ" }).CanonicalMessage());
    }
}

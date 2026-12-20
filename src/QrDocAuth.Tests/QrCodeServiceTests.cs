using QrDocAuth.Domain.Exceptions;
using QrDocAuth.Infrastructure.QrCode;

namespace QrDocAuth.Tests;

public class QrCodeServiceTests
{
    private readonly QrCodeService _sut = new();

    [Theory]
    [InlineData("простая строка")]
    [InlineData("{\"v\":1,\"t\":\"Диплом\",\"h\":\"Иванов И. И.\"}")]
    public void GenerateThenDecode_RoundTrip(string text) =>
        Assert.Equal(text, _sut.DecodeQrBase64(_sut.GenerateQrBase64(text)));

    [Fact]
    public void GenerateThenDecode_LargePayload_RoundTrip()
    {
        var text = new string('Я', 600) + Guid.NewGuid();

        Assert.Equal(text, _sut.DecodeQrBase64(_sut.GenerateQrBase64(text)));
    }

    [Fact]
    public void GenerateThenDecode_RandomPayloads_NeverFail()
    {
        var rnd = new Random(42);
        for (var i = 0; i < 300; i++)
        {
            var noise = Convert.ToBase64String(rnd.GetItems(Enumerable.Range(0, 256).Select(x => (byte)x).ToArray(), rnd.Next(100, 900)));
            var text = "{\"t\":\"Диплом\",\"sig\":\"" + noise + "\"}";

            Assert.Equal(text, _sut.DecodeQrBase64(_sut.GenerateQrBase64(text)));
        }
    }

    [Theory]
    [InlineData('L'), InlineData('M'), InlineData('Q'), InlineData('H')]
    public void Generate_AllCorrectionLevels_Decode(char level)
    {
        var text = new string('x', 150);

        Assert.Equal(text, _sut.DecodeQrBase64(_sut.GenerateQrBase64(text, level)));
    }

    [Fact]
    public void Analyze_HigherCorrectionNeedsHigherVersion()
    {
        var text = new string('x', 300);

        Assert.True(_sut.Analyze(text, 'H').Version > _sut.Analyze(text, 'L').Version);
    }

    [Fact]
    public void Analyze_ReportsModulesConsistentWithVersion()
    {
        var info = _sut.Analyze("тест");

        Assert.Equal(17 + 4 * info.Version, info.Modules);
        Assert.Equal(8, info.PayloadBytes);
    }

    [Fact]
    public void Generate_TooLarge_ThrowsQrCodeException() =>
        Assert.Throws<QrCodeException>(() => _sut.GenerateQrBase64(new string('x', 4000)));

    [Fact]
    public void Decode_NotAnImage_ThrowsQrCodeException() =>
        Assert.Throws<QrCodeException>(() => _sut.DecodeQrBase64(Convert.ToBase64String("привет"u8.ToArray())));

    [Fact]
    public void Decode_BadBase64_ThrowsQrCodeException() =>
        Assert.Throws<QrCodeException>(() => _sut.DecodeQrBase64("###"));

    [Fact]
    public void Generate_InvalidLevel_Throws() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => _sut.GenerateQrBase64("x", 'Z'));
}

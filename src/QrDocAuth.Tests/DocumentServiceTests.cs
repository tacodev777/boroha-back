using System.Text;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Payload;
using QrDocAuth.Domain.Exceptions;

namespace QrDocAuth.Tests;

public class DocumentServiceTests
{
    private readonly Harness _h = new();

    public static TheoryData<string> AllAlgorithms => new(Harness.Algorithms);

    [Theory, MemberData(nameof(AllAlgorithms))]
    public async Task Create_ProducesSignedPayloadMatchingRecord(string algorithm)
    {
        var doc = await _h.IssueAsync(algorithm);

        Assert.True(QrPayload.TryParse(doc.QrPayload, out var payload));
        Assert.Equal(doc.Id, payload.DocumentId);
        Assert.Equal(algorithm, payload.Algorithm);
        Assert.Equal(doc.Signature, payload.Signature);
        Assert.Equal(64, doc.ContentHash.Length);
        Assert.False(string.IsNullOrWhiteSpace(doc.QrImageBase64));
        Assert.Equal(Encoding.UTF8.GetByteCount(doc.QrPayload), doc.QrPayloadLength);
    }

    [Fact]
    public async Task Create_ReusesActiveKeyOfSameAlgorithm()
    {
        var a = await _h.IssueAsync();
        var b = await _h.IssueAsync();

        Assert.Equal(a.SigningKeyId, b.SigningKeyId);
        Assert.Single(_h.Keys);
    }

    [Fact]
    public async Task Create_StoresPrivateKeyOnlyInProtectedForm()
    {
        await _h.IssueAsync();
        var key = _h.Keys.Values.Single();

        var plain = _h.Protector.Unprotect(key.PrivateKeyEncrypted!);

        Assert.NotEqual(plain, key.PrivateKeyEncrypted);
        Assert.NotEmpty(Convert.FromBase64String(plain));
    }

    [Fact]
    public async Task Create_WithFile_HashesFileContent()
    {
        var file = "содержимое файла"u8.ToArray();

        var doc = await _h.IssueAsync(contentBase64: Convert.ToBase64String(file));

        Assert.Equal(_h.Crypto.ComputeHash(file), doc.ContentHash);
    }

    [Fact]
    public async Task Create_WithoutFile_HashIsUniquePerDocument()
    {
        var a = await _h.IssueAsync();
        var b = await _h.IssueAsync();

        Assert.NotEqual(a.ContentHash, b.ContentHash);
    }

    [Fact]
    public async Task Create_EmbedPublicKey_PutsKeyInPayloadOnlyWhenAsked()
    {
        var without = await _h.IssueAsync(embed: false);
        var with = await _h.IssueAsync(embed: true);

        QrPayload.TryParse(without.QrPayload, out var p1);
        QrPayload.TryParse(with.QrPayload, out var p2);
        Assert.Null(p1.PublicKey);
        Assert.Equal(_h.Keys.Values.Single().PublicKey, p2.PublicKey);
    }

    [Fact]
    public async Task Create_ExpiryFollowsValidity()
    {
        var doc = await _h.IssueAsync(validityHours: 48);

        Assert.Equal(TimeSpan.FromHours(48), doc.ExpiresAt - doc.IssuedAt);
        Assert.Equal(_h.Time.GetUtcNow().ToUnixTimeSeconds(), doc.IssuedAt.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task Create_RsaWithEmbeddedKeyAndLongText_IsRejectedWhenQrWouldOverflow()
    {
        var ex = await Assert.ThrowsAsync<DomainException>(() =>
            _h.IssueAsync("RSA2048", embed: true, title: new string('Я', 500), holder: new string('Ю', 500), number: new string('7', 100)));

        Assert.Contains("не помещаются", ex.Message);
    }

    [Theory]
    [InlineData("", "Иванов")]
    [InlineData("Диплом", "   ")]
    public async Task Create_BlankRequisites_Rejected(string title, string holder) =>
        await Assert.ThrowsAsync<DomainException>(() => _h.IssueAsync(title: title, holder: holder));

    [Fact]
    public async Task Create_UnknownAlgorithm_Rejected() =>
        await Assert.ThrowsAsync<DomainException>(() => _h.IssueAsync("MD5"));

    [Fact]
    public async Task Create_BrokenBase64File_Rejected() =>
        await Assert.ThrowsAsync<DomainException>(() => _h.IssueAsync(contentBase64: "!!!"));

    [Fact]
    public async Task Create_RevokedKey_Rejected()
    {
        var doc = await _h.IssueAsync();
        _h.Keys[doc.SigningKeyId].IsActive = false;

        await Assert.ThrowsAsync<DomainException>(() => _h.DocumentService.CreateAsync(
            new CreateDocumentRequest("Справка", "Иванов", SigningKeyId: doc.SigningKeyId)));
    }

    [Fact]
    public async Task Create_UnknownKeyId_NotFound() =>
        await Assert.ThrowsAsync<SigningKeyNotFoundException>(() => _h.DocumentService.CreateAsync(
            new CreateDocumentRequest("Справка", "Иванов", SigningKeyId: Guid.NewGuid())));

    [Fact]
    public async Task Revoke_SetsDateOnceAndKeepsFirstReason()
    {
        var doc = await _h.IssueAsync();
        var first = await _h.DocumentService.RevokeAsync(doc.Id, "Утерян");
        _h.Time.Advance(TimeSpan.FromDays(1));
        var second = await _h.DocumentService.RevokeAsync(doc.Id, "Другая причина");

        Assert.NotNull(first.RevokedAt);
        Assert.Equal(first.RevokedAt, second.RevokedAt);
        Assert.Equal("Утерян", second.RevocationReason);
    }

    [Fact]
    public async Task Revoke_UnknownDocument_NotFound() =>
        await Assert.ThrowsAsync<DocumentNotFoundException>(() => _h.DocumentService.RevokeAsync(Guid.NewGuid(), null));
}

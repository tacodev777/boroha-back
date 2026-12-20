using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using QrDocAuth.Infrastructure.Persistence;

namespace QrDocAuth.IntegrationTests;

[Collection("Api")]
public class ApiFlowTests(ApiFixture fixture)
{
    public static TheoryData<string> AllAlgorithms => new("RSA2048", "ECDSA_P256", "GOST3410_2012_256");

    [Theory]
    [InlineData("POST", "/api/documents")]
    [InlineData("GET", "/api/documents")]
    [InlineData("GET", "/api/signing-keys")]
    [InlineData("POST", "/api/signing-keys")]
    [InlineData("GET", "/api/verification/stats")]
    [InlineData("GET", "/api/verification/history")]
    public async Task IssuerEndpoints_RequireApiKey(string method, string url)
    {
        var response = await fixture.Anonymous().SendAsync(new HttpRequestMessage(new HttpMethod(method), url)
        {
            Content = method == "POST" ? JsonContent.Create(new { }) : null,
        });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task WrongApiKey_Rejected()
    {
        var client = fixture.Anonymous();
        client.DefaultRequestHeaders.Add("X-Api-Key", "чужой-код");

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/documents")).StatusCode);
    }

    [Fact]
    public async Task Verification_IsPublic()
    {
        var response = await fixture.Anonymous().PostAsJsonAsync("/api/verification", new { qrPayload = "что-то" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Health_IsPublic() =>
        Assert.Equal(HttpStatusCode.OK, (await fixture.Anonymous().GetAsync("/api/health")).StatusCode);

    [Theory, MemberData(nameof(AllAlgorithms))]
    public async Task IssueScanVerify_FullCycle(string algorithm)
    {
        var issuer = fixture.Issuer();
        var doc = await issuer.IssueAsync(algorithm);
        var id = doc.GetProperty("id").GetGuid();

        var png = await issuer.GetByteArrayAsync($"/api/documents/{id}/qr");
        using var form = new MultipartFormDataContent { { new ByteArrayContent(png), "file", "qr.png" } };
        var decoded = await (await fixture.Anonymous().PostAsync("/api/verification/decode", form)).ReadAsync();
        var payload = decoded.GetProperty("payload").GetString()!;

        Assert.Equal(doc.GetProperty("qrPayload").GetString(), payload);

        var result = await fixture.Anonymous().VerifyAsync(payload);
        Assert.True(result.GetProperty("isValid").GetBoolean());
        Assert.Equal("Valid", result.GetProperty("code").GetString());
        Assert.Equal("Registry", result.GetProperty("keyTrust").GetString());
        Assert.Equal(id, result.GetProperty("documentId").GetGuid());
        Assert.Equal("Иванов Иван Иванович", result.GetProperty("holderName").GetString());
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public async Task OfflineVerification_WithPublicKeyFromRegistry(string algorithm)
    {
        var issuer = fixture.Issuer();
        var doc = await issuer.IssueAsync(algorithm);
        var keyId = doc.GetProperty("signingKeyId").GetGuid();
        var publicInfo = await (await fixture.Anonymous().GetAsync($"/api/signing-keys/{keyId}/public")).ReadAsync();

        var result = await fixture.Anonymous().VerifyAsync(
            doc.GetProperty("qrPayload").GetString()!, offline: true, key: publicInfo.GetProperty("publicKey").GetString());

        Assert.True(result.GetProperty("isValid").GetBoolean());
        Assert.Equal("Supplied", result.GetProperty("keyTrust").GetString());
    }

    [Fact]
    public async Task OfflineVerification_SelfContainedQr()
    {
        var doc = await fixture.Issuer().IssueAsync("ECDSA_P256", embed: true);

        var result = await fixture.Anonymous().VerifyAsync(doc.GetProperty("qrPayload").GetString()!, offline: true);

        Assert.True(result.GetProperty("isValid").GetBoolean());
        Assert.Equal("Embedded", result.GetProperty("keyTrust").GetString());
    }

    [Fact]
    public async Task TamperedQr_IsRejectedOnlineAndOffline()
    {
        var doc = await fixture.Issuer().IssueAsync(embed: true);
        var forged = doc.GetProperty("qrPayload").GetString()!.Replace("Иванов Иван Иванович", "Петров Пётр Петрович");

        Assert.Equal("BadSignature", (await fixture.Anonymous().VerifyAsync(forged)).GetProperty("code").GetString());
        Assert.Equal("BadSignature", (await fixture.Anonymous().VerifyAsync(forged, offline: true)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task QrMovedToAnotherFile_IsDetectedByFileHash()
    {
        var original = "оригинальный диплом"u8.ToArray();
        var doc = await fixture.Issuer().IssueAsync(contentBase64: Convert.ToBase64String(original));
        var payload = doc.GetProperty("qrPayload").GetString()!;

        var same = await fixture.Anonymous().VerifyAsync(payload, fileHash: Hex(original));
        var fake = await fixture.Anonymous().VerifyAsync(payload, fileHash: Hex("поддельный диплом"u8.ToArray()));

        Assert.True(same.GetProperty("isValid").GetBoolean());
        Assert.True(same.GetProperty("fileMatches").GetBoolean());
        Assert.False(fake.GetProperty("isValid").GetBoolean());
        Assert.Equal("Tampered", fake.GetProperty("code").GetString());
    }

    [Fact]
    public async Task RevokedDocument_FailsOnlineVerification()
    {
        var issuer = fixture.Issuer();
        var doc = await issuer.IssueAsync();
        var id = doc.GetProperty("id").GetGuid();

        var revoke = await issuer.PostAsJsonAsync($"/api/documents/{id}/revoke", new { reason = "Выдан по ошибке" });
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);

        var result = await fixture.Anonymous().VerifyAsync(doc.GetProperty("qrPayload").GetString()!);
        Assert.Equal("Revoked", result.GetProperty("code").GetString());
    }

    [Fact]
    public async Task RevokedKey_InvalidatesItsDocumentsAndBlocksNewOnes()
    {
        var issuer = fixture.Issuer();
        var created = await (await issuer.PostAsJsonAsync("/api/signing-keys",
            new { name = "Деканат ФИТ", algorithm = "ECDSA_P256" })).ReadAsync();
        var keyId = created.GetProperty("id").GetGuid();
        var doc = await issuer.IssueAsync(keyId: keyId);

        Assert.Equal(HttpStatusCode.NoContent, (await issuer.DeleteAsync($"/api/signing-keys/{keyId}")).StatusCode);

        var result = await fixture.Anonymous().VerifyAsync(doc.GetProperty("qrPayload").GetString()!);
        Assert.Equal("KeyRevoked", result.GetProperty("code").GetString());

        var again = await issuer.PostAsJsonAsync("/api/documents", new { title = "Справка", holderName = "Иванов", signingKeyId = keyId });
        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
    }

    [Fact]
    public async Task KeyListing_NeverExposesPrivateKey()
    {
        var issuer = fixture.Issuer();
        await issuer.IssueAsync("GOST3410_2012_256");

        var text = await issuer.GetStringAsync("/api/signing-keys");

        Assert.DoesNotContain("private", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("fingerprint", text);
    }

    [Fact]
    public async Task PrivateKeys_AreEncryptedInDatabase()
    {
        var issuer = fixture.Issuer();
        var doc = await issuer.IssueAsync("ECDSA_P256");
        var keyId = doc.GetProperty("signingKeyId").GetGuid();

        using var scope = fixture.Factory.Services.CreateScope();
        var stored = (await scope.ServiceProvider.GetRequiredService<AppDbContext>().SigningKeys.AsNoTracking().FirstAsync(k => k.Id == keyId)).PrivateKeyEncrypted!;

        Assert.False(stored.StartsWith("MIG", StringComparison.Ordinal));
        Assert.True(Convert.FromBase64String(stored).Length > 28);
    }

    [Fact]
    public async Task Verifications_AreCountedInStatsAndHistory()
    {
        var issuer = fixture.Issuer();
        var before = await (await issuer.GetAsync("/api/verification/stats")).ReadAsync();
        var doc = await issuer.IssueAsync();
        var payload = doc.GetProperty("qrPayload").GetString()!;

        await fixture.Anonymous().VerifyAsync(payload);
        await fixture.Anonymous().VerifyAsync("мусор");

        var after = await (await issuer.GetAsync("/api/verification/stats")).ReadAsync();
        Assert.Equal(before.GetProperty("verifications").GetInt32() + 2, after.GetProperty("verifications").GetInt32());
        Assert.Equal(before.GetProperty("successfulVerifications").GetInt32() + 1, after.GetProperty("successfulVerifications").GetInt32());
        Assert.True(after.GetProperty("documents").GetInt32() > before.GetProperty("documents").GetInt32());

        var history = await (await issuer.GetAsync("/api/verification/history?take=5")).ReadAsync();
        Assert.Equal("Malformed", history[0].GetProperty("code").GetString());
    }

    [Fact]
    public async Task Certificate_IsValidPdfWithCyrillic()
    {
        var issuer = fixture.Issuer();
        var doc = await issuer.IssueAsync(title: "Свидетельство о рождении", holder: "Ёлкин Юрий Щукин");
        var bytes = await issuer.GetByteArrayAsync($"/api/documents/{doc.GetProperty("id").GetGuid()}/certificate");

        Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes, 0, 4));
        Assert.True(bytes.Length > 20_000, "шрифт PT Sans должен быть встроен в файл");
    }

    [Fact]
    public async Task EmbedQr_IntoExistingPdf_ReturnsLargerPdf()
    {
        var issuer = fixture.Issuer();
        var first = await issuer.IssueAsync();
        var second = await issuer.IssueAsync();
        var source = await issuer.GetByteArrayAsync($"/api/documents/{first.GetProperty("id").GetGuid()}/certificate");

        using var form = new MultipartFormDataContent { { new ByteArrayContent(source), "file", "doc.pdf" } };
        var response = await issuer.PostAsync($"/api/documents/{second.GetProperty("id").GetGuid()}/embed?sizeMm=25", form);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True((await response.Content.ReadAsByteArrayAsync()).Length > source.Length);
    }

    [Fact]
    public async Task EmbedQr_NotAPdf_ReturnsBadRequest()
    {
        var issuer = fixture.Issuer();
        var doc = await issuer.IssueAsync();
        using var form = new MultipartFormDataContent { { new ByteArrayContent("это не pdf"u8.ToArray()), "file", "x.pdf" } };

        var response = await issuer.PostAsync($"/api/documents/{doc.GetProperty("id").GetGuid()}/embed", form);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UnknownAlgorithm_Returns400WithProblemDetails()
    {
        var response = await fixture.Issuer().PostAsJsonAsync("/api/documents",
            new { title = "Справка", holderName = "Иванов", algorithm = "MD5" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("не поддерживается", (await response.ReadAsync()).GetProperty("detail").GetString());
    }

    [Fact]
    public async Task MissingRequiredFields_Returns400()
    {
        var response = await fixture.Issuer().PostAsJsonAsync("/api/documents", new { title = "Справка" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UnknownDocument_Returns404() =>
        Assert.Equal(HttpStatusCode.NotFound, (await fixture.Issuer().GetAsync($"/api/documents/{Guid.NewGuid()}")).StatusCode);

    [Fact]
    public async Task Decode_NonImage_Returns422()
    {
        using var form = new MultipartFormDataContent { { new ByteArrayContent("текст"u8.ToArray()), "file", "a.png" } };

        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await fixture.Anonymous().PostAsync("/api/verification/decode", form)).StatusCode);
    }

    [Fact]
    public async Task OversizedPayload_Returns400()
    {
        var response = await fixture.Anonymous().PostAsJsonAsync("/api/verification", new { qrPayload = new string('x', 9000) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ParallelIssueAndVerify_AllSucceed()
    {
        var issuer = fixture.Issuer();
        var anonymous = fixture.Anonymous();

        var results = await Task.WhenAll(Enumerable.Range(0, 30).Select(async i =>
        {
            var doc = await issuer.IssueAsync(holder: $"Владелец {i}");
            return (await anonymous.VerifyAsync(doc.GetProperty("qrPayload").GetString()!)).GetProperty("isValid").GetBoolean();
        }));

        Assert.All(results, Assert.True);
    }

    [Fact]
    public async Task ParallelFirstIssue_DoesNotLoseOrBreakKeys()
    {
        var issuer = fixture.Issuer();

        var codes = await Task.WhenAll(Enumerable.Range(0, 8).Select(async _ =>
            (await issuer.PostAsJsonAsync("/api/documents", new { title = "Справка", holderName = "Иванов", algorithm = "RSA2048" })).StatusCode));

        Assert.All(codes, c => Assert.Equal(HttpStatusCode.Created, c));
    }

    private static string Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}

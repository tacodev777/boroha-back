using NSubstitute;
using NSubstitute.ClearExtensions;
using System.Text;
using QrDocAuth.Application.Payload;

namespace QrDocAuth.Tests;

/// <summary>Сценарии модели угроз: подделка, перенос QR на другой документ, истечение срока, отзыв, повтор.</summary>
public class VerificationServiceTests
{
    private readonly Harness _h = new();

    public static TheoryData<string> AllAlgorithms => new(Harness.Algorithms);

    private static QrPayload Parse(string json)
    {
        Assert.True(QrPayload.TryParse(json, out var p));
        return p;
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public async Task Offline_EmbeddedKey_Valid(string algorithm)
    {
        var doc = await _h.IssueAsync(algorithm, embed: true);

        var r = _h.VerificationService.VerifyOffline(doc.QrPayload);

        Assert.True(r.IsValid);
        Assert.Equal("Valid", r.Code);
        Assert.Equal("Embedded", r.KeyTrust);
        Assert.Equal("Offline", r.Mode);
        Assert.Equal("Иванов Иван Иванович", r.HolderName);
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public async Task Offline_TrustedKey_Valid(string algorithm)
    {
        var doc = await _h.IssueAsync(algorithm);
        var key = _h.Keys[doc.SigningKeyId].PublicKey;

        var r = _h.VerificationService.VerifyOffline(doc.QrPayload, key);

        Assert.True(r.IsValid);
        Assert.Equal("Supplied", r.KeyTrust);
    }

    [Fact]
    public async Task Offline_NoKeyAnywhere_ReportsNoKey()
    {
        var doc = await _h.IssueAsync(embed: false);

        Assert.Equal("NoKey", _h.VerificationService.VerifyOffline(doc.QrPayload).Code);
    }

    [Fact]
    public async Task Offline_DoesNotTouchStorage()
    {
        var doc = await _h.IssueAsync(embed: true);
        _h.DocumentRepo.ClearReceivedCalls();
        _h.KeyRepo.ClearReceivedCalls();
        _h.LogRepo.ClearReceivedCalls();

        _h.VerificationService.VerifyOffline(doc.QrPayload);

        Assert.Empty(_h.DocumentRepo.ReceivedCalls());
        Assert.Empty(_h.KeyRepo.ReceivedCalls());
        Assert.Empty(_h.LogRepo.ReceivedCalls());
    }

    [Theory]
    [InlineData("h", "Сидоров Сергей")]
    [InlineData("t", "Диплом с отличием")]
    [InlineData("n", "ВР № 999999")]
    [InlineData("iss", "Другой университет")]
    public async Task Offline_TamperedRequisite_BadSignature(string field, string value)
    {
        var doc = await _h.IssueAsync(embed: true);
        var json = ReplaceJsonString(doc.QrPayload, field, value);

        var r = _h.VerificationService.VerifyOffline(json);

        Assert.False(r.IsValid);
        Assert.Equal("BadSignature", r.Code);
    }

    [Fact]
    public async Task Offline_ExtendedExpiry_BadSignature()
    {
        var doc = await _h.IssueAsync(embed: true, validityHours: 1);
        var p = Parse(doc.QrPayload);
        var forged = (p with { ExpiresAt = p.ExpiresAt + 10_000_000 }).ToJson();

        Assert.Equal("BadSignature", _h.VerificationService.VerifyOffline(forged).Code);
    }

    [Fact]
    public async Task Offline_AttackerReSignsWithOwnKey_AcceptedOnlyAsSelfCertified()
    {
        var (pub, priv) = _h.Crypto.GenerateKeyPair("ECDSA_P256");
        var forged = new QrPayload
        {
            DocumentId = Guid.NewGuid(), KeyId = Guid.NewGuid(), Algorithm = "ECDSA_P256", Issuer = "Университет",
            Title = "Диплом", Holder = "Мошенник", ContentHash = new string('c', 64),
            IssuedAt = _h.Time.GetUtcNow().ToUnixTimeSeconds(), ExpiresAt = _h.Time.GetUtcNow().AddYears(1).ToUnixTimeSeconds(),
            Nonce = "n1", PublicKey = pub,
        };
        forged = forged with { Signature = _h.Crypto.Sign(Encoding.UTF8.GetBytes(forged.CanonicalMessage()), priv, "ECDSA_P256") };

        var offline = _h.VerificationService.VerifyOffline(forged.ToJson());
        var online = await _h.VerificationService.VerifyOnlineAsync(forged.ToJson());

        Assert.True(offline.IsValid);
        Assert.Equal("Embedded", offline.KeyTrust);
        Assert.False(online.IsValid);
        Assert.Equal("NoKey", online.Code);
    }

    [Fact]
    public async Task Offline_TrustedKeyOverridesEmbeddedOne()
    {
        var doc = await _h.IssueAsync(embed: true);
        var (otherPub, _) = _h.Crypto.GenerateKeyPair("ECDSA_P256");

        var r = _h.VerificationService.VerifyOffline(doc.QrPayload, otherPub);

        Assert.Equal("BadSignature", r.Code);
    }

    [Fact]
    public async Task Offline_Expired()
    {
        var doc = await _h.IssueAsync(embed: true, validityHours: 1);
        _h.Time.Advance(TimeSpan.FromHours(2));

        var r = _h.VerificationService.VerifyOffline(doc.QrPayload);

        Assert.Equal("Expired", r.Code);
        Assert.Equal("Иванов Иван Иванович", r.HolderName);
    }

    [Fact]
    public async Task Offline_IssuedInTheFuture_NotYetValid()
    {
        var doc = await IssueAheadAsync(TimeSpan.FromHours(1));

        Assert.Equal("NotYetValid", _h.VerificationService.VerifyOffline(doc.QrPayload).Code);
    }

    [Fact]
    public async Task Offline_SmallClockSkew_Tolerated()
    {
        var doc = await IssueAheadAsync(TimeSpan.FromMinutes(3));

        Assert.True(_h.VerificationService.VerifyOffline(doc.QrPayload).IsValid);
    }

    [Fact]
    public async Task Offline_FileMatches_ConfirmedAndFlagged()
    {
        var file = "оригинал"u8.ToArray();
        var doc = await _h.IssueAsync(embed: true, contentBase64: Convert.ToBase64String(file));

        var r = _h.VerificationService.VerifyOffline(doc.QrPayload, null, _h.Crypto.ComputeHash(file));

        Assert.True(r.IsValid);
        Assert.True(r.FileMatches);
    }

    [Fact]
    public async Task Offline_QrMovedOntoForgedFile_Tampered()
    {
        var doc = await _h.IssueAsync(embed: true, contentBase64: Convert.ToBase64String("оригинал"u8.ToArray()));

        var r = _h.VerificationService.VerifyOffline(doc.QrPayload, null, _h.Crypto.ComputeHash("подделка"u8.ToArray()));

        Assert.False(r.IsValid);
        Assert.Equal("Tampered", r.Code);
        Assert.False(r.FileMatches);
    }

    [Theory]
    [InlineData("")]
    [InlineData("привет")]
    [InlineData("{\"v\":1}")]
    [InlineData("{\"v\":2,\"id\":\"11111111-1111-1111-1111-111111111111\"}")]
    public void Offline_NotOurQr_Rejected(string text)
    {
        var r = _h.VerificationService.VerifyOffline(text);

        Assert.False(r.IsValid);
        Assert.Contains(r.Code, new[] { "Malformed", "UnsupportedVersion", "UnsupportedAlgorithm" });
    }

    [Fact]
    public async Task Offline_AlgorithmSwapped_Rejected()
    {
        var doc = await _h.IssueAsync("ECDSA_P256", embed: true);
        var p = Parse(doc.QrPayload);

        Assert.False(_h.VerificationService.VerifyOffline((p with { Algorithm = "RSA2048" }).ToJson()).IsValid);
        Assert.Equal("UnsupportedAlgorithm", _h.VerificationService.VerifyOffline((p with { Algorithm = "none" }).ToJson()).Code);
    }

    [Theory, MemberData(nameof(AllAlgorithms))]
    public async Task Online_Valid_UsesRegistryKeyAndLogs(string algorithm)
    {
        var doc = await _h.IssueAsync(algorithm);

        var r = await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload, clientIp: "10.0.0.1");

        Assert.True(r.IsValid);
        Assert.Equal("Registry", r.KeyTrust);
        var log = Assert.Single(_h.Logs);
        Assert.True(log.IsValid);
        Assert.Equal(doc.Id, log.DocumentId);
        Assert.Equal("10.0.0.1", log.ClientIp);
    }

    [Fact]
    public async Task Online_IgnoresKeyEmbeddedInPayload()
    {
        var doc = await _h.IssueAsync();
        var (attackerPub, attackerPriv) = _h.Crypto.GenerateKeyPair("ECDSA_P256");
        var p = Parse(doc.QrPayload) with { Holder = "Мошенник" };
        p = p with { Signature = _h.Crypto.Sign(Encoding.UTF8.GetBytes(p.CanonicalMessage()), attackerPriv, "ECDSA_P256"), PublicKey = attackerPub };

        var r = await _h.VerificationService.VerifyOnlineAsync(p.ToJson());

        Assert.Equal("BadSignature", r.Code);
    }

    [Fact]
    public async Task Online_RevokedKey_Invalid()
    {
        var doc = await _h.IssueAsync();
        _h.Keys[doc.SigningKeyId].IsActive = false;

        Assert.Equal("KeyRevoked", (await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload)).Code);
    }

    [Fact]
    public async Task Online_RevokedDocument_Invalid()
    {
        var doc = await _h.IssueAsync();
        await _h.DocumentService.RevokeAsync(doc.Id, "Выдан ошибочно");

        var r = await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload);

        Assert.False(r.IsValid);
        Assert.Equal("Revoked", r.Code);
    }

    [Fact]
    public async Task Online_RevokedDocument_StillValidOffline()
    {
        var doc = await _h.IssueAsync(embed: true);
        await _h.DocumentService.RevokeAsync(doc.Id, null);

        Assert.True(_h.VerificationService.VerifyOffline(doc.QrPayload).IsValid);
    }

    [Fact]
    public async Task Online_DocumentMissingFromRegistry_Unknown()
    {
        var doc = await _h.IssueAsync();
        _h.Documents.Clear();

        Assert.Equal("UnknownDocument", (await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload)).Code);
    }

    [Fact]
    public async Task Online_ReplayedNonceFromAnotherIssue_Rejected()
    {
        var doc = await _h.IssueAsync();
        _h.Documents[doc.Id].Nonce = "other";

        Assert.Equal("Replay", (await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload)).Code);
    }

    [Fact]
    public async Task Online_Expired_LoggedAsFailure()
    {
        var doc = await _h.IssueAsync(validityHours: 1);
        _h.Time.Advance(TimeSpan.FromHours(3));

        var r = await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload);

        Assert.Equal("Expired", r.Code);
        Assert.False(Assert.Single(_h.Logs).IsValid);
    }

    [Fact]
    public async Task Online_Garbage_LoggedWithoutDocument()
    {
        var r = await _h.VerificationService.VerifyOnlineAsync("мусор");

        Assert.Equal("Malformed", r.Code);
        Assert.Null(Assert.Single(_h.Logs).DocumentId);
    }

    [Fact]
    public async Task Online_FileMismatch_Tampered()
    {
        var doc = await _h.IssueAsync(contentBase64: Convert.ToBase64String("оригинал"u8.ToArray()));

        var r = await _h.VerificationService.VerifyOnlineAsync(doc.QrPayload, _h.Crypto.ComputeHash("копия"u8.ToArray()));

        Assert.Equal("Tampered", r.Code);
    }

    /// <summary>Выдаёт документ «из будущего»: часы выдающего сервера спешат относительно проверяющего.</summary>
    private Task<QrDocAuth.Application.DTOs.DocumentDto> IssueAheadAsync(TimeSpan ahead)
    {
        var issuerClock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(_h.Time.GetUtcNow() + ahead);
        var service = new QrDocAuth.Application.Services.DocumentService(
            _h.DocumentRepo, _h.KeyRepo, _h.Crypto, _h.Protector, _h.Qr, _h.Uow, issuerClock);
        return service.CreateAsync(new QrDocAuth.Application.DTOs.CreateDocumentRequest(
            "Справка", "Иванов", EmbedPublicKey: true));
    }

    /// <summary>Подменяет строковое поле в JSON, не трогая остальное (имитация правки злоумышленником).</summary>
    private static string ReplaceJsonString(string json, string field, string value)
    {
        var node = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
        node[field] = value;
        return node.ToJsonString(new System.Text.Json.JsonSerializerOptions
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
    }
}

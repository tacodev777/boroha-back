using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Services;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Interfaces;
using QrDocAuth.Infrastructure.Crypto;
using QrDocAuth.Infrastructure.QrCode;

namespace QrDocAuth.Tests;

/// <summary>Собирает сервисы поверх настоящей криптографии и «заглушек» хранилища в памяти.</summary>
internal sealed class Harness
{
    public static readonly string[] Algorithms = ["RSA2048", "ECDSA_P256", "GOST3410_2012_256"];

    public FakeTimeProvider Time { get; } = new(new DateTimeOffset(2026, 10, 1, 12, 0, 0, TimeSpan.Zero));
    public CryptographyService Crypto { get; } = new();
    public QrCodeService Qr { get; } = new();
    public AesGcmKeyProtector Protector { get; } =
        new(Options.Create(new KeyProtectionOptions { MasterKey = Convert.ToBase64String(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray()) }));

    public Dictionary<Guid, Document> Documents { get; } = [];
    public Dictionary<Guid, SigningKey> Keys { get; } = [];
    public List<VerificationLog> Logs { get; } = [];

    public IDocumentRepository DocumentRepo { get; } = Substitute.For<IDocumentRepository>();
    public ISigningKeyRepository KeyRepo { get; } = Substitute.For<ISigningKeyRepository>();
    public IVerificationLogRepository LogRepo { get; } = Substitute.For<IVerificationLogRepository>();
    public IUnitOfWork Uow { get; } = Substitute.For<IUnitOfWork>();

    public Harness()
    {
        DocumentRepo.AddAsync(Arg.Any<Document>(), Arg.Any<CancellationToken>())
            .Returns(c => { var d = c.Arg<Document>(); Documents[d.Id] = d; return Task.CompletedTask; });
        DocumentRepo.GetByIdAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>())
            .Returns(c => Task.FromResult(Documents.GetValueOrDefault(c.Arg<Guid>())));

        KeyRepo.AddAsync(Arg.Any<SigningKey>(), Arg.Any<CancellationToken>())
            .Returns(c => { var k = c.Arg<SigningKey>(); Keys[k.Id] = k; return Task.CompletedTask; });
        KeyRepo.GetByIdAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>())
            .Returns(c => Task.FromResult(Keys.GetValueOrDefault(c.Arg<Guid>())));
        KeyRepo.GetActiveByAlgorithmAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(c => Task.FromResult(Keys.Values.FirstOrDefault(k => k.IsActive && k.Algorithm == c.Arg<string>())));

        LogRepo.AddAsync(Arg.Any<VerificationLog>(), Arg.Any<CancellationToken>())
            .Returns(c => { Logs.Add(c.Arg<VerificationLog>()); return Task.CompletedTask; });
    }

    public DocumentService DocumentService => new(DocumentRepo, KeyRepo, Crypto, Protector, Qr, Uow, Time);
    public VerificationService VerificationService => new(DocumentRepo, KeyRepo, LogRepo, Crypto, Uow, Time);

    public Task<DocumentDto> IssueAsync(
        string algorithm = "ECDSA_P256", bool embed = false, string title = "Диплом о высшем образовании",
        string holder = "Иванов Иван Иванович", string? number = "ВР № 123456", string? contentBase64 = null,
        int validityHours = 8760) =>
        DocumentService.CreateAsync(new CreateDocumentRequest(
            title, holder, number, contentBase64, algorithm, null, validityHours, embed));

    public static string Sha256Hex(string text) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
}

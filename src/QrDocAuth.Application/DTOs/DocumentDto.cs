namespace QrDocAuth.Application.DTOs;

/// <summary>Представление документа для API-ответов.</summary>
public record DocumentDto(
    Guid Id,
    string Title,
    string? Number,
    string HolderName,
    string IssuerName,
    string ContentHash,
    string Algorithm,
    Guid SigningKeyId,
    string Signature,
    string QrPayload,
    string? QrImageBase64,
    int QrPayloadLength,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset CreatedAt,
    DateTimeOffset? RevokedAt,
    string? RevocationReason
);

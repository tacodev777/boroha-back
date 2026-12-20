namespace QrDocAuth.Application.DTOs;

/// <summary>Представление подписи организации (только публичная часть).</summary>
public record SigningKeyDto(
    Guid Id,
    string Name,
    string Algorithm,
    string PublicKey,
    string Fingerprint,
    bool IsActive,
    DateTimeOffset CreatedAt,
    DateTimeOffset? RevokedAt
);

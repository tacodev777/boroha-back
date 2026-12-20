namespace QrDocAuth.Application.DTOs;

/// <summary>Результат проверки QR-кода документа.</summary>
/// <param name="Code">Машинный код: Valid, Malformed, UnsupportedVersion, UnsupportedAlgorithm, NotYetValid, Expired, NoKey, KeyRevoked, KeyMismatch, BadSignature, UnknownDocument, Tampered, Replay, Revoked.</param>
/// <param name="Mode">Online (по реестру) или Offline (без обращения к базе).</param>
/// <param name="KeyTrust">Источник доверия к ключу: Registry, Supplied или Embedded.</param>
/// <param name="FileMatches">Совпадение хеша приложенного файла с хешем в QR-коде; null, если файл не передавали.</param>
public record VerificationResultDto(
    bool IsValid,
    string Code,
    string Message,
    string Mode,
    Guid? DocumentId,
    string? Title,
    string? Number,
    string? HolderName,
    string? IssuerName,
    string? Algorithm,
    DateTimeOffset? IssuedAt,
    DateTimeOffset? ExpiresAt,
    string? KeyFingerprint,
    string? KeyTrust,
    bool? FileMatches
);

/// <summary>Запись журнала проверок.</summary>
public record VerificationLogDto(
    Guid Id,
    Guid? DocumentId,
    bool IsValid,
    string Code,
    string? FailureReason,
    DateTimeOffset VerifiedAt
);

/// <summary>Сводные показатели системы.</summary>
public record StatsDto(
    int Documents,
    int ActiveKeys,
    int Verifications,
    int SuccessfulVerifications
);

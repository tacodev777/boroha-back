namespace QrDocAuth.Domain.Entities;

/// <summary>Ключевая пара организации для формирования цифровой подписи.</summary>
public class SigningKey
{
    public Guid Id { get; set; }

    /// <summary>Наименование подписи (организации или подразделения), попадает в QR-код как издатель.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Алгоритм: RSA2048 | ECDSA_P256 | GOST3410_2012_256.</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>Публичный ключ в base64 (SPKI DER для RSA и ECDSA, X||Y для ГОСТ).</summary>
    public string PublicKey { get; set; } = string.Empty;

    /// <summary>Приватный ключ, зашифрованный мастер-ключом сервера (AES-256-GCM).</summary>
    public string? PrivateKeyEncrypted { get; set; }

    public bool IsActive { get; set; } = true;

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }

    public ICollection<Document> Documents { get; set; } = [];
}

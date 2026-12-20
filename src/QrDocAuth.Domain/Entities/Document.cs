namespace QrDocAuth.Domain.Entities;

/// <summary>Документ, подлежащий аутентификации.</summary>
public class Document
{
    public Guid Id { get; set; }

    /// <summary>Вид и название документа (например, «Диплом о высшем образовании»).</summary>
    public string Title { get; set; } = string.Empty;

    /// <summary>Номер документа (серия, регистрационный номер).</summary>
    public string? Number { get; set; }

    /// <summary>Владелец документа (ФИО или наименование).</summary>
    public string HolderName { get; set; } = string.Empty;

    /// <summary>Наименование организации, выдавшей документ (берётся из подписи).</summary>
    public string IssuerName { get; set; } = string.Empty;

    /// <summary>SHA-256 (hex) файла документа либо, если файла нет, его реквизитов.</summary>
    public string ContentHash { get; set; } = string.Empty;

    /// <summary>Алгоритм подписи: RSA2048 | ECDSA_P256 | GOST3410_2012_256.</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>Идентификатор ключевой пары, которой подписан документ.</summary>
    public Guid SigningKeyId { get; set; }

    /// <summary>Цифровая подпись в base64.</summary>
    public string Signature { get; set; } = string.Empty;

    /// <summary>Содержимое QR-кода (компактный JSON).</summary>
    public string QrPayload { get; set; } = string.Empty;

    /// <summary>PNG-изображение QR-кода, base64.</summary>
    public string? QrImageBase64 { get; set; }

    /// <summary>Одноразовое значение, привязывающее QR-код к конкретной выдаче.</summary>
    public string Nonce { get; set; } = string.Empty;

    public DateTimeOffset IssuedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Момент аннулирования документа организацией.</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>Причина аннулирования.</summary>
    public string? RevocationReason { get; set; }

    public SigningKey SigningKey { get; set; } = null!;
    public ICollection<VerificationLog> VerificationLogs { get; set; } = [];

    /// <summary>Признак аннулированного документа.</summary>
    public bool IsRevoked => RevokedAt.HasValue;

    /// <summary>Аннулирует документ; повторный вызов не меняет первоначальную дату.</summary>
    public void Revoke(string? reason, DateTimeOffset now)
    {
        if (IsRevoked) return;
        RevokedAt = now;
        RevocationReason = string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();
    }
}

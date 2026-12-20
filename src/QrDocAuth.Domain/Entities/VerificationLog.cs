namespace QrDocAuth.Domain.Entities;

/// <summary>Журнал попыток верификации документа.</summary>
public class VerificationLog
{
    public Guid Id { get; set; }

    /// <summary>Документ, к которому относится проверка; null, если QR-код не соответствует ни одному выданному документу.</summary>
    public Guid? DocumentId { get; set; }

    /// <summary>Результат верификации.</summary>
    public bool IsValid { get; set; }

    /// <summary>Машинный код результата (Valid, Expired, Revoked и т. д.).</summary>
    public string Code { get; set; } = string.Empty;

    /// <summary>Причина отказа (если IsValid == false).</summary>
    public string? FailureReason { get; set; }

    /// <summary>IP-адрес инициатора запроса.</summary>
    public string? ClientIp { get; set; }

    public DateTimeOffset VerifiedAt { get; set; }

    public Document? Document { get; set; }
}

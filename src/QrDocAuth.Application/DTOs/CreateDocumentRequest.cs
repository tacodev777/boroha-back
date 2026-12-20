using System.ComponentModel.DataAnnotations;

namespace QrDocAuth.Application.DTOs;

/// <summary>Запрос на выдачу и подписание документа.</summary>
/// <param name="Title">Вид и название документа.</param>
/// <param name="HolderName">Владелец документа.</param>
/// <param name="Number">Номер документа.</param>
/// <param name="ContentBase64">Файл документа в base64; если не указан, подписываются только реквизиты.</param>
/// <param name="Algorithm">Алгоритм подписи, если ключ не указан явно.</param>
/// <param name="SigningKeyId">Подпись организации; если не указана, берётся активная по алгоритму либо создаётся новая.</param>
/// <param name="ValidityHours">Срок действия в часах (по умолчанию 8760 = 1 год).</param>
/// <param name="EmbedPublicKey">Встроить публичный ключ в QR-код для проверки без доступа к реестру.</param>
public record CreateDocumentRequest(
    [Required, MaxLength(200)] string Title,
    [Required, MaxLength(200)] string HolderName,
    [MaxLength(100)] string? Number = null,
    string? ContentBase64 = null,
    string Algorithm = "ECDSA_P256",
    Guid? SigningKeyId = null,
    [Range(1, 87600)] int ValidityHours = 8760,
    bool EmbedPublicKey = false
);

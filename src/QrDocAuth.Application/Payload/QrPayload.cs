using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace QrDocAuth.Application.Payload;

/// <summary>
/// Полезная нагрузка QR-кода (формат QRDA/1). Реквизиты хранятся в открытом виде,
/// подпись покрывает все поля, кроме самой подписи и необязательного публичного ключа.
/// </summary>
public sealed record QrPayload
{
    public const int CurrentVersion = 1;

    private static readonly JsonSerializerOptions Options = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Версия формата.</summary>
    [JsonPropertyName("v")] public int Version { get; init; } = CurrentVersion;

    /// <summary>Идентификатор документа.</summary>
    [JsonPropertyName("id")] public Guid DocumentId { get; init; }

    /// <summary>Алгоритм подписи.</summary>
    [JsonPropertyName("alg")] public string Algorithm { get; init; } = string.Empty;

    /// <summary>Идентификатор ключа организации.</summary>
    [JsonPropertyName("kid")] public Guid KeyId { get; init; }

    /// <summary>Организация-издатель.</summary>
    [JsonPropertyName("iss")] public string Issuer { get; init; } = string.Empty;

    /// <summary>Название документа.</summary>
    [JsonPropertyName("t")] public string Title { get; init; } = string.Empty;

    /// <summary>Номер документа.</summary>
    [JsonPropertyName("n")] public string? Number { get; init; }

    /// <summary>Владелец документа.</summary>
    [JsonPropertyName("h")] public string Holder { get; init; } = string.Empty;

    /// <summary>SHA-256 файла (или реквизитов) в hex.</summary>
    [JsonPropertyName("ch")] public string ContentHash { get; init; } = string.Empty;

    /// <summary>Время выдачи, Unix-секунды.</summary>
    [JsonPropertyName("iat")] public long IssuedAt { get; init; }

    /// <summary>Время окончания действия, Unix-секунды.</summary>
    [JsonPropertyName("exp")] public long ExpiresAt { get; init; }

    /// <summary>Одноразовое значение выдачи.</summary>
    [JsonPropertyName("nc")] public string Nonce { get; init; } = string.Empty;

    /// <summary>Подпись в base64.</summary>
    [JsonPropertyName("sig")] public string Signature { get; init; } = string.Empty;

    /// <summary>Публичный ключ (необязательно): делает QR-код самодостаточным для офлайн-проверки.</summary>
    [JsonPropertyName("pk")] public string? PublicKey { get; init; }

    /// <summary>Каноническая строка, на которую накладывается подпись.</summary>
    public string CanonicalMessage() => string.Join('\n',
        "QRDA/" + Version,
        Algorithm,
        KeyId.ToString("D"),
        DocumentId.ToString("D"),
        Issuer,
        Title,
        Number ?? string.Empty,
        Holder,
        ContentHash,
        IssuedAt.ToString(CultureInfo.InvariantCulture),
        ExpiresAt.ToString(CultureInfo.InvariantCulture),
        Nonce);

    /// <summary>Сериализует в компактный JSON.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Options);

    /// <summary>Разбирает JSON; при ошибке возвращает false.</summary>
    public static bool TryParse(string? json, out QrPayload payload)
    {
        payload = null!;
        if (string.IsNullOrWhiteSpace(json) || json.Length > 8192) return false;
        try
        {
            var parsed = JsonSerializer.Deserialize<QrPayload>(json, Options);
            if (parsed is null) return false;
            payload = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}

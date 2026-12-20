using System.Text;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Payload;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Interfaces;

namespace QrDocAuth.Application.Services;

/// <summary>
/// Проверка QR-кодов. Офлайн-режим опирается только на содержимое кода и доверенный ключ,
/// онлайн-режим дополнительно сверяет код с реестром (отзыв ключа и документа, одноразовое значение).
/// </summary>
public class VerificationService
{
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    private readonly IDocumentRepository _documents;
    private readonly ISigningKeyRepository _keys;
    private readonly IVerificationLogRepository _logs;
    private readonly ICryptographyService _crypto;
    private readonly IUnitOfWork _uow;
    private readonly TimeProvider _time;

    public VerificationService(
        IDocumentRepository documents,
        ISigningKeyRepository keys,
        IVerificationLogRepository logs,
        ICryptographyService crypto,
        IUnitOfWork uow,
        TimeProvider time)
    {
        _documents = documents;
        _keys = keys;
        _logs = logs;
        _crypto = crypto;
        _uow = uow;
        _time = time;
    }

    /// <summary>
    /// Офлайн-проверка без обращения к базе данных.
    /// Ключ берётся из <paramref name="trustedPublicKey"/>, а при его отсутствии - из самого QR-кода.
    /// </summary>
    public VerificationResultDto VerifyOffline(string qrPayload, string? trustedPublicKey = null, string? fileHash = null)
    {
        if (!QrPayload.TryParse(qrPayload, out var payload))
            return Failure("Malformed", "Содержимое не похоже на QR-код нашей системы.", "Offline");

        string? key = null;
        string? trust = null;
        if (!string.IsNullOrWhiteSpace(trustedPublicKey)) (key, trust) = (trustedPublicKey.Trim(), "Supplied");
        else if (!string.IsNullOrWhiteSpace(payload.PublicKey)) (key, trust) = (payload.PublicKey, "Embedded");

        return Evaluate(payload, key, trust, fileHash, "Offline") ?? Success(payload, key!, trust!, fileHash, "Offline");
    }

    /// <summary>Онлайн-проверка: ключ берётся из реестра, дополнительно проверяются отзывы и одноразовое значение.</summary>
    public async Task<VerificationResultDto> VerifyOnlineAsync(
        string qrPayload, string? fileHash = null, string? clientIp = null, CancellationToken ct = default)
    {
        if (!QrPayload.TryParse(qrPayload, out var payload))
            return await LogAsync(Failure("Malformed", "Содержимое не похоже на QR-код нашей системы.", "Online"), null, clientIp, ct);

        var key = await _keys.GetByIdAsync(payload.KeyId, ct);
        var stored = await _documents.GetByIdAsync(payload.DocumentId, ct);
        var result = EvaluateOnline(payload, key, stored, fileHash);
        return await LogAsync(result, stored?.Id, clientIp, ct);
    }

    private VerificationResultDto EvaluateOnline(QrPayload payload, SigningKey? key, Document? stored, string? fileHash)
    {
        if (key is null)
            return Failure("NoKey", "Подпись организации не найдена в реестре.", "Online", payload);

        var core = Evaluate(payload, key.PublicKey, "Registry", fileHash, "Online");
        if (core is not null) return core;

        if (!key.IsActive)
            return Failure("KeyRevoked", "Организация отозвала эту подпись: документ больше не считается действительным.", "Online", payload, key.PublicKey, "Registry");

        if (stored is null)
            return Failure("UnknownDocument", "Такой документ в реестре не значится.", "Online", payload, key.PublicKey, "Registry");

        if (stored.ContentHash != payload.ContentHash || !string.Equals(stored.Nonce, payload.Nonce, StringComparison.Ordinal))
            return Failure("Replay", "QR-код не совпадает с выданным: возможно, это копия или подделка.", "Online", payload, key.PublicKey, "Registry");

        if (stored.IsRevoked)
            return Failure("Revoked", "Организация аннулировала этот документ.", "Online", payload, key.PublicKey, "Registry");

        return Success(payload, key.PublicKey, "Registry", fileHash, "Online");
    }

    /// <summary>Общие проверки: формат, алгоритм, подпись, срок, файл. Возвращает null, если всё в порядке.</summary>
    private VerificationResultDto? Evaluate(QrPayload p, string? publicKey, string? trust, string? fileHash, string mode)
    {
        if (p.Version != QrPayload.CurrentVersion)
            return Failure("UnsupportedVersion", "Версия формата QR-кода не поддерживается.", mode, p);
        if (!SignatureAlgorithms.IsSupported(p.Algorithm))
            return Failure("UnsupportedAlgorithm", "Алгоритм подписи не поддерживается.", mode, p);
        if (p.DocumentId == Guid.Empty || p.KeyId == Guid.Empty || string.IsNullOrWhiteSpace(p.Title)
            || string.IsNullOrWhiteSpace(p.Holder) || string.IsNullOrWhiteSpace(p.Issuer)
            || string.IsNullOrWhiteSpace(p.Nonce) || string.IsNullOrWhiteSpace(p.Signature) || !IsSha256Hex(p.ContentHash))
            return Failure("Malformed", "В QR-коде не хватает обязательных данных.", mode, p);
        if (string.IsNullOrWhiteSpace(publicKey))
            return Failure("NoKey", "Нет ключа для проверки: в коде он не встроен, а собственный ключ организации не указан.", mode, p);

        var verified = _crypto.Verify(Encoding.UTF8.GetBytes(p.CanonicalMessage()), p.Signature, publicKey, p.Algorithm);
        if (!verified)
            return Failure("BadSignature", "Подпись не сходится: данные изменены либо код выпущен не этой организацией.", mode, p, publicKey, trust);

        var now = _time.GetUtcNow();
        if (now < DateTimeOffset.FromUnixTimeSeconds(p.IssuedAt) - ClockSkew)
            return Failure("NotYetValid", "Срок действия документа ещё не начался.", mode, p, publicKey, trust);
        if (now > DateTimeOffset.FromUnixTimeSeconds(p.ExpiresAt))
            return Failure("Expired", "Срок действия документа истёк.", mode, p, publicKey, trust);

        if (!string.IsNullOrWhiteSpace(fileHash)
            && !string.Equals(fileHash.Trim(), p.ContentHash, StringComparison.OrdinalIgnoreCase))
            return Failure("Tampered", "Файл отличается от того, что подписала организация.", mode, p, publicKey, trust, fileMatches: false);

        return null;
    }

    private VerificationResultDto Success(QrPayload p, string publicKey, string trust, string? fileHash, string mode) => new(
        true, "Valid",
        mode == "Online" ? "Документ подлинный и числится в реестре организации." : "Подпись верна, данные не изменялись.",
        mode, p.DocumentId, p.Title, p.Number, p.Holder, p.Issuer, p.Algorithm,
        DateTimeOffset.FromUnixTimeSeconds(p.IssuedAt), DateTimeOffset.FromUnixTimeSeconds(p.ExpiresAt),
        SafeFingerprint(publicKey), trust, string.IsNullOrWhiteSpace(fileHash) ? null : true);

    private VerificationResultDto Failure(
        string code, string message, string mode, QrPayload? p = null,
        string? publicKey = null, string? trust = null, bool? fileMatches = null) => new(
        false, code, message, mode, p?.DocumentId, p?.Title, p?.Number, p?.Holder, p?.Issuer, p?.Algorithm,
        p is null ? null : SafeTime(p.IssuedAt), p is null ? null : SafeTime(p.ExpiresAt),
        publicKey is null ? null : SafeFingerprint(publicKey), trust, fileMatches);

    private string? SafeFingerprint(string publicKey)
    {
        try { return _crypto.Fingerprint(publicKey); }
        catch (Exception) { return null; }
    }

    private static DateTimeOffset? SafeTime(long unix) =>
        unix is >= 0 and <= 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(unix) : null;

    private static bool IsSha256Hex(string s) =>
        s.Length == 64 && s.All(Uri.IsHexDigit);

    private async Task<VerificationResultDto> LogAsync(VerificationResultDto result, Guid? documentId, string? ip, CancellationToken ct)
    {
        await _logs.AddAsync(new VerificationLog
        {
            Id = Guid.NewGuid(),
            DocumentId = documentId,
            IsValid = result.IsValid,
            Code = result.Code,
            FailureReason = result.IsValid ? null : result.Message,
            ClientIp = ip,
            VerifiedAt = _time.GetUtcNow(),
        }, ct);
        await _uow.SaveChangesAsync(ct);
        return result;
    }
}

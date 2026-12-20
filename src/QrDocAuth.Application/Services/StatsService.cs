using QrDocAuth.Application.DTOs;
using QrDocAuth.Domain.Interfaces;

namespace QrDocAuth.Application.Services;

/// <summary>Сводная статистика и журнал проверок для кабинета организации.</summary>
public class StatsService
{
    private readonly IDocumentRepository _documents;
    private readonly ISigningKeyRepository _keys;
    private readonly IVerificationLogRepository _logs;

    public StatsService(IDocumentRepository documents, ISigningKeyRepository keys, IVerificationLogRepository logs)
    {
        _documents = documents;
        _keys = keys;
        _logs = logs;
    }

    /// <summary>Возвращает сводные показатели.</summary>
    public async Task<StatsDto> GetAsync(CancellationToken ct = default) => new(
        await _documents.CountAsync(ct),
        await _keys.CountActiveAsync(ct),
        await _logs.CountAsync(null, ct),
        await _logs.CountAsync(true, ct));

    /// <summary>Возвращает последние проверки.</summary>
    public async Task<IReadOnlyList<VerificationLogDto>> GetRecentAsync(int take, CancellationToken ct = default) =>
        (await _logs.GetRecentAsync(Math.Clamp(take, 1, 200), ct))
            .Select(l => new VerificationLogDto(l.Id, l.DocumentId, l.IsValid, l.Code, l.FailureReason, l.VerifiedAt))
            .ToList();
}

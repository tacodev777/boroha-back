using QrDocAuth.Domain.Entities;

namespace QrDocAuth.Domain.Interfaces;

/// <summary>Контракт хранилища журнала верификаций.</summary>
public interface IVerificationLogRepository
{
    Task<IReadOnlyList<VerificationLog>> GetByDocumentIdAsync(Guid documentId, CancellationToken ct = default);
    Task<IReadOnlyList<VerificationLog>> GetRecentAsync(int take, CancellationToken ct = default);
    Task<int> CountAsync(bool? isValid, CancellationToken ct = default);
    Task AddAsync(VerificationLog log, CancellationToken ct = default);
}

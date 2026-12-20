using QrDocAuth.Domain.Entities;

namespace QrDocAuth.Domain.Interfaces;

/// <summary>Контракт хранилища ключевых пар.</summary>
public interface ISigningKeyRepository
{
    Task<SigningKey?> GetByIdAsync(Guid id, CancellationToken ct = default);
    Task<SigningKey?> GetActiveByAlgorithmAsync(string algorithm, CancellationToken ct = default);
    Task<IReadOnlyList<SigningKey>> GetAllAsync(CancellationToken ct = default);
    Task<int> CountActiveAsync(CancellationToken ct = default);
    Task AddAsync(SigningKey key, CancellationToken ct = default);
    Task UpdateAsync(SigningKey key, CancellationToken ct = default);
}

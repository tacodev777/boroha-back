using Microsoft.EntityFrameworkCore;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Interfaces;
using QrDocAuth.Infrastructure.Persistence;

namespace QrDocAuth.Infrastructure.Repositories;

internal sealed class SigningKeyRepository : ISigningKeyRepository
{
    private readonly AppDbContext _db;

    public SigningKeyRepository(AppDbContext db) => _db = db;

    public Task<SigningKey?> GetByIdAsync(Guid id, CancellationToken ct = default) =>
        _db.SigningKeys.FirstOrDefaultAsync(k => k.Id == id, ct);

    public Task<SigningKey?> GetActiveByAlgorithmAsync(string algorithm, CancellationToken ct = default) =>
        _db.SigningKeys.Where(k => k.Algorithm == algorithm && k.IsActive).OrderByDescending(k => k.CreatedAt).FirstOrDefaultAsync(ct);

    public Task<int> CountActiveAsync(CancellationToken ct = default) => _db.SigningKeys.CountAsync(k => k.IsActive, ct);

    public async Task<IReadOnlyList<SigningKey>> GetAllAsync(CancellationToken ct = default) =>
        await _db.SigningKeys.OrderByDescending(k => k.CreatedAt).ToListAsync(ct);

    public async Task AddAsync(SigningKey key, CancellationToken ct = default) =>
        await _db.SigningKeys.AddAsync(key, ct);

    public Task UpdateAsync(SigningKey key, CancellationToken ct = default)
    {
        _db.SigningKeys.Update(key);
        return Task.CompletedTask;
    }
}

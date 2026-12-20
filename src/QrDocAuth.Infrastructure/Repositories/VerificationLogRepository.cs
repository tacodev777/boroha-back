using Microsoft.EntityFrameworkCore;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Interfaces;
using QrDocAuth.Infrastructure.Persistence;

namespace QrDocAuth.Infrastructure.Repositories;

internal sealed class VerificationLogRepository : IVerificationLogRepository
{
    private readonly AppDbContext _db;

    public VerificationLogRepository(AppDbContext db) => _db = db;

    public async Task<IReadOnlyList<VerificationLog>> GetByDocumentIdAsync(Guid documentId, CancellationToken ct = default) =>
        await _db.VerificationLogs
            .Where(l => l.DocumentId == documentId)
            .OrderByDescending(l => l.VerifiedAt)
            .ToListAsync(ct);

    public async Task<IReadOnlyList<VerificationLog>> GetRecentAsync(int take, CancellationToken ct = default) =>
        await _db.VerificationLogs.AsNoTracking().OrderByDescending(l => l.VerifiedAt).Take(take).ToListAsync(ct);

    public Task<int> CountAsync(bool? isValid, CancellationToken ct = default) =>
        isValid is null
            ? _db.VerificationLogs.CountAsync(ct)
            : _db.VerificationLogs.CountAsync(l => l.IsValid == isValid, ct);

    public async Task AddAsync(VerificationLog log, CancellationToken ct = default) =>
        await _db.VerificationLogs.AddAsync(log, ct);
}

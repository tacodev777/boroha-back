using Microsoft.EntityFrameworkCore;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Interfaces;
using QrDocAuth.Infrastructure.Persistence;

namespace QrDocAuth.Infrastructure.Repositories;

internal sealed class DocumentRepository : IDocumentRepository
{
    private readonly AppDbContext _db;

    public DocumentRepository(AppDbContext db) => _db = db;

    public Task<Document?> GetByIdAsync(Guid id, CancellationToken ct = default) =>
        _db.Documents.Include(d => d.SigningKey).FirstOrDefaultAsync(d => d.Id == id, ct);

    public async Task<IReadOnlyList<Document>> GetAllAsync(int skip, int take, CancellationToken ct = default) =>
        await _db.Documents.AsNoTracking().OrderByDescending(d => d.CreatedAt).Skip(skip).Take(take).ToListAsync(ct);

    public Task<int> CountAsync(CancellationToken ct = default) => _db.Documents.CountAsync(ct);

    public async Task AddAsync(Document document, CancellationToken ct = default) =>
        await _db.Documents.AddAsync(document, ct);

    public Task UpdateAsync(Document document, CancellationToken ct = default)
    {
        _db.Documents.Update(document);
        return Task.CompletedTask;
    }

    public async Task DeleteAsync(Guid id, CancellationToken ct = default)
    {
        var doc = await _db.Documents.FindAsync([id], ct);
        if (doc is not null) _db.Documents.Remove(doc);
    }
}

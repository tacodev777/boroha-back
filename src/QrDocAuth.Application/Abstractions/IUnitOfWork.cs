namespace QrDocAuth.Application.Abstractions;

/// <summary>Единица работы - фиксирует все изменения в одной транзакции.</summary>
public interface IUnitOfWork
{
    Task<int> SaveChangesAsync(CancellationToken ct = default);
}

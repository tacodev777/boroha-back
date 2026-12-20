using Microsoft.EntityFrameworkCore;
using QrDocAuth.Domain.Entities;

namespace QrDocAuth.Infrastructure.Persistence;

/// <summary>Контекст базы данных приложения.</summary>
public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<Document> Documents => Set<Document>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<VerificationLog> VerificationLogs => Set<VerificationLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AppDbContext).Assembly);
    }
}

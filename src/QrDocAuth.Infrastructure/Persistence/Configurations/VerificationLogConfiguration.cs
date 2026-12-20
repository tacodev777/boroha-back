using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using QrDocAuth.Domain.Entities;

namespace QrDocAuth.Infrastructure.Persistence.Configurations;

internal sealed class VerificationLogConfiguration : IEntityTypeConfiguration<VerificationLog>
{
    public void Configure(EntityTypeBuilder<VerificationLog> builder)
    {
        builder.ToTable("verification_logs");
        builder.HasKey(l => l.Id);

        builder.Property(l => l.Code).HasMaxLength(32).IsRequired();
        builder.HasIndex(l => l.VerifiedAt);
        builder.HasIndex(l => l.DocumentId);
        builder.Property(l => l.FailureReason).HasMaxLength(512);
        builder.Property(l => l.ClientIp).HasMaxLength(45);
    }
}

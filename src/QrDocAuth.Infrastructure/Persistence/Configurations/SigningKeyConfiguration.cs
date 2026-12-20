using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using QrDocAuth.Domain.Entities;

namespace QrDocAuth.Infrastructure.Persistence.Configurations;

internal sealed class SigningKeyConfiguration : IEntityTypeConfiguration<SigningKey>
{
    public void Configure(EntityTypeBuilder<SigningKey> builder)
    {
        builder.ToTable("signing_keys");
        builder.HasKey(k => k.Id);

        builder.Property(k => k.Name).HasMaxLength(200).IsRequired();
        builder.Property(k => k.Algorithm).HasMaxLength(32).IsRequired();
        builder.Property(k => k.PublicKey).IsRequired();
    }
}

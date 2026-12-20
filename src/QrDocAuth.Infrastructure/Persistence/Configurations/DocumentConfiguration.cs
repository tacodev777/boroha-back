using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using QrDocAuth.Domain.Entities;

namespace QrDocAuth.Infrastructure.Persistence.Configurations;

internal sealed class DocumentConfiguration : IEntityTypeConfiguration<Document>
{
    public void Configure(EntityTypeBuilder<Document> builder)
    {
        builder.ToTable("documents");
        builder.HasKey(d => d.Id);

        builder.Property(d => d.Title).HasMaxLength(200).IsRequired();
        builder.Property(d => d.Number).HasMaxLength(100);
        builder.Property(d => d.HolderName).HasMaxLength(200).IsRequired();
        builder.Property(d => d.IssuerName).HasMaxLength(200).IsRequired();
        builder.Property(d => d.RevocationReason).HasMaxLength(500);
        builder.Ignore(d => d.IsRevoked);
        builder.HasIndex(d => d.CreatedAt);
        builder.HasIndex(d => d.SigningKeyId);
        builder.Property(d => d.ContentHash).HasMaxLength(64).IsRequired();
        builder.Property(d => d.Algorithm).HasMaxLength(32).IsRequired();
        builder.Property(d => d.Signature).IsRequired();
        builder.Property(d => d.QrPayload).IsRequired();
        builder.Property(d => d.Nonce).HasMaxLength(64).IsRequired();

        builder.HasOne(d => d.SigningKey)
               .WithMany(k => k.Documents)
               .HasForeignKey(d => d.SigningKeyId)
               .OnDelete(DeleteBehavior.Restrict);

        builder.HasMany(d => d.VerificationLogs)
               .WithOne(l => l.Document)
               .HasForeignKey(l => l.DocumentId)
               .OnDelete(DeleteBehavior.SetNull);
    }
}

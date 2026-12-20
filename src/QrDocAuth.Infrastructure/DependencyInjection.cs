using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.Services;
using QrDocAuth.Domain.Interfaces;
using QrDocAuth.Infrastructure.Crypto;
using QrDocAuth.Infrastructure.Pdf;
using QrDocAuth.Infrastructure.Persistence;
using QrDocAuth.Infrastructure.QrCode;
using QrDocAuth.Infrastructure.Repositories;

namespace QrDocAuth.Infrastructure;

/// <summary>Регистрация зависимостей Infrastructure-слоя.</summary>
public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("Default")
            ?? throw new InvalidOperationException("Не задана строка подключения 'Default'.");

        services.AddDbContext<AppDbContext>(opt =>
            opt.UseNpgsql(connectionString));

        services.AddScoped<IUnitOfWork, UnitOfWork>();
        services.AddScoped<IDocumentRepository, DocumentRepository>();
        services.AddScoped<ISigningKeyRepository, SigningKeyRepository>();
        services.AddScoped<IVerificationLogRepository, VerificationLogRepository>();

        services.AddSingleton(TimeProvider.System);
        services.Configure<KeyProtectionOptions>(o => o.MasterKey = configuration[$"{KeyProtectionOptions.Section}:MasterKey"] ?? string.Empty);
        services.AddSingleton<IKeyProtector, AesGcmKeyProtector>();
        services.AddSingleton<ICryptographyService, CryptographyService>();
        services.AddSingleton<IQrCodeService, QrCodeService>();
        services.AddSingleton<IPdfService, PdfService>();

        services.AddScoped<DocumentService>();
        services.AddScoped<VerificationService>();
        services.AddScoped<SigningKeyService>();
        services.AddScoped<StatsService>();

        return services;
    }
}

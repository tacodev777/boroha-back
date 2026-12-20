using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Payload;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Exceptions;
using QrDocAuth.Domain.Interfaces;

namespace QrDocAuth.Application.Services;

/// <summary>Сервис управления подписями организаций (ключевыми парами).</summary>
public class SigningKeyService
{
    private readonly ISigningKeyRepository _keys;
    private readonly ICryptographyService _crypto;
    private readonly IKeyProtector _protector;
    private readonly IUnitOfWork _uow;
    private readonly TimeProvider _time;

    public SigningKeyService(
        ISigningKeyRepository keys,
        ICryptographyService crypto,
        IKeyProtector protector,
        IUnitOfWork uow,
        TimeProvider time)
    {
        _keys = keys;
        _crypto = crypto;
        _protector = protector;
        _uow = uow;
        _time = time;
    }

    /// <summary>Создаёт ключевую пару; закрытая часть сохраняется в зашифрованном виде.</summary>
    public async Task<SigningKeyDto> GenerateAsync(string name, string algorithm, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new DomainException("Укажите название подписи.");
        if (!SignatureAlgorithms.IsSupported(algorithm))
            throw new DomainException($"Алгоритм «{algorithm}» не поддерживается.");

        var (pub, priv) = _crypto.GenerateKeyPair(algorithm);
        var key = new SigningKey
        {
            Id = Guid.NewGuid(),
            Name = name.Trim(),
            Algorithm = algorithm,
            PublicKey = pub,
            PrivateKeyEncrypted = _protector.Protect(priv),
            IsActive = true,
            CreatedAt = _time.GetUtcNow(),
        };
        await _keys.AddAsync(key, ct);
        await _uow.SaveChangesAsync(ct);
        return ToDto(key);
    }

    /// <summary>Отзывает подпись: документы, выданные с ней, перестают проходить онлайн-проверку.</summary>
    public async Task RevokeAsync(Guid id, CancellationToken ct = default)
    {
        var key = await _keys.GetByIdAsync(id, ct) ?? throw new SigningKeyNotFoundException(id);
        if (!key.IsActive) return;
        key.IsActive = false;
        key.RevokedAt = _time.GetUtcNow();
        await _keys.UpdateAsync(key, ct);
        await _uow.SaveChangesAsync(ct);
    }

    /// <summary>Возвращает все подписи организации.</summary>
    public async Task<IReadOnlyList<SigningKeyDto>> GetAllAsync(CancellationToken ct = default) =>
        (await _keys.GetAllAsync(ct)).Select(ToDto).ToList();

    /// <summary>Возвращает публичные сведения о подписи по идентификатору.</summary>
    public async Task<SigningKeyDto> GetByIdAsync(Guid id, CancellationToken ct = default) =>
        ToDto(await _keys.GetByIdAsync(id, ct) ?? throw new SigningKeyNotFoundException(id));

    private SigningKeyDto ToDto(SigningKey k) => new(
        k.Id, k.Name, k.Algorithm, k.PublicKey, _crypto.Fingerprint(k.PublicKey),
        k.IsActive, k.CreatedAt, k.RevokedAt);
}

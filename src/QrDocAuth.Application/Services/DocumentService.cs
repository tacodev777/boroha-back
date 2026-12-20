using System.Text;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Payload;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Exceptions;
using QrDocAuth.Domain.Interfaces;

namespace QrDocAuth.Application.Services;

/// <summary>Сервис выдачи, подписания и аннулирования документов.</summary>
public class DocumentService
{
    /// <summary>Предел ёмкости QR версии 40 при коррекции M - 2331 байт; оставляем запас.</summary>
    private const int MaxPayloadBytes = 2300;

    private readonly IDocumentRepository _documents;
    private readonly ISigningKeyRepository _keys;
    private readonly ICryptographyService _crypto;
    private readonly IKeyProtector _protector;
    private readonly IQrCodeService _qr;
    private readonly IUnitOfWork _uow;
    private readonly TimeProvider _time;

    public DocumentService(
        IDocumentRepository documents,
        ISigningKeyRepository keys,
        ICryptographyService crypto,
        IKeyProtector protector,
        IQrCodeService qr,
        IUnitOfWork uow,
        TimeProvider time)
    {
        _documents = documents;
        _keys = keys;
        _crypto = crypto;
        _protector = protector;
        _qr = qr;
        _uow = uow;
        _time = time;
    }

    /// <summary>Выдаёт документ: вычисляет хеш, подписывает реквизиты и формирует QR-код.</summary>
    public async Task<DocumentDto> CreateAsync(CreateDocumentRequest request, CancellationToken ct = default)
    {
        var title = request.Title?.Trim() ?? string.Empty;
        var holder = request.HolderName?.Trim() ?? string.Empty;
        var number = string.IsNullOrWhiteSpace(request.Number) ? null : request.Number.Trim();
        if (title.Length == 0) throw new DomainException("Укажите название документа.");
        if (holder.Length == 0) throw new DomainException("Укажите владельца документа.");

        var key = await ResolveKeyAsync(request, ct);
        if (!key.IsActive) throw new DomainException("Эта подпись отозвана и не может использоваться для новых документов.");
        if (key.PrivateKeyEncrypted is null) throw new DomainException("У выбранной подписи нет закрытой части.");

        var now = _time.GetUtcNow();
        var docId = Guid.NewGuid();
        var contentHash = ComputeContentHash(request.ContentBase64, title, number, holder, docId);

        var unsigned = new QrPayload
        {
            DocumentId = docId,
            Algorithm = key.Algorithm,
            KeyId = key.Id,
            Issuer = key.Name,
            Title = title,
            Number = number,
            Holder = holder,
            ContentHash = contentHash,
            IssuedAt = now.ToUnixTimeSeconds(),
            ExpiresAt = now.AddHours(request.ValidityHours).ToUnixTimeSeconds(),
            Nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12)).ToLowerInvariant(),
        };

        var privateKey = _protector.Unprotect(key.PrivateKeyEncrypted);
        var signature = _crypto.Sign(Encoding.UTF8.GetBytes(unsigned.CanonicalMessage()), privateKey, key.Algorithm);
        var payload = unsigned with
        {
            Signature = signature,
            PublicKey = request.EmbedPublicKey ? key.PublicKey : null,
        };

        var json = payload.ToJson();
        var size = Encoding.UTF8.GetByteCount(json);
        if (size > MaxPayloadBytes)
            throw new DomainException(
                $"Реквизиты не помещаются в QR-код ({size} байт при пределе {MaxPayloadBytes}). Сократите текст или выберите ECDSA / ГОСТ, подпись которых компактнее.");

        var doc = new Document
        {
            Id = docId,
            Title = title,
            Number = number,
            HolderName = holder,
            IssuerName = key.Name,
            ContentHash = contentHash,
            Algorithm = key.Algorithm,
            SigningKeyId = key.Id,
            Signature = signature,
            QrPayload = json,
            QrImageBase64 = _qr.GenerateQrBase64(json),
            Nonce = payload.Nonce,
            IssuedAt = DateTimeOffset.FromUnixTimeSeconds(payload.IssuedAt),
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAt),
            CreatedAt = now,
        };

        await _documents.AddAsync(doc, ct);
        await _uow.SaveChangesAsync(ct);
        return ToDto(doc);
    }

    /// <summary>Возвращает документ по идентификатору.</summary>
    public async Task<DocumentDto> GetByIdAsync(Guid id, CancellationToken ct = default)
    {
        var doc = await _documents.GetByIdAsync(id, ct) ?? throw new DocumentNotFoundException(id);
        return ToDto(doc);
    }

    /// <summary>Возвращает постраничный список документов, новые первыми.</summary>
    public async Task<IReadOnlyList<DocumentDto>> GetListAsync(int skip, int take, CancellationToken ct = default)
    {
        var docs = await _documents.GetAllAsync(Math.Max(skip, 0), Math.Clamp(take, 1, 100), ct);
        return docs.Select(ToDto).ToList();
    }

    /// <summary>Аннулирует документ: при онлайн-проверке он будет признан недействительным.</summary>
    public async Task<DocumentDto> RevokeAsync(Guid id, string? reason, CancellationToken ct = default)
    {
        var doc = await _documents.GetByIdAsync(id, ct) ?? throw new DocumentNotFoundException(id);
        doc.Revoke(reason, _time.GetUtcNow());
        await _documents.UpdateAsync(doc, ct);
        await _uow.SaveChangesAsync(ct);
        return ToDto(doc);
    }

    private async Task<SigningKey> ResolveKeyAsync(CreateDocumentRequest request, CancellationToken ct)
    {
        if (request.SigningKeyId.HasValue)
            return await _keys.GetByIdAsync(request.SigningKeyId.Value, ct)
                   ?? throw new SigningKeyNotFoundException(request.SigningKeyId.Value);

        if (!SignatureAlgorithms.IsSupported(request.Algorithm))
            throw new DomainException($"Алгоритм «{request.Algorithm}» не поддерживается.");

        var existing = await _keys.GetActiveByAlgorithmAsync(request.Algorithm, ct);
        if (existing is not null) return existing;

        var (pub, priv) = _crypto.GenerateKeyPair(request.Algorithm);
        var created = new SigningKey
        {
            Id = Guid.NewGuid(),
            Name = "Основная подпись организации",
            Algorithm = request.Algorithm,
            PublicKey = pub,
            PrivateKeyEncrypted = _protector.Protect(priv),
            IsActive = true,
            CreatedAt = _time.GetUtcNow(),
        };
        await _keys.AddAsync(created, ct);
        return created;
    }

    private string ComputeContentHash(string? contentBase64, string title, string? number, string holder, Guid docId)
    {
        if (!string.IsNullOrWhiteSpace(contentBase64))
        {
            try { return _crypto.ComputeHash(Convert.FromBase64String(contentBase64)); }
            catch (FormatException) { throw new DomainException("Файл документа передан в неверной кодировке."); }
        }

        var requisites = string.Join('\n', docId.ToString("D"), title, number ?? string.Empty, holder);
        return _crypto.ComputeHash(Encoding.UTF8.GetBytes(requisites));
    }

    private static DocumentDto ToDto(Document d) => new(
        d.Id, d.Title, d.Number, d.HolderName, d.IssuerName, d.ContentHash, d.Algorithm,
        d.SigningKeyId, d.Signature, d.QrPayload, d.QrImageBase64, Encoding.UTF8.GetByteCount(d.QrPayload),
        d.IssuedAt, d.ExpiresAt, d.CreatedAt, d.RevokedAt, d.RevocationReason);
}

using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;
using QrDocAuth.Api.Security;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Services;

namespace QrDocAuth.Api.Controllers;

/// <summary>Выдача и сопровождение документов (кабинет организации).</summary>
[ApiController]
[RequireApiKey]
[Route("api/[controller]")]
public class DocumentsController : ControllerBase
{
    private readonly DocumentService _service;
    private readonly IPdfService _pdf;

    public DocumentsController(DocumentService service, IPdfService pdf)
    {
        _service = service;
        _pdf = pdf;
    }

    /// <summary>Выдаёт документ: подписывает реквизиты и формирует QR-код.</summary>
    [HttpPost]
    [ProducesResponseType<DocumentDto>(StatusCodes.Status201Created)]
    public async Task<IActionResult> Create([FromBody] CreateDocumentRequest request, CancellationToken ct)
    {
        var doc = await _service.CreateAsync(request, ct);
        return CreatedAtAction(nameof(GetById), new { id = doc.Id }, doc);
    }

    /// <summary>Возвращает документ по идентификатору.</summary>
    [HttpGet("{id:guid}")]
    [ProducesResponseType<DocumentDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct) =>
        Ok(await _service.GetByIdAsync(id, ct));

    /// <summary>Возвращает постраничный список документов, новые первыми.</summary>
    [HttpGet]
    public async Task<IActionResult> GetList(
        [FromQuery] int skip = 0, [FromQuery][Range(1, 100)] int take = 20, CancellationToken ct = default) =>
        Ok(await _service.GetListAsync(skip, take, ct));

    /// <summary>Аннулирует документ.</summary>
    [HttpPost("{id:guid}/revoke")]
    [ProducesResponseType<DocumentDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Revoke(Guid id, [FromBody] RevokeDocumentRequest? request, CancellationToken ct) =>
        Ok(await _service.RevokeAsync(id, request?.Reason, ct));

    /// <summary>Скачивает QR-код документа в PNG.</summary>
    [HttpGet("{id:guid}/qr")]
    [Produces("image/png")]
    public async Task<IActionResult> GetQr(Guid id, CancellationToken ct)
    {
        var doc = await _service.GetByIdAsync(id, ct);
        return doc.QrImageBase64 is null
            ? NotFound()
            : File(Convert.FromBase64String(doc.QrImageBase64), "image/png", $"qr-{id}.png");
    }

    /// <summary>Скачивает печатный лист PDF с реквизитами и QR-кодом.</summary>
    [HttpGet("{id:guid}/certificate")]
    [Produces("application/pdf")]
    public async Task<IActionResult> GetCertificate(Guid id, CancellationToken ct)
    {
        var doc = await _service.GetByIdAsync(id, ct);
        if (doc.QrImageBase64 is null) return NotFound();
        var bytes = _pdf.CreateCertificate(new PdfCertificateModel(
            doc.Title, doc.Number, doc.HolderName, doc.IssuerName, doc.IssuedAt, doc.ExpiresAt, doc.QrImageBase64));
        return File(bytes, "application/pdf", $"document-{id}.pdf");
    }

    /// <summary>Встраивает QR-код документа в загруженный PDF.</summary>
    [HttpPost("{id:guid}/embed")]
    [Produces("application/pdf")]
    [RequestSizeLimit(30_000_000)]
    public async Task<IActionResult> Embed(Guid id, IFormFile file, [FromQuery] double sizeMm = 30.0, CancellationToken ct = default)
    {
        if (file is null || file.Length == 0) return BadRequest("Приложите PDF-файл.");
        var doc = await _service.GetByIdAsync(id, ct);
        if (doc.QrImageBase64 is null) return NotFound();

        using var ms = new MemoryStream();
        await file.CopyToAsync(ms, ct);
        return File(_pdf.EmbedQrCode(ms.ToArray(), doc.QrImageBase64, sizeMm), "application/pdf", $"document-{id}-qr.pdf");
    }
}

/// <summary>Запрос на аннулирование документа.</summary>
public record RevokeDocumentRequest([MaxLength(500)] string? Reason);

using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using QrDocAuth.Api.Security;
using QrDocAuth.Application.Abstractions;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Services;

namespace QrDocAuth.Api.Controllers;

/// <summary>Публичная проверка подлинности QR-кодов.</summary>
[ApiController]
[EnableRateLimiting("verify")]
[Route("api/verification")]
public class VerificationController : ControllerBase
{
    private readonly VerificationService _service;
    private readonly StatsService _stats;
    private readonly IQrCodeService _qr;

    public VerificationController(VerificationService service, StatsService stats, IQrCodeService qr)
    {
        _service = service;
        _stats = stats;
        _qr = qr;
    }

    /// <summary>Онлайн-проверка по реестру: учитывает отзыв подписи и аннулирование документа.</summary>
    [HttpPost]
    [ProducesResponseType<VerificationResultDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Verify([FromBody] VerifyRequest request, CancellationToken ct) =>
        Ok(await _service.VerifyOnlineAsync(
            request.QrPayload, request.FileHash, HttpContext.Connection.RemoteIpAddress?.ToString(), ct));

    /// <summary>Офлайн-проверка: не обращается к базе данных, нужен только ключ из кода или переданный проверяющим.</summary>
    [HttpPost("offline")]
    [ProducesResponseType<VerificationResultDto>(StatusCodes.Status200OK)]
    public IActionResult VerifyOffline([FromBody] VerifyRequest request) =>
        Ok(_service.VerifyOffline(request.QrPayload, request.TrustedPublicKey, request.FileHash));

    /// <summary>Считывает QR-код с загруженной фотографии и возвращает его содержимое.</summary>
    [HttpPost("decode")]
    [RequestSizeLimit(10_000_000)]
    [ProducesResponseType<DecodedQr>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Decode(IFormFile file, CancellationToken ct)
    {
        if (file is null || file.Length == 0) return BadRequest("Приложите изображение с QR-кодом.");
        using var ms = new MemoryStream();
        await file.CopyToAsync(ms, ct);
        return Ok(new DecodedQr(_qr.DecodeQrBase64(Convert.ToBase64String(ms.ToArray()))));
    }

    /// <summary>Сводные показатели для кабинета организации.</summary>
    [HttpGet("stats"), RequireApiKey]
    public async Task<IActionResult> Stats(CancellationToken ct) => Ok(await _stats.GetAsync(ct));

    /// <summary>Последние проверки.</summary>
    [HttpGet("history"), RequireApiKey]
    public async Task<IActionResult> History([FromQuery] int take = 30, CancellationToken ct = default) =>
        Ok(await _stats.GetRecentAsync(take, ct));
}

/// <summary>Запрос проверки QR-кода.</summary>
/// <param name="QrPayload">Содержимое QR-кода.</param>
/// <param name="FileHash">SHA-256 (hex) файла, посчитанный у проверяющего; сам файл на сервер не передаётся.</param>
/// <param name="TrustedPublicKey">Доверенный публичный ключ организации (только для офлайн-режима).</param>
public record VerifyRequest(
    [Required, MaxLength(8192)] string QrPayload,
    [StringLength(64, MinimumLength = 64)] string? FileHash = null,
    [MaxLength(2048)] string? TrustedPublicKey = null);

/// <summary>Содержимое распознанного QR-кода.</summary>
public record DecodedQr(string Payload);

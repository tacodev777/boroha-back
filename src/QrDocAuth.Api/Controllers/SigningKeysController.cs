using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;
using QrDocAuth.Api.Security;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Services;

namespace QrDocAuth.Api.Controllers;

/// <summary>Подписи организации (ключевые пары).</summary>
[ApiController]
[Route("api/signing-keys")]
public class SigningKeysController : ControllerBase
{
    private readonly SigningKeyService _service;

    public SigningKeysController(SigningKeyService service) => _service = service;

    /// <summary>Создаёт новую подпись организации.</summary>
    [HttpPost, RequireApiKey]
    [ProducesResponseType<SigningKeyDto>(StatusCodes.Status201Created)]
    public async Task<IActionResult> Generate([FromBody] GenerateKeyRequest request, CancellationToken ct)
    {
        var key = await _service.GenerateAsync(request.Name, request.Algorithm, ct);
        return CreatedAtAction(nameof(GetPublic), new { id = key.Id }, key);
    }

    /// <summary>Отзывает подпись.</summary>
    [HttpDelete("{id:guid}"), RequireApiKey]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> Revoke(Guid id, CancellationToken ct)
    {
        await _service.RevokeAsync(id, ct);
        return NoContent();
    }

    /// <summary>Возвращает все подписи организации.</summary>
    [HttpGet, RequireApiKey]
    public async Task<IActionResult> GetAll(CancellationToken ct) => Ok(await _service.GetAllAsync(ct));

    /// <summary>Публичные сведения о подписи: по ним проверяющий может получить доверенный ключ без доступа к кабинету.</summary>
    [HttpGet("{id:guid}/public")]
    [ProducesResponseType<SigningKeyDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> GetPublic(Guid id, CancellationToken ct) => Ok(await _service.GetByIdAsync(id, ct));
}

/// <summary>Запрос на создание подписи организации.</summary>
public record GenerateKeyRequest(
    [Required, MaxLength(200)] string Name,
    [Required] string Algorithm);

using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using QrDocAuth.Domain.Exceptions;

namespace QrDocAuth.Api.Middleware;

/// <summary>Преобразует доменные исключения в понятные клиенту ответы ProblemDetails.</summary>
internal sealed class DomainExceptionHandler(ILogger<DomainExceptionHandler> logger) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext context, Exception exception, CancellationToken ct)
    {
        var (status, title) = exception switch
        {
            DocumentNotFoundException or SigningKeyNotFoundException => (StatusCodes.Status404NotFound, "Не найдено"),
            QrCodeException => (StatusCodes.Status422UnprocessableEntity, "QR-код не удалось обработать"),
            DomainException => (StatusCodes.Status400BadRequest, "Запрос не выполнен"),
            NotSupportedException => (StatusCodes.Status400BadRequest, "Не поддерживается"),
            _ => (0, string.Empty),
        };

        if (status == 0)
        {
            logger.LogError(exception, "Необработанная ошибка");
            return false;
        }

        context.Response.StatusCode = status;
        await context.Response.WriteAsJsonAsync(new ProblemDetails
        {
            Status = status,
            Title = title,
            Detail = exception.Message,
        }, ct);
        return true;
    }
}

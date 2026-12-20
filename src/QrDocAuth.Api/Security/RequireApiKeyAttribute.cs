using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace QrDocAuth.Api.Security;

/// <summary>Закрывает эндпоинт кодом доступа организации (заголовок <c>X-Api-Key</c>).</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class RequireApiKeyAttribute : Attribute, IAuthorizationFilter
{
    public const string HeaderName = "X-Api-Key";

    public void OnAuthorization(AuthorizationFilterContext context)
    {
        var expected = context.HttpContext.RequestServices.GetRequiredService<IConfiguration>()["Auth:ApiKey"];
        var provided = context.HttpContext.Request.Headers[HeaderName].ToString();

        var ok = !string.IsNullOrEmpty(expected)
                 && CryptographicOperations.FixedTimeEquals(
                     SHA256.HashData(Encoding.UTF8.GetBytes(expected)),
                     SHA256.HashData(Encoding.UTF8.GetBytes(provided)));

        if (!ok)
        {
            context.Result = new ObjectResult(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Нужен код доступа организации",
                Detail = "Передайте корректный код в заголовке X-Api-Key.",
            }) { StatusCode = StatusCodes.Status401Unauthorized };
        }
    }
}

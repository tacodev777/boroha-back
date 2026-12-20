using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Testcontainers.PostgreSql;

namespace QrDocAuth.IntegrationTests;

/// <summary>
/// Поднимает настоящий PostgreSQL в Docker и само приложение целиком (через HTTP), как в промышленной среде.
/// Требует запущенный Docker.
/// </summary>
public sealed class ApiFixture : IAsyncLifetime
{
    public const string ApiKey = "test-issuer-key";

    private readonly PostgreSqlContainer _db = new PostgreSqlBuilder()
        .WithImage("postgres:17-alpine")
        .WithDatabase("qr_doc_auth_test")
        .WithUsername("test")
        .WithPassword("test")
        .Build();

    private WebApplicationFactory<Program> _factory = null!;

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public WebApplicationFactory<Program> Factory => _factory;

    public async Task InitializeAsync()
    {
        await _db.StartAsync();
        Environment.SetEnvironmentVariable("ConnectionStrings__Default", _db.GetConnectionString());
        Environment.SetEnvironmentVariable("Auth__ApiKey", ApiKey);
        Environment.SetEnvironmentVariable("KeyProtection__MasterKey", Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray()));
        Environment.SetEnvironmentVariable("Database__AutoMigrate", "true");
        Environment.SetEnvironmentVariable("RateLimit__VerifyPerMinute", "0");
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b.UseEnvironment("Testing"));
    }

    /// <summary>Клиент без кода доступа (рядовой проверяющий).</summary>
    public HttpClient Anonymous() => _factory.CreateClient();

    /// <summary>Клиент с кодом доступа организации.</summary>
    public HttpClient Issuer()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        return client;
    }

    public async Task DisposeAsync()
    {
        await _factory.DisposeAsync();
        await _db.DisposeAsync();
    }
}

[CollectionDefinition("Api")]
public class ApiCollection : ICollectionFixture<ApiFixture>;

/// <summary>Удобные обёртки над HTTP-вызовами, чтобы тесты читались как сценарии.</summary>
internal static class ApiExtensions
{
    public static async Task<JsonElement> ReadAsync(this HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        return JsonDocument.Parse(text.Length == 0 ? "null" : text).RootElement.Clone();
    }

    public static async Task<JsonElement> IssueAsync(
        this HttpClient issuer, string algorithm = "ECDSA_P256", bool embed = false,
        string title = "Диплом магистра", string holder = "Иванов Иван Иванович", string? number = "М № 000123",
        string? contentBase64 = null, Guid? keyId = null)
    {
        var response = await issuer.PostAsJsonAsync("/api/documents", new
        {
            title, holderName = holder, number, contentBase64, algorithm, signingKeyId = keyId, embedPublicKey = embed,
        });
        Assert.Equal(System.Net.HttpStatusCode.Created, response.StatusCode);
        return await response.ReadAsync();
    }

    public static async Task<JsonElement> VerifyAsync(this HttpClient client, string payload, bool offline = false, string? fileHash = null, string? key = null)
    {
        var response = await client.PostAsJsonAsync(offline ? "/api/verification/offline" : "/api/verification",
            new { qrPayload = payload, fileHash, trustedPublicKey = key });
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        return await response.ReadAsync();
    }
}

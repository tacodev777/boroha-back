using System.Diagnostics;
using System.Globalization;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

var baseUrl = args.ElementAtOrDefault(0) ?? "http://localhost:5236";
var apiKey = args.ElementAtOrDefault(1) ?? "dev-issuer-key";
var seconds = int.Parse(args.ElementAtOrDefault(2) ?? "10", CultureInfo.InvariantCulture);
var outDir = args.ElementAtOrDefault(3) ?? Path.Combine(AppContext.BaseDirectory, "results");
Directory.CreateDirectory(outDir);
var levels = new[] { 1, 8, 32, 64 };

using var http = new HttpClient(new SocketsHttpHandler { MaxConnectionsPerServer = 256, PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
{
    BaseAddress = new Uri(baseUrl),
    Timeout = TimeSpan.FromSeconds(30),
};
http.DefaultRequestHeaders.Add("X-Api-Key", apiKey);

Console.WriteLine($"Подготовка данных на {baseUrl}…");
var payloads = new Dictionary<string, string[]>();
foreach (var alg in new[] { "ECDSA_P256", "GOST3410_2012_256", "RSA2048" })
{
    var list = new List<string>();
    for (var i = 0; i < 40; i++)
    {
        var response = await http.PostAsJsonAsync("/api/documents", new
        {
            title = "Диплом магистра", holderName = $"Нагрузочный Тест {i}", number = $"Н-{i:0000}", algorithm = alg, embedPublicKey = true,
        });
        response.EnsureSuccessStatusCode();
        list.Add((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("qrPayload").GetString()!);
    }
    payloads[alg] = [.. list];
}

var scenarios = new (string Name, Func<int, HttpRequestMessage> Build)[]
{
    ("GET /api/health (эталон)", _ => new HttpRequestMessage(HttpMethod.Get, "/api/health")),
    ("Проверка онлайн, ECDSA", i => Verify("/api/verification", payloads["ECDSA_P256"][i % 40])),
    ("Проверка онлайн, ГОСТ", i => Verify("/api/verification", payloads["GOST3410_2012_256"][i % 40])),
    ("Проверка онлайн, RSA-2048", i => Verify("/api/verification", payloads["RSA2048"][i % 40])),
    ("Проверка офлайн, ECDSA", i => Verify("/api/verification/offline", payloads["ECDSA_P256"][i % 40])),
    ("Проверка офлайн, ГОСТ", i => Verify("/api/verification/offline", payloads["GOST3410_2012_256"][i % 40])),
    ("Проверка офлайн, RSA-2048", i => Verify("/api/verification/offline", payloads["RSA2048"][i % 40])),
    ("Выдача документа, ECDSA", i => Issue("ECDSA_P256", i)),
    ("Выдача документа, ГОСТ", i => Issue("GOST3410_2012_256", i)),
    ("Выдача документа, RSA-2048", i => Issue("RSA2048", i)),
};

HttpRequestMessage Verify(string url, string payload) => new(HttpMethod.Post, url)
{
    Content = JsonContent.Create(new { qrPayload = payload }),
};

HttpRequestMessage Issue(string alg, int i) => new(HttpMethod.Post, "/api/documents")
{
    Content = JsonContent.Create(new { title = "Справка", holderName = $"Нагрузка {i}", algorithm = alg }),
};

var md = new StringBuilder();
var csv = new StringBuilder("scenario;concurrency;requests;errors;rps;p50_ms;p95_ms;p99_ms;max_ms\n");
md.AppendLine($"| Сценарий | Потоков | Запросов | Ошибок | RPS | p50, мс | p95, мс | p99, мс |");
md.AppendLine("|---|---:|---:|---:|---:|---:|---:|---:|");

foreach (var (name, build) in scenarios)
{
    foreach (var level in levels)
    {
        await Run(build, level, TimeSpan.FromSeconds(1));
        var r = await Run(build, level, TimeSpan.FromSeconds(seconds));
        var line = $"| {name} | {level} | {r.Requests} | {r.Errors} | {r.Rps:0} | {r.P50:0.0} | {r.P95:0.0} | {r.P99:0.0} |";
        md.AppendLine(line);
        csv.AppendLine(string.Join(';', name, level, r.Requests, r.Errors, r.Rps.ToString("0.0", CultureInfo.InvariantCulture),
            r.P50.ToString("0.00", CultureInfo.InvariantCulture), r.P95.ToString("0.00", CultureInfo.InvariantCulture),
            r.P99.ToString("0.00", CultureInfo.InvariantCulture), r.Max.ToString("0.00", CultureInfo.InvariantCulture)));
        Console.WriteLine(line);
    }
}

File.WriteAllText(Path.Combine(outDir, "exp4-load.md"), md.ToString());
File.WriteAllText(Path.Combine(outDir, "exp4-load.csv"), csv.ToString());
Console.WriteLine($"Сохранено в {outDir}");

async Task<(long Requests, long Errors, double Rps, double P50, double P95, double P99, double Max)> Run(
    Func<int, HttpRequestMessage> build, int concurrency, TimeSpan duration)
{
    var latencies = new List<double>[concurrency];
    var errors = new long[concurrency];
    var counter = 0;
    var stop = Stopwatch.StartNew();

    await Task.WhenAll(Enumerable.Range(0, concurrency).Select(worker => Task.Run(async () =>
    {
        var local = latencies[worker] = new List<double>(4096);
        while (stop.Elapsed < duration)
        {
            using var request = build(Interlocked.Increment(ref counter));
            var t = Stopwatch.GetTimestamp();
            try
            {
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseContentRead);
                if (!response.IsSuccessStatusCode) errors[worker]++;
            }
            catch (Exception)
            {
                errors[worker]++;
            }
            local.Add(Stopwatch.GetElapsedTime(t).TotalMilliseconds);
        }
    })));

    var all = latencies.SelectMany(l => l).Order().ToArray();
    double Pct(double p) => all.Length == 0 ? 0 : all[Math.Min(all.Length - 1, (int)(p * all.Length))];
    return (all.Length, errors.Sum(), all.Length / stop.Elapsed.TotalSeconds, Pct(0.5), Pct(0.95), Pct(0.99), all.Length == 0 ? 0 : all[^1]);
}

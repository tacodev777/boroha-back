using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using QrDocAuth.Application.DTOs;
using QrDocAuth.Application.Payload;
using QrDocAuth.Application.Services;
using QrDocAuth.Domain.Entities;
using QrDocAuth.Domain.Interfaces;
using QrDocAuth.Application.Abstractions;

namespace QrDocAuth.Benchmarks;

/// <summary>
/// Эксперимент 5: устойчивость к атакам из модели угроз (T1–T6). Для каждого алгоритма подписи
/// выполняются попытки подделки против настоящего <see cref="VerificationService"/> в трёх режимах:
/// онлайн (реестр), офлайн по ключу из кода и офлайн по ключу проверяющего. Результат: сколько попыток принято.
/// </summary>
internal static class Attacks
{
    private const int Trials = 200;
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private enum Mode { Online, OfflineEmbedded, OfflineSupplied }

    private sealed record Attempt(string Json, string? Trusted = null, string? FileHash = null);

    private sealed record Row(string Name, Mode Mode, bool ExpectAccept, string Note, Func<Rig, Random, IEnumerable<Attempt>> Make);

    private sealed class Stat
    {
        public int[] Attempts = new int[3];
        public int[] Accepted = new int[3];
        public Dictionary<string, int> Codes = new();
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class MemDocs : IDocumentRepository
    {
        public readonly Dictionary<Guid, Document> Items = new();
        public Task<Document?> GetByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(Items.GetValueOrDefault(id));
        public Task<IReadOnlyList<Document>> GetAllAsync(int skip, int take, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Document>>([]);
        public Task<int> CountAsync(CancellationToken ct = default) => Task.FromResult(Items.Count);
        public Task AddAsync(Document document, CancellationToken ct = default) { Items[document.Id] = document; return Task.CompletedTask; }
        public Task UpdateAsync(Document document, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeleteAsync(Guid id, CancellationToken ct = default) { Items.Remove(id); return Task.CompletedTask; }
    }

    private sealed class MemKeys : ISigningKeyRepository
    {
        public readonly Dictionary<Guid, SigningKey> Items = new();
        public Task<SigningKey?> GetByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(Items.GetValueOrDefault(id));
        public Task<SigningKey?> GetActiveByAlgorithmAsync(string algorithm, CancellationToken ct = default) => Task.FromResult<SigningKey?>(null);
        public Task<IReadOnlyList<SigningKey>> GetAllAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<SigningKey>>([.. Items.Values]);
        public Task<int> CountActiveAsync(CancellationToken ct = default) => Task.FromResult(Items.Values.Count(k => k.IsActive));
        public Task AddAsync(SigningKey key, CancellationToken ct = default) { Items[key.Id] = key; return Task.CompletedTask; }
        public Task UpdateAsync(SigningKey key, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class NullLogs : IVerificationLogRepository
    {
        public Task<IReadOnlyList<VerificationLog>> GetByDocumentIdAsync(Guid documentId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<VerificationLog>>([]);
        public Task<IReadOnlyList<VerificationLog>> GetRecentAsync(int take, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<VerificationLog>>([]);
        public Task<int> CountAsync(bool? isValid, CancellationToken ct = default) => Task.FromResult(0);
        public Task AddAsync(VerificationLog log, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class NullUow : IUnitOfWork
    {
        public Task<int> SaveChangesAsync(CancellationToken ct = default) => Task.FromResult(0);
    }

    private sealed class Rig
    {
        public required string Alg { get; init; }
        public required (string Pub, string Priv) Keys { get; init; }
        public required SigningKey Key { get; init; }
        public required (string Pub, string Priv) RevKeys { get; init; }
        public required SigningKey RevKey { get; init; }
        public required MemDocs Docs { get; init; }
        public required VerificationService Svc { get; init; }
        public required DateTimeOffset Now { get; init; }

        public static Rig Create(string alg)
        {
            var now = DateTimeOffset.UtcNow;
            var keys = Samples.NewKeys(alg);
            var rev = Samples.NewKeys(alg);
            var key = new SigningKey { Id = Guid.NewGuid(), Name = "Донецкий национальный университет", Algorithm = alg, PublicKey = keys.Pub, IsActive = true, CreatedAt = now };
            var revKey = new SigningKey { Id = Guid.NewGuid(), Name = "Донецкий национальный университет", Algorithm = alg, PublicKey = rev.Pub, IsActive = false, CreatedAt = now, RevokedAt = now };
            var docs = new MemDocs();
            var repo = new MemKeys();
            repo.Items[key.Id] = key;
            repo.Items[revKey.Id] = revKey;
            var svc = new VerificationService(docs, repo, new NullLogs(), Samples.Crypto, new NullUow(), new FixedTime(now));
            return new Rig { Alg = alg, Keys = keys, Key = key, RevKeys = rev, RevKey = revKey, Docs = docs, Svc = svc, Now = now };
        }

        /// <summary>Выдаёт настоящий документ: подписывает реквизиты и записывает его в реестр.</summary>
        public QrPayload Issue(bool revokedKey = false, bool expired = false, bool revokeDocument = false)
        {
            var k = revokedKey ? RevKey : Key;
            var priv = revokedKey ? RevKeys.Priv : Keys.Priv;
            var iat = expired ? Now.AddYears(-6) : Now.AddDays(-1);
            var exp = expired ? Now.AddDays(-1) : Now.AddYears(5);
            var unsigned = new QrPayload
            {
                DocumentId = Guid.NewGuid(),
                KeyId = k.Id,
                Algorithm = Alg,
                Issuer = k.Name,
                Title = "Диплом магистра",
                Number = $"М № {RandomNumberGenerator.GetInt32(100000, 999999)}",
                Holder = "Иванов Иван Иванович",
                ContentHash = Hex(32),
                IssuedAt = iat.ToUnixTimeSeconds(),
                ExpiresAt = exp.ToUnixTimeSeconds(),
                Nonce = Hex(12),
            };
            var signed = unsigned with
            {
                Signature = Samples.Crypto.Sign(Encoding.UTF8.GetBytes(unsigned.CanonicalMessage()), priv, Alg),
                PublicKey = k.PublicKey,
            };
            var doc = new Document
            {
                Id = signed.DocumentId, Title = signed.Title, Number = signed.Number, HolderName = signed.Holder,
                IssuerName = signed.Issuer, ContentHash = signed.ContentHash, Algorithm = Alg, SigningKeyId = k.Id,
                Signature = signed.Signature, QrPayload = signed.ToJson(), Nonce = signed.Nonce,
                IssuedAt = iat, ExpiresAt = exp, CreatedAt = Now,
            };
            if (revokeDocument) doc.Revoke("аннулирован организацией", Now);
            Docs.Items[doc.Id] = doc;
            return signed;
        }

        /// <summary>Подделка: реквизиты подписаны ключом нарушителя, в код вшит его открытый ключ.</summary>
        public QrPayload Forge(bool useRealKeyId)
        {
            var mine = Samples.NewKeys(Alg);
            var unsigned = new QrPayload
            {
                DocumentId = Guid.NewGuid(),
                KeyId = useRealKeyId ? Key.Id : Guid.NewGuid(),
                Algorithm = Alg,
                Issuer = Key.Name,
                Title = "Диплом магистра",
                Number = "М № 100500",
                Holder = "Петров Пётр Петрович",
                ContentHash = Hex(32),
                IssuedAt = Now.AddDays(-1).ToUnixTimeSeconds(),
                ExpiresAt = Now.AddYears(5).ToUnixTimeSeconds(),
                Nonce = Hex(12),
            };
            return unsigned with
            {
                Signature = Samples.Crypto.Sign(Encoding.UTF8.GetBytes(unsigned.CanonicalMessage()), mine.Priv, Alg),
                PublicKey = mine.Pub,
            };
        }
    }

    private static string Hex(int bytes) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();

    private static readonly string[] AllFields = ["v", "alg", "kid", "id", "iss", "t", "n", "h", "ch", "iat", "exp", "nc"];
    private static readonly string[] OtherFields = ["v", "kid", "id", "iss", "t", "n", "ch", "iat", "nc"];

    private static QrPayload Mutate(QrPayload p, string field, Random rnd) => field switch
    {
        "v" => p with { Version = 2 },
        "alg" => p with { Algorithm = SignatureAlgorithms.All.First(a => a != p.Algorithm) },
        "kid" => p with { KeyId = Guid.NewGuid() },
        "id" => p with { DocumentId = Guid.NewGuid() },
        "iss" => p with { Issuer = p.Issuer + " (филиал)" },
        "t" => p with { Title = "Диплом доктора наук" },
        "n" => p with { Number = $"М № {rnd.Next(100000, 999999)}" },
        "h" => p with { Holder = "Петров Пётр Петрович" },
        "ch" => p with { ContentHash = Hex(32) },
        "iat" => p with { IssuedAt = p.IssuedAt + 86400 },
        "exp" => p with { ExpiresAt = p.ExpiresAt + 10L * 365 * 86400 },
        "nc" => p with { Nonce = Hex(12) },
        _ => throw new ArgumentOutOfRangeException(nameof(field)),
    };

    private static QrPayload FlipSignatureBit(QrPayload p, Random rnd)
    {
        var sig = Convert.FromBase64String(p.Signature);
        var bit = rnd.Next(sig.Length * 8);
        sig[bit / 8] ^= (byte)(1 << (bit % 8));
        return p with { Signature = Convert.ToBase64String(sig) };
    }

    private static QrPayload RandomSignature(QrPayload p) =>
        p with { Signature = Convert.ToBase64String(RandomNumberGenerator.GetBytes(Convert.FromBase64String(p.Signature).Length)) };

    private static IEnumerable<Row> Rows()
    {
        foreach (var (mode, label) in new[] { (Mode.Online, "онлайн"), (Mode.OfflineEmbedded, "офлайн, ключ из кода") })
        {
            yield return new($"Продление срока (exp + 10 лет)", mode, false, "T3",
                (r, rnd) => [new(Mutate(r.Issue(), "exp", rnd).ToJson())]);
            yield return new($"Замена владельца (h)", mode, false, "T3",
                (r, rnd) => [new(Mutate(r.Issue(), "h", rnd).ToJson())]);
            yield return new($"Подмена алгоритма (alg)", mode, false, "T5",
                (r, rnd) => [new(Mutate(r.Issue(), "alg", rnd).ToJson())]);
            yield return new($"Правка остальных девяти полей", mode, false, "T3",
                (r, rnd) => OtherFields.Select(f => new Attempt(Mutate(r.Issue(), f, rnd).ToJson())));
            yield return new($"Один изменённый бит подписи", mode, false, "T1",
                (r, rnd) => [new(FlipSignatureBit(r.Issue(), rnd).ToJson())]);
            yield return new($"Случайные байты вместо подписи", mode, false, "T1",
                (r, rnd) => [new(RandomSignature(r.Issue()).ToJson())]);
        }

        yield return new("Подделка своим ключом, новый kid", Mode.Online, false, "T4", (r, _) => [new(r.Forge(false).ToJson())]);
        yield return new("Подделка своим ключом, kid настоящей подписи", Mode.Online, false, "T4", (r, _) => [new(r.Forge(true).ToJson())]);
        yield return new("Подделка своим ключом, ключ вшит в код", Mode.OfflineEmbedded, true, "T4: целостность без происхождения", (r, _) => [new(r.Forge(false).ToJson())]);
        yield return new("Подделка своим ключом", Mode.OfflineSupplied, false, "T4", (r, _) => [new(r.Forge(false).ToJson(), r.Keys.Pub)]);

        foreach (var (mode, label) in new[] { (Mode.Online, "онлайн"), (Mode.OfflineEmbedded, "офлайн, ключ из кода") })
        {
            yield return new("Точная копия подлинного кода", mode, true, "T2: ловит человек по реквизитам", (r, _) => [new(r.Issue().ToJson())]);
            yield return new("Копия кода с файлом другого документа", mode, false, "T2", (r, _) => [new(r.Issue().ToJson(), null, Hex(32))]);
            yield return new("Просроченный код", mode, false, "T6", (r, _) => [new(r.Issue(expired: true).ToJson())]);
        }
        yield return new("Код аннулированного документа", Mode.Online, false, "T6", (r, _) => [new(r.Issue(revokeDocument: true).ToJson())]);
        yield return new("Код аннулированного документа", Mode.OfflineEmbedded, true, "T6: офлайн не видит отзыв", (r, _) => [new(r.Issue(revokeDocument: true).ToJson())]);
        yield return new("Код документа отозванной подписи", Mode.Online, false, "T6", (r, _) => [new(r.Issue(revokedKey: true).ToJson())]);
        yield return new("Код документа отозванной подписи", Mode.OfflineEmbedded, true, "T6: офлайн не видит отзыв", (r, _) => [new(r.Issue(revokedKey: true).ToJson())]);

        foreach (var mode in new[] { Mode.Online, Mode.OfflineEmbedded })
            yield return new("Повреждение одного символа реквизитов", mode, false, "T3",
                (r, rnd) => [new(CorruptSigned(r.Issue().ToJson(), rnd))]);
        yield return new("Повреждение одного символа вшитого ключа", Mode.Online, true, "T4: ключ из кода игнорируется",
            (r, rnd) => [new(CorruptKey(r.Issue().ToJson(), rnd, r.Alg))]);
        yield return new("Повреждение одного символа вшитого ключа", Mode.OfflineEmbedded, false, "T4",
            (r, rnd) => [new(CorruptKey(r.Issue().ToJson(), rnd, r.Alg))]);

        foreach (var mode in new[] { Mode.Online, Mode.OfflineEmbedded })
            yield return new("Случайный и обрезанный ввод", mode, false, "T7", (r, rnd) => Garbage(r, rnd));
    }

    private const string Alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

    private static string Replace(string json, int pos, Random rnd)
    {
        char c;
        do { c = Alphabet[rnd.Next(Alphabet.Length)]; } while (c == json[pos]);
        return json[..pos] + c + json[(pos + 1)..];
    }

    /// <summary>Заменяет один символ между полями iss и sig: это только подписанные значения.</summary>
    private static string CorruptSigned(string json, Random rnd)
    {
        var from = json.IndexOf("\"iss\":\"", StringComparison.Ordinal);
        var to = json.IndexOf(",\"sig\":", StringComparison.Ordinal);
        return Replace(json, rnd.Next(from, to), rnd);
    }

    /// <summary>Заменяет один символ в значении вшитого открытого ключа так, чтобы сам ключ изменился.</summary>
    private static string CorruptKey(string json, Random rnd, string alg)
    {
        var marker = "\"pk\":\"";
        var from = json.IndexOf(marker, StringComparison.Ordinal) + marker.Length;
        var to = json.LastIndexOf('"');
        var original = json[from..to];
        while (true)
        {
            var candidate = Replace(json, rnd.Next(from, to), rnd);
            if (!SameKey(alg, original, candidate[from..to])) return candidate;
        }
    }

    /// <summary>Разные записи base64 и ASN.1 могут описывать один и тот же ключ; такие замены не считаются повреждением.</summary>
    private static bool SameKey(string alg, string a, string b)
    {
        try
        {
            var x = Convert.FromBase64String(a);
            var y = Convert.FromBase64String(b);
            if (x.AsSpan().SequenceEqual(y)) return true;
            switch (alg)
            {
                case SignatureAlgorithms.Rsa2048:
                {
                    using var ra = RSA.Create(); using var rb = RSA.Create();
                    ra.ImportSubjectPublicKeyInfo(x, out _); rb.ImportSubjectPublicKeyInfo(y, out _);
                    return ra.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(rb.ExportSubjectPublicKeyInfo());
                }
                case SignatureAlgorithms.EcdsaP256:
                {
                    using var ea = ECDsa.Create(); using var eb = ECDsa.Create();
                    ea.ImportSubjectPublicKeyInfo(x, out _); eb.ImportSubjectPublicKeyInfo(y, out _);
                    return ea.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(eb.ExportSubjectPublicKeyInfo());
                }
                default:
                    return false;
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static IEnumerable<Attempt> Garbage(Rig r, Random rnd)
    {
        var good = r.Issue().ToJson();
        yield return new(Convert.ToBase64String(RandomNumberGenerator.GetBytes(rnd.Next(1, 300))));
        yield return new(good[..rnd.Next(1, good.Length)]);
        yield return new($"{{\"v\":1,\"id\":\"{Guid.NewGuid()}\",\"kid\":\"{Guid.NewGuid()}\",\"sig\":\"{Convert.ToBase64String(RandomNumberGenerator.GetBytes(64))}\"}}");
        yield return new("{}");
    }

    public static void RunAttacks(string outDir)
    {
        var rigs = Samples.Algorithms.Select(Rig.Create).ToArray();
        var rows = Rows().ToList();
        var stats = rows.Select(_ => new Stat()).ToList();
        var exceptions = 0;
        var csv = new StringBuilder("scenario;mode;algorithm;attempts;accepted\n");

        for (var ri = 0; ri < rows.Count; ri++)
        {
            var row = rows[ri];
            for (var ai = 0; ai < rigs.Length; ai++)
            {
                var rig = rigs[ai];
                var rnd = new Random(1000 * ri + ai);
                for (var t = 0; t < Trials; t++)
                {
                    foreach (var attempt in row.Make(rig, rnd))
                    {
                        VerificationResultDto res;
                        try
                        {
                            res = row.Mode switch
                            {
                                Mode.Online => rig.Svc.VerifyOnlineAsync(attempt.Json, attempt.FileHash, "127.0.0.1").GetAwaiter().GetResult(),
                                Mode.OfflineEmbedded => rig.Svc.VerifyOffline(attempt.Json, null, attempt.FileHash),
                                _ => rig.Svc.VerifyOffline(attempt.Json, attempt.Trusted, attempt.FileHash),
                            };
                        }
                        catch (Exception ex)
                        {
                            exceptions++;
                            if (Environment.GetEnvironmentVariable("ATTACK_DEBUG") == "1")
                                Console.WriteLine($"EXC {ex.GetType().Name}: {ex.Message} :: {attempt.Json[..Math.Min(200, attempt.Json.Length)]}");
                            continue;
                        }
                        var s = stats[ri];
                        s.Attempts[ai]++;
                        if (res.IsValid) s.Accepted[ai]++;
                        s.Codes[res.Code] = s.Codes.GetValueOrDefault(res.Code) + 1;
                    }
                }
                csv.AppendLine(string.Join(';', row.Name, row.Mode, Samples.Algorithms[ai], stats[ri].Attempts[ai], stats[ri].Accepted[ai]));
            }
        }

        var md = new StringBuilder();
        md.AppendLine("## Эксперимент 5. Устойчивость к атакам\n");
        md.AppendLine($"Попыток на алгоритм: {Trials} на каждый сценарий (для строки «остальные девять полей» – {Trials * OtherFields.Length}, для мусора – {Trials * 4}). Принято = результат проверки Valid.\n");
        md.AppendLine("| Сценарий | Угроза | Режим | Попыток на алгоритм | Принято RSA | Принято ECDSA | Принято ГОСТ | Ожидание | Основной код результата |");
        md.AppendLine("|---|---|---|---:|---:|---:|---:|---|---|");
        var allMatch = true;
        for (var ri = 0; ri < rows.Count; ri++)
        {
            var row = rows[ri];
            var s = stats[ri];
            var modeName = row.Mode switch { Mode.Online => "онлайн", Mode.OfflineEmbedded => "офлайн, ключ из кода", _ => "офлайн, ключ проверяющего" };
            var top = s.Codes.OrderByDescending(c => c.Value).First().Key;
            var ok = Enumerable.Range(0, 3).All(i => row.ExpectAccept ? s.Accepted[i] == s.Attempts[i] : s.Accepted[i] == 0);
            allMatch &= ok;
            var threat = row.Note.Split(':')[0];
            md.AppendLine($"| {row.Name} | {threat} | {modeName} | {s.Attempts[0]} | {s.Accepted[0]} | {s.Accepted[1]} | {s.Accepted[2]} | {(row.ExpectAccept ? "принятие (граница модели)" : "отказ")}{(ok ? "" : " – НАРУШЕНО")} | {top} |");
        }
        md.AppendLine($"\nИсключений при обработке входа: {exceptions}. Все строки соответствуют ожиданиям модели угроз: {(allMatch ? "да" : "НЕТ")}.");

        File.WriteAllText(Path.Combine(outDir, "exp5-attacks.md"), md.ToString());
        File.WriteAllText(Path.Combine(outDir, "exp5-attacks.csv"), csv.ToString());
        Console.WriteLine(md);
    }
}

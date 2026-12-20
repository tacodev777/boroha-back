using System.Formats.Cbor;
using System.Globalization;
using System.Text;
using QrDocAuth.Application.Payload;
using QrDocAuth.Infrastructure.QrCode;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SixLabors.ImageSharp.Processing;
using ZXing.QrCode.Internal;

namespace QrDocAuth.Benchmarks;

/// <summary>
/// Эксперименты 1 и 3: размер и версия QR-кода для каждого алгоритма, сравнение JSON и CBOR,
/// устойчивость чтения при низком разрешении, размытии и физических повреждениях.
/// Результаты сохраняются в Markdown и CSV.
/// </summary>
internal static class Experiments
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private static readonly char[] Levels = ['L', 'M', 'Q', 'H'];

    public static void RunSizes(string outDir)
    {
        var qr = new QrCodeService();
        var md = new StringBuilder();
        var csv = new StringBuilder("algorithm;embed_key;format;payload_bytes;level;version;modules\n");

        md.AppendLine("## Размер полезной нагрузки и версия QR (JSON, UTF-8)\n");
        md.AppendLine("| Алгоритм | Подпись, байт | Публичный ключ, байт | Ключ в QR | Нагрузка, байт | Версия L | Версия M | Версия Q | Версия H | Модулей (M) |");
        md.AppendLine("|---|---:|---:|:---:|---:|---:|---:|---:|---:|---:|");

        foreach (var alg in Samples.Algorithms)
        {
            var keys = Samples.NewKeys(alg);
            foreach (var embed in new[] { false, true })
            {
                var p = Samples.Build(alg, keys, embed);
                var json = p.ToJson();
                var infos = Levels.Select(l => qr.Analyze(json, l)).ToArray();
                foreach (var info in infos)
                    csv.AppendLine(string.Join(';', alg, embed, "json", info.PayloadBytes, info.ErrorCorrection, info.Version, info.Modules));

                md.AppendLine($"| {Samples.Label(alg)} | {Convert.FromBase64String(p.Signature).Length} | {Convert.FromBase64String(keys.Pub).Length} | {(embed ? "да" : "нет")} | {infos[0].PayloadBytes} | {infos[0].Version} | {infos[1].Version} | {infos[2].Version} | {infos[3].Version} | {infos[1].Modules}² |");
            }
        }

        md.AppendLine("\n## JSON против CBOR (уровень коррекции M)\n");
        md.AppendLine("CBOR-вариант хранит GUID, хеш, nonce, подпись и ключ как двоичные строки, поля кодируются целыми номерами; в QR он пишется в байтовом режиме.\n");
        md.AppendLine("| Алгоритм | Ключ в QR | JSON, байт | CBOR, байт | Экономия | Версия JSON | Версия CBOR |");
        md.AppendLine("|---|:---:|---:|---:|---:|---:|---:|");

        foreach (var alg in Samples.Algorithms)
        {
            var keys = Samples.NewKeys(alg);
            foreach (var embed in new[] { false, true })
            {
                var p = Samples.Build(alg, keys, embed);
                var json = p.ToJson();
                var cbor = ToCbor(p);
                var jsonInfo = qr.Analyze(json, 'M');
                var cborVersion = BinaryVersion(cbor, 'M');
                csv.AppendLine(string.Join(';', alg, embed, "cbor", cbor.Length, 'M', cborVersion, 17 + 4 * cborVersion));
                var saving = 100.0 * (jsonInfo.PayloadBytes - cbor.Length) / jsonInfo.PayloadBytes;
                md.AppendLine($"| {Samples.Label(alg)} | {(embed ? "да" : "нет")} | {jsonInfo.PayloadBytes} | {cbor.Length} | {saving.ToString("0", Inv)} % | {jsonInfo.Version} | {cborVersion} |");
            }
        }

        File.WriteAllText(Path.Combine(outDir, "exp1-sizes.md"), md.ToString());
        File.WriteAllText(Path.Combine(outDir, "exp1-sizes.csv"), csv.ToString());
        Console.WriteLine(md);
    }

    private static byte[] ToCbor(QrPayload p)
    {
        var w = new CborWriter(CborConformanceMode.Lax);
        w.WriteStartMap(null);
        w.WriteInt32(1); w.WriteInt32(p.Version);
        w.WriteInt32(2); w.WriteByteString(p.DocumentId.ToByteArray());
        w.WriteInt32(3); w.WriteInt32(Array.IndexOf(Samples.Algorithms, p.Algorithm));
        w.WriteInt32(4); w.WriteByteString(p.KeyId.ToByteArray());
        w.WriteInt32(5); w.WriteTextString(p.Issuer);
        w.WriteInt32(6); w.WriteTextString(p.Title);
        if (p.Number is not null) { w.WriteInt32(7); w.WriteTextString(p.Number); }
        w.WriteInt32(8); w.WriteTextString(p.Holder);
        w.WriteInt32(9); w.WriteByteString(Convert.FromHexString(p.ContentHash));
        w.WriteInt32(10); w.WriteInt64(p.IssuedAt);
        w.WriteInt32(11); w.WriteInt64(p.ExpiresAt);
        w.WriteInt32(12); w.WriteByteString(Convert.FromHexString(p.Nonce));
        w.WriteInt32(13); w.WriteByteString(Convert.FromBase64String(p.Signature));
        if (p.PublicKey is not null) { w.WriteInt32(14); w.WriteByteString(Convert.FromBase64String(p.PublicKey)); }
        w.WriteEndMap();
        return w.Encode();
    }

    private static int BinaryVersion(byte[] data, char level)
    {
        var text = Encoding.Latin1.GetString(data);
        var ec = level switch { 'L' => ErrorCorrectionLevel.L, 'M' => ErrorCorrectionLevel.M, 'Q' => ErrorCorrectionLevel.Q, _ => ErrorCorrectionLevel.H };
        var hints = new Dictionary<ZXing.EncodeHintType, object> { [ZXing.EncodeHintType.CHARACTER_SET] = "ISO-8859-1" };
        return ZXing.QrCode.Internal.Encoder.encode(text, ec, hints).Version.VersionNumber;
    }

    private sealed record Case(string Name, string Algorithm, bool Embed);

    private static readonly Case[] Cases =
    [
        new("ECDSA, ключ в реестре", SignatureAlgorithms.EcdsaP256, false),
        new("ГОСТ, ключ в реестре", SignatureAlgorithms.Gost2012_256, false),
        new("RSA-2048, ключ в реестре", SignatureAlgorithms.Rsa2048, false),
        new("ECDSA, ключ внутри", SignatureAlgorithms.EcdsaP256, true),
        new("RSA-2048, ключ внутри", SignatureAlgorithms.Rsa2048, true),
    ];

    public static void RunReliability(string outDir, int trials = 40)
    {
        var qr = new QrCodeService();
        var rnd = new Random(2026);
        var keys = Samples.Algorithms.ToDictionary(a => a, Samples.NewKeys);
        var md = new StringBuilder();
        var csv = new StringBuilder("test;case;level;parameter;success;trials\n");

        string[] ResolutionRow(Case c)
        {
            var cells = new List<string>();
            foreach (var px in new[] { 2.0, 3.0, 4.0, 6.0, 8.0 })
            {
                var (ok, counted) = Rate(qr, trials, i => Samples.Build(c.Algorithm, keys[c.Algorithm], c.Embed, i).ToJson(), 'M',
                    json => img => ResizeToPxPerModule(img, qr.Analyze(json, 'M').Modules + 8, px));
                csv.AppendLine($"resolution;{c.Name};M;{px.ToString(Inv)};{ok};{counted}");
                cells.Add(Percent(ok, counted));
            }
            return [.. cells];
        }

        md.AppendLine($"## Разрешение: доля успешных чтений при N пикселей на модуль (уровень M, {trials} кодов на ячейку, учитываются коды, читаемые без искажений)\n");
        md.AppendLine("| Вариант | Версия | 2 | 3 | 4 | 6 | 8 |");
        md.AppendLine("|---|---:|---:|---:|---:|---:|---:|");
        foreach (var c in Cases)
        {
            var version = qr.Analyze(Samples.Build(c.Algorithm, keys[c.Algorithm], c.Embed).ToJson(), 'M').Version;
            md.AppendLine($"| {c.Name} | {version} | {string.Join(" | ", ResolutionRow(c))} |");
        }

        md.AppendLine($"\n## Физические повреждения: закрашенная доля площади, % ({trials} кодов на ячейку, 8 пикселей на модуль)\n");
        md.AppendLine("Повреждения имитируют пятна и царапины: случайные квадраты 3×3 модуля заливаются чёрным или белым цветом.\n");
        var damages = new[] { 0.0, 2, 5, 8, 12, 16 };
        md.AppendLine("| Вариант | Уровень | " + string.Join(" | ", damages.Select(d => d.ToString("0", Inv) + " %")) + " |");
        md.AppendLine("|---|:---:|" + string.Join("", damages.Select(_ => "---:|")));
        foreach (var c in new[] { Cases[0], Cases[2], Cases[3] })
        {
            foreach (var level in Levels)
            {
                var cells = new List<string>();
                foreach (var d in damages)
                {
                    var (ok, counted) = Rate(qr, trials, i => Samples.Build(c.Algorithm, keys[c.Algorithm], c.Embed, i).ToJson(), level,
                        json => { var modules = qr.Analyze(json, level).Modules; return img => Damage(img, modules + 8, d / 100.0, new Random(rnd.Next())); });
                    csv.AppendLine($"damage;{c.Name};{level};{d.ToString(Inv)};{ok};{counted}");
                    cells.Add(Percent(ok, counted));
                }
                md.AppendLine($"| {c.Name} | {level} | {string.Join(" | ", cells)} |");
            }
        }

        md.AppendLine($"\n## Размытие: гауссово σ в пикселях ({trials} кодов на ячейку, 6 пикселей на модуль, уровень M)\n");
        var sigmas = new[] { 0.0, 1.0, 1.5, 2.0, 3.0 };
        md.AppendLine("| Вариант | " + string.Join(" | ", sigmas.Select(x => "σ=" + x.ToString("0.0", Inv))) + " |");
        md.AppendLine("|---|" + string.Join("", sigmas.Select(_ => "---:|")));
        foreach (var c in new[] { Cases[0], Cases[2], Cases[3] })
        {
            var cells = new List<string>();
            foreach (var sigma in sigmas)
            {
                var (ok, counted) = Rate(qr, trials, i => Samples.Build(c.Algorithm, keys[c.Algorithm], c.Embed, i).ToJson(), 'M',
                    json => img =>
                    {
                        ResizeToPxPerModule(img, qr.Analyze(json, 'M').Modules + 8, 6);
                        if (sigma > 0) img.Mutate(x => x.GaussianBlur((float)sigma));
                    });
                csv.AppendLine($"blur;{c.Name};M;{sigma.ToString(Inv)};{ok};{counted}");
                cells.Add(Percent(ok, counted));
            }
            md.AppendLine($"| {c.Name} | {string.Join(" | ", cells)} |");
        }

        File.WriteAllText(Path.Combine(outDir, "exp3-reliability.md"), md.ToString());
        File.WriteAllText(Path.Combine(outDir, "exp3-reliability.csv"), csv.ToString());
        Console.WriteLine(md);
    }

    /// <summary>
    /// Доля успешных чтений среди кодов, которые читаются без искажений: так из результата исключается слабость
    /// самого детектора ZXing на идеальных синтетических картинках, и остаётся влияние искажения.
    /// </summary>
    private static (int Ok, int Counted) Rate(
        QrCodeService qr, int trials, Func<int, string> makeJson, char level, Func<string, Action<Image<L8>>> degrade)
    {
        int ok = 0, counted = 0;
        for (var i = 0; counted < trials && i < trials * 4; i++)
        {
            var json = makeJson(i);
            if (!TryDecode(qr, json, level, _ => { }, json)) continue;
            counted++;
            ok += TryDecode(qr, json, level, degrade(json), json) ? 1 : 0;
        }
        return (ok, counted);
    }

    private static string Percent(int ok, int total) => (100.0 * ok / total).ToString("0", Inv) + " %";

    private static bool TryDecode(QrCodeService qr, string json, char level, Action<Image<L8>> degrade, string expected)
    {
        using var img = Image.Load<L8>(Convert.FromBase64String(qr.GenerateQrBase64(json, level)));
        degrade(img);
        using var ms = new MemoryStream();
        img.SaveAsPng(ms);
        try { return qr.Decode(Convert.ToBase64String(ms.ToArray()), allowPure: false) == expected; }
        catch (Exception) { return false; }
    }

    /// <summary>Уменьшает изображение до заданного числа пикселей на модуль (имитация камеры с малым разрешением).</summary>
    private static void ResizeToPxPerModule(Image<L8> img, int totalModules, double px)
    {
        var side = Math.Max(totalModules, (int)Math.Round(totalModules * px));
        img.Mutate(x => x.Resize(side, side, KnownResamplers.Bicubic));
    }

    private static void Damage(Image<L8> img, int totalModules, double fraction, Random rnd)
    {
        if (fraction <= 0) return;
        var module = img.Width / (double)totalModules;
        var block = (int)Math.Round(module * 3);
        var area = (double)img.Width * img.Height;
        var painted = 0.0;
        var margin = (int)(module * 4);
        var span = img.Width - 2 * margin - block;
        while (painted < fraction * area * (1 - 8.0 / totalModules) * 0.85)
        {
            var x = margin + rnd.Next(span);
            var y = margin + rnd.Next(span);
            FillSquare(img, x, y, block, new L8((byte)(rnd.Next(2) == 0 ? 0 : 255)));
            painted += (double)block * block;
        }
    }

    private static void FillSquare(Image<L8> img, int x, int y, int size, L8 value)
    {
        img.ProcessPixelRows(rows =>
        {
            for (var dy = 0; dy < size && y + dy < img.Height; dy++)
                rows.GetRowSpan(y + dy).Slice(x, Math.Min(size, img.Width - x)).Fill(value);
        });
    }
}

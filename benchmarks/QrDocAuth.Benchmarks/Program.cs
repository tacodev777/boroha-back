using BenchmarkDotNet.Running;
using QrDocAuth.Benchmarks;

var mode = args.FirstOrDefault() ?? "help";
var outDir = args.Skip(1).FirstOrDefault() ?? Path.Combine(AppContext.BaseDirectory, "results");
Directory.CreateDirectory(outDir);

switch (mode)
{
    case "sizes":
        Experiments.RunSizes(outDir);
        break;
    case "reliability":
        Experiments.RunReliability(outDir);
        break;
    case "attacks":
        Attacks.RunAttacks(outDir);
        break;
    case "bench":
        BenchmarkRunner.Run<CryptoBenchmarks>(
            BenchmarkDotNet.Configs.ManualConfig.Create(BenchmarkDotNet.Configs.DefaultConfig.Instance)
                .WithArtifactsPath(Path.Combine(outDir, "benchmarkdotnet")));
        break;
    case "bench-prepared":
        BenchmarkRunner.Run<PreparedCryptoBenchmarks>(
            BenchmarkDotNet.Configs.ManualConfig.Create(BenchmarkDotNet.Configs.DefaultConfig.Instance)
                .WithArtifactsPath(Path.Combine(outDir, "benchmarkdotnet-prepared")));
        break;
    default:
        Console.WriteLine("Режимы: sizes | reliability | bench | bench-prepared. Вторым аргументом можно указать папку для результатов.");
        break;
}

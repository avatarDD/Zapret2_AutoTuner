using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZapretAutoTuner.Tools;

/// <summary><c>geneva version --json</c>.</summary>
public sealed record GenevaVersion(string Version, int Proto, string Os, string Arch, IReadOnlyList<string> Features);

/// <summary>A strategy of Geneva's library (<c>geneva library --json</c>) with its success rate against a country's censor.
/// <c>Ext</c>: geneva_c 2.0's x-actions, which the library only lists with <c>--ext</c>.</summary>
public sealed record GenevaLibraryEntry(string Strategy, int Rate, string Country, string Test, bool ServerSide, bool Ext, string Description);

/// <summary><c>geneva check --json</c> of one strategy: the canonical form, or why it does not parse.</summary>
public sealed record GenevaCheck(bool Ok, string? Strategy, int Actions, string? Error);

/// <summary>
/// geneva_c shipped with the application (<c>&lt;app&gt;/geneva</c>): <c>geneva.exe</c> with WinDivert from its official
/// release on Windows, the static <c>geneva</c> on Linux (skill <c>geneva</c>, <c>tools/bundle/geneva.lock.json</c>). What
/// needs no rights (version, library, check) runs from the UI; everything that touches traffic runs in the Agent.
/// </summary>
public sealed class GenevaBundle
{
    public GenevaBundle(string root)
    {
        Root = root;
    }

    public string Root { get; }

    public static string FileName => OperatingSystem.IsWindows() ? "geneva.exe" : "geneva";

    /// <summary>The <c>features</c> name of geneva_c 1.2: <c>--probe external</c> with several workers.</summary>
    public const string ExternalWorkersFeature = "external_workers";

    /// <summary><c>evolve --ext</c> makes x-actions and mutates their parameters (geneva_c after 2.0.0).</summary>
    public const string XGenFeature = "ext_xgen";

    public string EnginePath => Path.Combine(Root, FileName);

    public string ManifestPath => Path.Combine(Root, "bundle.json");

    public bool Exists => File.Exists(EnginePath);

    /// <summary>The bundle next to the executable, or <c>ZT_GENEVA_DIR</c> when set.</summary>
    public static GenevaBundle Locate()
    {
        var env = Environment.GetEnvironmentVariable("ZT_GENEVA_DIR");
        if (!string.IsNullOrEmpty(env))
            return new GenevaBundle(env);
        return new GenevaBundle(Path.Combine(AppContext.BaseDirectory, "geneva"));
    }

    public BundleManifest? ReadManifest()
    {
        if (!File.Exists(ManifestPath))
            return null;
        return JsonSerializer.Deserialize(File.ReadAllText(ManifestPath), ToolsJsonContext.Default.BundleManifest);
    }

    /// <summary>The binary exists and every file still has the hash of the release it was taken from.</summary>
    public BundleCheck Verify()
    {
        var problems = new List<string>();
        if (!File.Exists(EnginePath))
            problems.Add($"не найден {FileName} в {Root} / geneva is missing");
        var manifest = ReadManifest();
        if (manifest is null)
        {
            problems.Add("нет bundle.json: geneva собрана не скриптом tools/bundle / no bundle.json");
            return new BundleCheck(false, problems);
        }
        if (!manifest.Files.ContainsKey(FileName))
            problems.Add($"bundle.json не содержит {FileName} / does not list the binary");
        foreach (var (rel, hash) in manifest.Files)
        {
            var path = Path.Combine(Root, rel.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(path))
            {
                problems.Add($"файл {rel} пропал (антивирус мог удалить его) / {rel} is missing");
                continue;
            }
            if (!string.Equals(Zapret2Bundle.Sha256File(path), hash, StringComparison.OrdinalIgnoreCase))
                problems.Add($"файл {rel} изменён: хэш не совпадает с релизом / {rel} was changed");
        }
        return new BundleCheck(problems.Count == 0, problems);
    }

    public async Task<GenevaVersion> GetVersionAsync(CancellationToken ct = default)
    {
        var (code, stdout, _) = await RunAsync(["version", "--json"], null, ct).ConfigureAwait(false);
        if (code != 0)
            throw new InvalidOperationException($"geneva version: код {code}");
        return ParseVersion(stdout);
    }

    public static GenevaVersion ParseVersion(string json)
    {
        var o = JsonNode.Parse(json.Trim()) as JsonObject ?? throw new FormatException("geneva version: not an object");
        return new GenevaVersion(
            ((string?)o["version"] ?? "").TrimStart('v'),
            (int?)o["proto"] ?? 0,
            (string?)o["os"] ?? "",
            (string?)o["arch"] ?? "",
            [.. (o["features"] as JsonArray ?? []).Select(f => (string?)f ?? "").Where(f => f.Length > 0)]);
    }

    /// <summary>Geneva's library: needs no rights and no network. geneva_c 2.0.2 hides the x-actions without
    /// <c>--ext</c>, so it is asked first; a build without them (EXT=0) refuses the flag outright and is asked again
    /// without it (zapret-gui does the same).</summary>
    public async Task<IReadOnlyList<GenevaLibraryEntry>> LibraryAsync(CancellationToken ct = default)
    {
        var (code, stdout, stderr) = await RunAsync(["library", "--ext", "--json"], null, ct).ConfigureAwait(false);
        if (code != 0 && stderr.Contains("no --ext", StringComparison.Ordinal))
            (code, stdout, stderr) = await RunAsync(["library", "--json"], null, ct).ConfigureAwait(false);
        if (code != 0)
            throw new InvalidOperationException($"geneva library: {stderr.Trim()}");
        return ParseLibrary(stdout);
    }

    public static IReadOnlyList<GenevaLibraryEntry> ParseLibrary(string json)
    {
        var a = JsonNode.Parse(json.Trim()) as JsonArray ?? throw new FormatException("geneva library: not an array");
        return [.. a.OfType<JsonObject>().Select(o => new GenevaLibraryEntry(
            (string?)o["strategy"] ?? "", (int?)o["rate"] ?? 0, (string?)o["country"] ?? "", (string?)o["test"] ?? "",
            (bool?)o["server_side"] ?? false, (bool?)o["ext"] ?? false, (string?)o["description"] ?? ""))
            .Where(e => e.Strategy.Length > 0)];
    }

    /// <summary>
    /// zapret2's blockcheck2 grid as geneva strategies (geneva_c 2.0, <c>blockcheck --ext --print-grid</c>, no probes,
    /// no rights): <paramref name="max"/> lines spread evenly over the whole grid of the test (<c>tls12</c>, <c>tls13</c>,
    /// <c>http</c> or <c>http3</c>) with its autottl sweeps; the fixed-TTL sweeps (1 to 12 of each fake) are left out:
    /// autottl finds the TTL for the path itself, and they would more than double the grid. <paramref name="round"/> shifts the sample, so successive rounds walk the whole grid.
    /// The "Авто" mode's wider round tries them on a blocked service before its bigger search.
    /// </summary>
    public async Task<IReadOnlyList<string>> GridAsync(string test, int max, CancellationToken ct = default, int round = 0)
    {
        var (code, stdout, stderr) = await RunAsync(["blockcheck", "--ext", "--print-grid", "--test", test, "--level", "quick",
            "--max-ttl", "0", "--quiet"], null, ct).ConfigureAwait(false);
        if (code != 0)
            throw new InvalidOperationException($"geneva blockcheck --print-grid: {stderr.Trim()}");
        return ParseGrid(stdout, max, round);
    }

    /// <summary>
    /// The geneva column of <c>--print-grid</c> (<c>nfqws2 line TAB geneva strategy</c>), at most <paramref name="max"/>
    /// spread evenly; <paramref name="round"/> N starts each stride N lines later (wrapping), so the rounds together
    /// cover every line.
    /// </summary>
    public static IReadOnlyList<string> ParseGrid(string output, int max, int round = 0)
    {
        var all = output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Split('\t'))
            .Where(p => p.Length == 2 && p[1].Contains("\\/", StringComparison.Ordinal))
            .Select(p => p[1].Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (max <= 0 || all.Count <= max)
            return all;
        // always max lines; the shift runs over a whole step, so the rounds together reach every line
        double step = (double)all.Count / max;
        int span = (int)Math.Ceiling(step);
        int shift = ((round % span) + span) % span;
        return [.. Enumerable.Range(0, max).Select(i => all[((int)(i * step) + shift) % all.Count]).Distinct(StringComparer.Ordinal)];
    }

    /// <summary>
    /// Parses strategies with geneva itself: the canonical form, or why one does not parse. <paramref name="ext"/>: the
    /// binary has geneva_c 2.0's x-actions (<c>ext_xact</c>); null asks it (<c>version --json</c>) when a strategy needs them.
    /// </summary>
    public async Task<IReadOnlyList<GenevaCheck>> CheckAsync(IReadOnlyList<string> strategies, CancellationToken ct = default, bool? ext = null)
    {
        if (strategies.Count == 0)
            return [];
        if (ext is null && strategies.Any(NeedsExt))
        {
            try
            {
                ext = (await GetVersionAsync(ct).ConfigureAwait(false)).Features.Contains("ext_xact");
            }
            catch (Exception e) when (e is InvalidOperationException or FormatException or System.Text.Json.JsonException or IOException)
            {
                ext = false;
            }
        }
        // Geneva's own strategies are checked as before; the ones with geneva_c 2.0's extensions (x-actions, L7 and
        // FLOW triggers) need --ext, and without it (or with an older geneva) they do not parse
        var plain = strategies.Select((x, i) => (x, i)).Where(t => !NeedsExt(t.x)).ToList();
        var extended = strategies.Select((x, i) => (x, i)).Where(t => NeedsExt(t.x)).ToList();
        var result = new GenevaCheck?[strategies.Count];
        async Task Run(List<(string Text, int Index)> part, bool withExt)
        {
            if (part.Count == 0)
                return;
            if (withExt && ext != true)
            {
                foreach (var (_, i) in part)
                    result[i] = new GenevaCheck(false, null, 0, "x-действия требуют geneva_c 2.0 / x-actions need geneva_c 2.0");
                return;
            }
            // strategies on stdin, not argv: one may start with '-'
            List<string> args = withExt ? ["check", "--ext", "--json", "-f", "-"] : ["check", "--json", "-f", "-"];
            var (_, stdout, _) = await RunAsync(args, string.Join("\n", part.Select(p => p.Text)) + "\n", ct).ConfigureAwait(false);
            var parsed = ParseCheck(stdout);
            for (int k = 0; k < part.Count; k++)
                result[part[k].Index] = k < parsed.Count ? parsed[k] : new GenevaCheck(false, null, 0, "?");
        }
        await Run(plain, false).ConfigureAwait(false);
        await Run(extended, true).ConfigureAwait(false);
        return [.. result.Select(r => r ?? new GenevaCheck(false, null, 0, "?"))];
    }

    private static bool NeedsExt(string s) => ZapretAutoTuner.Core.Geneva.GenevaStrategyText.NeedsExt(s);

    public static IReadOnlyList<GenevaCheck> ParseCheck(string output)
    {
        var list = new List<GenevaCheck>();
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (line[0] != '{')
                continue;
            try
            {
                if (JsonNode.Parse(line) is not JsonObject o)
                    continue;
                bool ok = (bool?)o["ok"] ?? false;
                list.Add(new GenevaCheck(ok, ok ? (string?)o["strategy"] : null, (int?)o["actions"] ?? 0, ok ? null : (string?)o["error"] ?? "?"));
            }
            catch (JsonException)
            {
            }
        }
        return list;
    }

    private async Task<(int Code, string Stdout, string Stderr)> RunAsync(IReadOnlyList<string> args, string? stdin, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(EnginePath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin is not null,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Root,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("не удалось запустить geneva / could not start geneva");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            var stdout = p.StandardOutput.ReadToEndAsync(cts.Token);
            var stderr = p.StandardError.ReadToEndAsync(cts.Token);
            if (stdin is not null)
            {
                await p.StandardInput.WriteAsync(stdin.AsMemory(), cts.Token).ConfigureAwait(false);
                p.StandardInput.Close();
            }
            await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            return (p.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            try
            {
                p.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }
            throw;
        }
    }
}

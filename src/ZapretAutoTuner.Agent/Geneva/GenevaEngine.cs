using System.Globalization;
using System.Text.Json.Nodes;
using ZapretAutoTuner.Core.Geneva.Auto;

namespace ZapretAutoTuner.Agent.Geneva;

/// <summary>
/// The one-process engine of the "Авто" mode (geneva_c 2.0.2): every working strategy is a profile of one
/// <c>geneva run --ext-profile</c> instead of a process of its own (zapret-gui's <c>auto_engine_apply</c>,
/// skill <c>geneva</c> §9). Pure decisions and counters: the manager writes the files and launches the process.
/// </summary>
internal static class GenevaEngine
{
    /// <summary>The profiles.ini and the per-profile files live in this directory of the state dir.</summary>
    public const string DirName = "auto-engine";

    /// <summary>geneva's own hard limit on profiles (XPROF_MAX 255) minus a margin, zapret-gui's value.</summary>
    public const int MaxProfiles = AutoRules.MaxProfiles;

    /// <summary>What the running engine does with the new set of profiles.</summary>
    public enum ApplyAction
    {
        /// <summary>Nothing runs: start the process.</summary>
        Start,

        /// <summary>The profile set, their ports or the Windows filter changed (or the strategies changed and
        /// geneva_c cannot reload them): stop and start again, the flows break for a moment.</summary>
        Restart,

        /// <summary>The same profiles carry other strategies and geneva_c can take them without breaking the
        /// flows (feature <c>ext_profile_runtime</c>): <c>ctl reload</c> re-reads the strategy files.</summary>
        Reload,

        /// <summary>Nothing but the ipset files changed: <c>ctl reload_lists</c>, best effort.</summary>
        ReloadLists,
    }

    /// <summary>
    /// The signature of the running engine: the workers and the profile names in their order. The names carry a
    /// slug of their strategy, so a new candidate usually means a new name, a new signature and a restart — the
    /// parity with zapret-gui, whose <c>ctl reload</c> also only accepts the very same names.
    /// </summary>
    public static string Signature(int workers, IReadOnlyList<AutoProfile> profiles) =>
        $"workers {workers}\n" + string.Join("\n", profiles.Select(p => p.Name));

    /// <summary>
    /// Decides what to do with the running engine (zapret-gui's <c>auto_engine_apply</c>): the profile set and
    /// their port filters repeat the firewall's rules, so a change in either restarts; a changed strategy
    /// reloads only when geneva_c can do it on the fly. <paramref name="filterSame"/> is the Windows capture
    /// filter (a hot <c>set_filter</c> counts as same; Linux has no filter of its own).
    /// </summary>
    public static ApplyAction Decide(bool alive, bool sameSet, bool portsSame, bool filterSame, bool strategiesChanged, bool runtime)
    {
        if (!alive)
            return ApplyAction.Start;
        if (!sameSet || !portsSame || !filterSame)
            return ApplyAction.Restart;
        if (strategiesChanged)
            return runtime ? ApplyAction.Reload : ApplyAction.Restart;
        return ApplyAction.ReloadLists;
    }

    /// <summary>
    /// The ladder the manager walks before any launch: a restart stops the engine and settles into a start —
    /// the engine's everyday path, a replaced strategy usually renames its profile — and a reload the engine
    /// refused (an arm changed, a list went missing) degrades to a clean start as well. What survives is what
    /// geneva can take on the fly: a reload, a reload_lists, or a start.
    /// </summary>
    public static async Task<ApplyAction> SettleAsync(ApplyAction action, Func<Task> stop, Func<Task<bool>> reload)
    {
        if (action == ApplyAction.Reload && !await reload())
        {
            await stop();
            return ApplyAction.Start;
        }
        if (action == ApplyAction.Restart)
        {
            await stop();
            return ApplyAction.Start;
        }
        return action;
    }

    /// <summary>
    /// The engine's argv. No <c>-s</c>/<c>-f</c>: a strategy of the command's own would become profile 1 and catch
    /// the packets before the file's profiles do, so the engine runs with geneva's no-op. No <c>--mark</c> either:
    /// its default is <c>0x20000000</c>, the mark the firewall rules skip. <c>--ext-workers</c> is Linux-only
    /// (geneva_c's feature <c>ext_workers</c>); a Windows engine is one thread and one queue.
    /// </summary>
    public static List<string> Argv(string profiles, int workers, int controlPort, bool windows, bool workersFeature)
    {
        List<string> argv = ["run", "--ext", "--ext-profile", profiles];
        if (workersFeature)
        {
            argv.Add("--ext-workers");
            argv.Add(workers.ToString(CultureInfo.InvariantCulture));
        }
        if (!windows)
            argv.AddRange(["-q", AutoRules.EngineQueueBase.ToString(CultureInfo.InvariantCulture), "--firewall", "none"]);
        argv.AddRange(["-p", "1-65535", "--proto", "tcp,udp", "-c", $"tcp:{controlPort}", "-e", "-", "--stats-interval", "5", "--quiet"]);
        return argv;
    }

    /// <summary>
    /// The ini and every profile's own files, rewritten on EVERY apply before any ctl command (zapret-gui writes
    /// them in every branch too): a reload re-reads the strategies from the disk, a reload_lists re-reads the
    /// ipsets, a start finds them in place. Skipping a write would leave the running engine matching the old
    /// addresses while the firewall already queues the new ones. <paramref name="dir"/> must already exist.
    /// </summary>
    public static async Task WriteProfilesAsync(string dir, IReadOnlyList<AutoProfile> profiles, CancellationToken ct)
    {
        for (int i = 0; i < profiles.Count; i++)
        {
            var p = profiles[i];
            if (p.Addresses.Count > 0)
                await WriteAtomicAsync(Path.Combine(dir, $"ips-{i}.txt"), $"# {p.Name}\n" + string.Join("\n", p.Addresses.Select(a => a.ToString())) + "\n", ct);
            await WriteAtomicAsync(Path.Combine(dir, $"strategy-{i}.txt"), p.Strategy + "\n", ct);
        }
        await WriteAtomicAsync(Path.Combine(dir, "profiles.ini"), AutoPlan.ProfileIni(profiles, dir), ct);
    }

    private static async Task WriteAtomicAsync(string path, string text, CancellationToken ct)
    {
        var tmp = path + ".tmp";
        await File.WriteAllTextAsync(tmp, text, ct);
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>
    /// The packets a profile's trees have fired on: geneva's <c>stats</c> counts the trees of the whole process,
    /// so a profile gets every fired tree whose text its strategy holds (zapret-gui's <c>_profile_triggered</c>;
    /// one tree can live in two strategies and then counts for both).
    /// </summary>
    public static long TriggeredOf(string strategy, IReadOnlyList<(string Tree, long Fired)> trees)
    {
        long sum = 0;
        foreach (var (tree, fired) in trees)
            if (tree.Length > 0 && strategy.Contains(tree, StringComparison.Ordinal))
                sum += fired;
        return sum;
    }

    /// <summary>
    /// Strategies whose port-only lane the profile cap cut away (AutoPlan.Profiles drops the port-only profiles
    /// first): the address profile survives, so the strategy runs, but no profile watches the local ports of
    /// its peer services any more — worth saying out loud instead of leaving the peers looking covered.
    /// </summary>
    internal static HashSet<string> CutLanes(IReadOnlyDictionary<string, List<AutoTarget>> wanted, IReadOnlyList<AutoProfile> profiles)
    {
        var cut = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (strategy, targets) in wanted)
        {
            int lane = targets.Count(t => t.ByLocalPort);
            if (lane == 0)
                continue;
            int kept = profiles.Where(p => p.Strategy == strategy).Sum(p => p.Targets.Count(t => t.ByLocalPort));
            if (kept < lane)
                cut.Add(strategy);
        }
        return cut;
    }

    /// <summary>One profile's growth since the previous slice, and its live flows right now.</summary>
    public sealed record FlowStat(long Out, long In, int Flows);

    /// <summary>
    /// The engine's per-profile packets (zapret-gui's <c>_flow_deltas</c>): <c>stats</c> counts the whole process
    /// and <c>ext_flows</c> lists every live flow with its profile, so the book keeps each flow's last counters
    /// and adds up the growth. A profile's numbers then grow when its old flow died and a new one took over.
    /// A vanished flow is forgotten only when the slice was not truncated (a truncated one may just not have
    /// fit the answer), and the book never grows without end.
    /// </summary>
    internal sealed class Flows
    {
        private const int SeenLimit = 8192;

        private readonly Dictionary<(string Profile, string Proto, string Client, int Cport, string Server, int Sport), (long Out, long In)> _seen = [];

        public void Reset() => _seen.Clear();

        /// <summary>Feeds one <c>ext_flows</c> answer; returns each profile's growth since the last call and its live flows.</summary>
        public IReadOnlyDictionary<string, FlowStat> Feed(JsonObject answer)
        {
            var grown = new Dictionary<string, (long Out, long In)>(StringComparer.Ordinal);
            var liveByProfile = new Dictionary<string, int>(StringComparer.Ordinal);
            var truncated = answer["truncated"]?.GetValue<bool>() ?? false;
            var live = new HashSet<(string Profile, string Proto, string Client, int Cport, string Server, int Sport)>();
            if (answer["flows"] is JsonArray flows)
            {
                foreach (var f in flows.OfType<JsonObject>())
                {
                    var key = (Profile: f["profile"]?.GetValue<string>() ?? "",
                        Proto: f["proto"]?.GetValue<string>() ?? "",
                        Client: f["client"]?.GetValue<string>() ?? "",
                        Cport: (int?)f["cport"] ?? 0,
                        Server: f["server"]?.GetValue<string>() ?? "",
                        Sport: (int?)f["sport"] ?? 0);
                    live.Add(key);
                    liveByProfile[key.Profile] = liveByProfile.TryGetValue(key.Profile, out var n) ? n + 1 : 1;
                    var now = (Out: (long?)f["out"]?["n"] ?? 0, In: (long?)f["in"]?["n"] ?? 0);
                    var prev = _seen.TryGetValue(key, out var s) ? s : (0, 0);
                    var grow = (Math.Max(0, now.Out - prev.Out), Math.Max(0, now.In - prev.In));
                    _seen[key] = now;
                    var total = grown.TryGetValue(key.Profile, out var g) ? g : (0, 0);
                    grown[key.Profile] = (total.Item1 + grow.Item1, total.Item2 + grow.Item2);
                }
            }
            if (!truncated)
            {
                foreach (var k in _seen.Keys.ToList())
                    if (!live.Contains(k))
                        _seen.Remove(k);
            }
            if (_seen.Count > SeenLimit)
            {
                // the reference gives the whole book up rather than grow without end: only the remembered flows go,
                // this slice's growth stays (the next one will count every live flow as new, one window of overshoot)
                _seen.Clear();
            }
            return grown.ToDictionary(p => p.Key, p => new FlowStat(p.Value.Item1, p.Value.Item2, liveByProfile.GetValueOrDefault(p.Key)), StringComparer.Ordinal);
        }
    }
}

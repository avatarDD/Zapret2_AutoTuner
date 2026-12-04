using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ZapretAutoTuner.Core.Model;

namespace ZapretAutoTuner.Core.Geneva.Auto;

/// <summary>
/// The traffic of one service that goes through geneva: its server addresses and ports, or (peer-to-peer) everything
/// the program sends from its local port. Nothing else reaches the queue.
/// </summary>
public sealed record AutoTarget
{
    public IReadOnlyList<IPAddress> Addresses { get; init; } = [];

    public string TcpPorts { get; init; } = "";

    public string UdpPorts { get; init; } = "";

    /// <summary>The ports are the program's local ports, not the servers'; <see cref="Addresses"/> is empty.</summary>
    public bool ByLocalPort { get; init; }
}

/// <summary>One strategy and the services it is applied to: one <c>geneva run</c> with its own queue.</summary>
public sealed record AutoGroup(string Strategy, IReadOnlyList<string> Services, IReadOnlyList<AutoTarget> Targets);

/// <summary>
/// One strategy's traffic as a profile of the engine process (geneva_c 2.0, <c>geneva run --ext-profile</c>): the
/// profile picks its packets out of everything the engine's queues see, by its port filter and its ipset file, so the
/// strategies do not each need a process and a queue. Port-only targets (a peer program's local port) are a separate
/// profile: geneva checks the ipset and the server's port together, and a peer's server port is anything.
/// </summary>
public sealed record AutoProfile
{
    public required string Strategy { get; init; }

    /// <summary>The profile's name in the ini and in geneva's logs (<see cref="AutoPlan.ProfileName"/>).</summary>
    public required string Name { get; init; }

    public required IReadOnlyList<AutoTarget> Targets { get; init; }

    /// <summary>Every target is a local port's: no addresses, the profile takes a whole protocol's ports.</summary>
    public bool PortOnly => Targets.Count > 0 && Targets.All(t => t.ByLocalPort);

    /// <summary>The addresses of the non-port targets, for the profile's ipset file.</summary>
    public IReadOnlyList<IPAddress> Addresses =>
        [.. Targets.Where(t => !t.ByLocalPort).SelectMany(t => t.Addresses).Distinct()];

    /// <summary>The server ports of the non-port targets as one list (a local port is the client's: it stays out).</summary>
    public string TcpPorts => AutoPlan.PortsUnion(Targets.Where(t => !t.ByLocalPort).Select(t => t.TcpPorts));

    public string UdpPorts => AutoPlan.PortsUnion(Targets.Where(t => !t.ByLocalPort).Select(t => t.UdpPorts));

    /// <summary>
    /// The protocol a port-only profile takes all ports of: geneva refuses a profile without a protocol filter, and
    /// "all ports" can name only one of the two.
    /// </summary>
    public string PortProto => Targets.Any(t => t.UdpPorts.Length > 0) && Targets.All(t => t.TcpPorts.Length == 0) ? "udp" : "tcp";
}

/// <summary>
/// One strategy applied by the site's name (geneva_c 2.0, <c>run --ext</c> profiles with host lists): every connection
/// to a listed name gets it, whatever address the CDN gave, so a new address works at once and sites behind one
/// address with different strategies do not share a group.
/// </summary>
public sealed record AutoHostProfile(string Strategy, bool Udp, IReadOnlyList<string> Domains, IReadOnlyList<string> Services);

/// <summary>Turns the book into what the Agent applies (skill <c>geneva</c>, §9).</summary>
public static class AutoPlan
{
    /// <summary>
    /// The groups: the active services by strategy, the biggest groups first, at most <c>maxGroups</c> (<see cref="AutoRules.DefaultMaxGroups"/> by default).
    /// <paramref name="trial"/> adds a strategy being tried on one service (the quick check of known strategies).
    /// </summary>
    /// <para><paramref name="byName"/>: the sites the running name-based process covers (<see cref="ByNameCovers"/>). An
    /// address that such sites with different strategies share goes to no group: the name decides which strategy its
    /// connection gets. A site it does not cover (no process, a port it does not catch) keeps its addresses.</para>
    public static List<AutoGroup> Groups(IEnumerable<AutoService> services, (AutoService Service, string Strategy)? trial = null,
        IReadOnlySet<string>? byName = null) =>
        Groups(services, trial is { } t ? [t] : [], byName);

    /// <summary>
    /// The groups with several strategies on trial at once (the "Авто" mode's searches side by side), one per service.
    /// The tried strategies come first: an address two trials share goes to the first. <paramref name="left"/> gets the
    /// applied services whose group did not fit in <paramref name="maxGroups"/>: their strategy runs nowhere.
    /// <paramref name="maxGroups"/> is the caller's policy: the one-process engine takes up to <see
    /// cref="AutoRules.MaxProfiles"/> (200, geneva_c's own limit is 255), the per-strategy fallback at most <see
    /// cref="AutoRules.MaxGroupsLimit"/> (64, one queue per strategy).
    /// </summary>
    public static List<AutoGroup> Groups(IEnumerable<AutoService> services, IReadOnlyList<(AutoService Service, string Strategy)> trials,
        IReadOnlySet<string>? byName = null, List<string>? left = null, int maxGroups = AutoRules.DefaultMaxGroups)
    {
        maxGroups = Math.Clamp(maxGroups, 1, AutoRules.MaxServices);
        // the absolute ceiling of the mode the caller plans for: the engine's profiles (200, its maxGroups) or the
        // older per-strategy queues (64, whatever the user set below it) — past it even a trial goes to left
        int ceiling = Math.Max(maxGroups, AutoRules.MaxGroupsLimit);
        var tried = trials.Select(t => t.Service.Key).ToHashSet(StringComparer.Ordinal);
        var triedPairs = trials.Select(t => (t.Strategy, t.Service.Key)).ToHashSet();
        var active = services.Where(s => s.IsActive && !tried.Contains(s.Key))
            .Select(s => (Service: s, Strategy: s.Strategy!)).ToList();
        foreach (var t in trials)
            active.Add((t.Service, t.Strategy));
        HashSet<string> shared = [];
        if (byName is { Count: > 0 })
        {
            bool Named((AutoService Service, string Strategy) x) => x.Service.Kind == AutoKind.Web
                && !tried.Contains(x.Service.Key) && byName.Contains(x.Service.Key);
            // an address is left to the names only when every active service on it is a site the names cover
            var uncovered = active.Where(x => !Named(x)).SelectMany(x => x.Service.Addresses.Select(a => a.Ip)).ToHashSet(StringComparer.Ordinal);
            shared = [.. active.Where(Named)
                .SelectMany(x => x.Service.Addresses.Select(a => (a.Ip, x.Strategy)))
                .Where(x => !uncovered.Contains(x.Ip))
                .GroupBy(x => x.Ip, StringComparer.Ordinal)
                .Where(g => g.Select(x => x.Strategy).Distinct(StringComparer.Ordinal).Count() > 1)
                .Select(g => g.Key)];
            if (shared.Count > 0)
            {
                active = [.. active.Select(x => !Named(x) ? x : (Service: Without(x.Service, shared), x.Strategy))];
            }
        }
        var ordered = active
            .GroupBy(x => x.Strategy, StringComparer.Ordinal)
            .Select(g => new AutoGroup(g.Key, [.. g.Select(x => x.Service.Key)], [.. g.Select(x => Target(x.Service)).Where(x => x is not null).Select(x => x!)]))
            .Where(g => g.Targets.Count > 0)
            // the tried strategy always gets its group: it is what is being checked
            .OrderByDescending(g => g.Services.Any(k => triedPairs.Contains((g.Strategy, k))))
            .ThenByDescending(g => g.Services.Count)
            .ThenBy(g => g.Strategy, StringComparer.Ordinal);
        // One packet meets one strategy: two sites behind one CDN address would otherwise queue the same packets to two
        // groups, and which one gets them would depend on the rules' order (Linux) or on WinDivert (Windows). An
        // address and transport (or a local port) belongs to the first group that names it.
        bool IsTrial(AutoGroup g) => g.Services.Any(k => triedPairs.Contains((g.Strategy, k)));
        var claimed = new HashSet<(string Proto, IPAddress Address)>();
        var claimedPorts = new HashSet<(string Proto, string Ports)>();
        var result = new List<AutoGroup>();
        foreach (var g in ordered)
        {
            var targets = new List<AutoTarget>();
            foreach (var t in g.Targets)
            {
                if (t.ByLocalPort)
                {
                    var tcp = t.TcpPorts.Length > 0 && claimedPorts.Add(("tcp", t.TcpPorts)) ? t.TcpPorts : "";
                    var udp = t.UdpPorts.Length > 0 && claimedPorts.Add(("udp", t.UdpPorts)) ? t.UdpPorts : "";
                    if (tcp.Length > 0 || udp.Length > 0)
                        targets.Add(t with { TcpPorts = tcp, UdpPorts = udp });
                    continue;
                }
                List<IPAddress> Free(string proto, string ports) =>
                    ports.Length == 0 ? [] : [.. t.Addresses.Distinct().Where(a => !claimed.Contains((proto, a)))];
                var tcpFree = Free("tcp", t.TcpPorts);
                var udpFree = Free("udp", t.UdpPorts);
                if (tcpFree.Count > 0 && tcpFree.SequenceEqual(udpFree))
                {
                    targets.Add(t with { Addresses = tcpFree });
                    continue;
                }
                if (tcpFree.Count > 0)
                    targets.Add(new AutoTarget { Addresses = tcpFree, TcpPorts = t.TcpPorts });
                if (udpFree.Count > 0)
                    targets.Add(new AutoTarget { Addresses = udpFree, UdpPorts = t.UdpPorts });
            }
            if (targets.Count == 0)
                continue;
            // the cap gives way to trials (they come first, a few at most): a trial left without a group would be
            // judged as not working; the ceiling above keeps even them within the mode's own limit
            if (result.Count >= maxGroups && !IsTrial(g) || result.Count >= ceiling)
            {
                left?.AddRange(g.Services.Where(k => !tried.Contains(k)));
                continue;
            }
            foreach (var t in targets.Where(t => !t.ByLocalPort))
            {
                foreach (var a in t.Addresses)
                {
                    if (t.TcpPorts.Length > 0)
                        claimed.Add(("tcp", a));
                    if (t.UdpPorts.Length > 0)
                        claimed.Add(("udp", a));
                }
            }
            result.Add(g with { Targets = targets });
        }
        return result;
    }

    private static AutoService Without(AutoService s, HashSet<string> addresses)
    {
        var c = s.Clone();
        c.Addresses.RemoveAll(a => addresses.Contains(a.Ip));
        return c;
    }

    // ---- the engine profiles (geneva_c 2.0, skill geneva: one process for the whole "Авто" mode) ----

    /// <summary>
    /// The groups as profiles of the engine process (<c>geneva run --ext-profile</c>): one per strategy, in the order
    /// the groups come (the trials first), and one more for a strategy's port-only targets. geneva gives a packet to
    /// the <b>first</b> profile that matches, in the ini's order: a port-only profile takes any address, so every
    /// address profile comes before every port-only one, or the latter would swallow the others' traffic (the group
    /// list is already ordered, and the two lanes keep their order). At most <paramref name="maxProfiles"/> profiles.
    /// </summary>
    public static List<AutoProfile> Profiles(IEnumerable<AutoGroup> groups, int maxProfiles = AutoRules.MaxProfiles)
    {
        var address = new List<(AutoGroup Group, IReadOnlyList<AutoTarget> Targets)>();
        var portOnly = new List<(AutoGroup Group, IReadOnlyList<AutoTarget> Targets)>();
        foreach (var g in groups)
        {
            var addr = g.Targets.Where(t => !t.ByLocalPort).ToList();
            if (addr.Count > 0)
                address.Add((g, addr));
            var peer = g.Targets.Where(t => t.ByLocalPort).ToList();
            if (peer.Count > 0)
                portOnly.Add((g, peer));
        }
        var result = new List<AutoProfile>(capacity: address.Count + portOnly.Count);
        foreach (var (g, targets, kind) in address.Select(x => (x.Group, x.Targets, "")).Concat(portOnly.Select(x => (x.Group, x.Targets, "peer"))))
        {
            var udp = targets.All(t => t.TcpPorts.Length == 0);
            result.Add(new AutoProfile
            {
                Strategy = g.Strategy,
                Name = ProfileName(g.Strategy, result.Count + 1, udp, kind),
                Targets = targets,
            });
            if (result.Count >= maxProfiles)
                return result;
        }
        return result;
    }

    /// <summary>
    /// The profile's name for geneva's logs: its place, transport, kind, and the strategy's head. One word: the ini's
    /// section name must hold no spaces and no <c>]</c>.
    /// </summary>
    public static string ProfileName(string strategy, int n, bool udp, string kind = "")
    {
        var text = new string(strategy.Select(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' ? ch : '_').ToArray());
        if (text.Length > 40)
            text = text[..40];
        text = text.Trim('_');
        return $"p{n.ToString(CultureInfo.InvariantCulture)}-{(udp ? "udp" : "tcp")}{(kind.Length > 0 ? "-" + kind : "")}-{(text.Length > 0 ? text : "s")}";
    }

    /// <summary>
    /// Server port filters of several targets as one list: <c>["443", "80,443"]</c> → <c>"80,443"</c>. A part that
    /// does not parse is skipped, and the rest of its spec survives (the book's lists are plain, but a malformed part
    /// must not silently empty the filter — the ini would then widen it to all ports).
    /// </summary>
    internal static string PortsUnion(IEnumerable<string> specs)
    {
        var ranges = new List<(int From, int To)>();
        foreach (var spec in specs)
        {
            if (string.IsNullOrWhiteSpace(spec))
                continue;
            foreach (var part in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                try
                {
                    ranges.AddRange(PortList.ParseRanges(part));
                }
                catch (FormatException)
                {
                    continue;
                }
            }
        }
        var merged = PortList.Merge(ranges);
        return merged.Count == 0 ? "" : PortList.Format(merged);
    }

    /// <summary>
    /// The engine process's ini (<c>--ext-profile</c>, geneva_c 2.0's docs/EXT.md): one <c>[profile NAME]</c> section
    /// per profile, its server port filter, its ipset file (only when it has addresses) and its strategy file. A
    /// port-only profile names all ports of one protocol: its packets are picked by the firewall rule (the client's
    /// local port), and geneva refuses a profile without a protocol's filter.
    /// </summary>
    public static string ProfileIni(IReadOnlyList<AutoProfile> profiles, string dir)
    {
        var sb = new StringBuilder("# geneva-auto: the \"Авто\" mode's profiles, one per strategy, written by ZapretAutoTuner's Agent\n");
        for (int i = 0; i < profiles.Count; i++)
        {
            var p = profiles[i];
            var tcp = p.TcpPorts;
            var udp = p.UdpPorts;
            if (tcp.Length == 0 && udp.Length == 0)
            {
                if (p.PortProto == "udp")
                    udp = "1-65535";
                else
                    tcp = "1-65535";
            }
            sb.Append($"[profile {p.Name}]\n");
            if (tcp.Length > 0)
                sb.Append($"filter-tcp = {tcp}\n");
            if (udp.Length > 0)
                sb.Append($"filter-udp = {udp}\n");
            if (p.Addresses.Count > 0)
                sb.Append($"ipset = {Path.Combine(dir, $"ips-{i.ToString(CultureInfo.InvariantCulture)}.txt")}\n");
            sb.Append($"strategy-file = {Path.Combine(dir, $"strategy-{i.ToString(CultureInfo.InvariantCulture)}.txt")}\n");
        }
        return sb.ToString();
    }

    /// <summary>
    /// The strategies applied by name: one profile per strategy and transport of the applied sites (and QUIC with
    /// <paramref name="quic"/>), each with the sites' domains. A site's family (<see cref="AutoFamilies"/>) joins its
    /// profile, unless a member has its own life in the book (its own strategy, a probe or search under way): YouTube's
    /// videos get the site's strategy before they ever fail. The service on trial is left out (its address group
    /// decides); a domain belongs to the first profile that names it; at most <see cref="AutoRules.MaxHostProfiles"/>.
    /// </summary>
    public static List<AutoHostProfile> HostProfiles(IEnumerable<AutoService> services, string? trialKey = null, bool quic = false, bool families = true) =>
        HostProfiles(services, trialKey is null ? [] : [trialKey], quic, families);

    /// <summary><see cref="HostProfiles(IEnumerable{AutoService}, string?, bool, bool)"/> with several services on trial.</summary>
    public static List<AutoHostProfile> HostProfiles(IEnumerable<AutoService> services, IReadOnlyCollection<string> trialKeys, bool quic = false, bool families = true)
    {
        var all = services.ToList();
        var busy = all.Where(s => s.Kind is AutoKind.Web or AutoKind.Quic
                && (s.IsActive || s.Status is AutoStatus.Searching or AutoStatus.Blocked or AutoStatus.Suspected or AutoStatus.NotFound or AutoStatus.Degraded))
            .Select(s => (Site: AutoFamilies.SiteOf(s), Udp: s.Kind == AutoKind.Quic))
            .ToHashSet();
        var active = all.Where(s => s.IsActive && !trialKeys.Contains(s.Key) && (s.Kind == AutoKind.Web || (quic && s.Kind == AutoKind.Quic)))
            .GroupBy(s => (s.Strategy!, Udp: s.Kind == AutoKind.Quic))
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key.Item1, StringComparer.Ordinal)
            .ToList();
        var claimed = new HashSet<(string, bool)>();
        var result = new List<AutoHostProfile>();
        foreach (var g in active)
        {
            var udp = g.Key.Udp;
            var domains = new List<string>();
            foreach (var s in g.OrderBy(x => x.Key, StringComparer.Ordinal))
            {
                var site = AutoFamilies.SiteOf(s);
                if (claimed.Add((site, udp)))
                    domains.Add(site);
            }
            if (families)
            {
                foreach (var family in g.Select(AutoFamilies.Of).Where(f => f is not null).Distinct(StringComparer.Ordinal))
                {
                    foreach (var d in AutoFamilies.Domains(family!))
                    {
                        if (!busy.Contains((d, udp)) && claimed.Add((d, udp)))
                            domains.Add(d);
                    }
                }
            }
            if (domains.Count == 0)
                continue;
            result.Add(new AutoHostProfile(g.Key.Item1, udp, domains, [.. g.Select(x => x.Key)]));
            if (result.Count == AutoRules.MaxHostProfiles)
                break;
        }
        return result;
    }

    /// <summary>
    /// The strategy on trial by name while the browser checks it (geneva_c 2.0, name-based process): the site's own
    /// names on other addresses and its family (<see cref="AutoFamilies"/>: YouTube's googlevideo.com, ytimg.com…), so
    /// the page's related resources go through the strategy under test, as they will once it is applied
    /// (<see cref="HostProfiles(IEnumerable{AutoService}, IReadOnlyCollection{string}, bool, bool)"/> adds the family then).
    /// A family member with a life of its own in the book, or a domain an applied profile already names
    /// (<paramref name="taken"/>), keeps what it has. The profiles name no service: the site itself stays with its
    /// address group (<see cref="ByNameCovers"/>).
    /// </summary>
    public static List<(string Key, AutoHostProfile Profile)> TrialFamilies(IEnumerable<AutoService> services,
        IEnumerable<(AutoService Service, string Strategy)> trials, IEnumerable<AutoHostProfile> taken)
    {
        var all = services.ToList();
        var claimed = taken.Where(p => !p.Udp).SelectMany(p => p.Domains).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var own = all.Where(s => s.Kind == AutoKind.Web && OwnLife(s)).ToList();
        var result = new List<(string, AutoHostProfile)>();
        foreach (var (s, strategy) in trials)
        {
            if (s.Kind != AutoKind.Web)
                continue;
            var site = AutoFamilies.SiteOf(s);
            var names = AutoFamilies.Of(s) is { } family ? [site, .. AutoFamilies.Domains(family)] : new List<string> { site };
            var domains = names.Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(d => d.Equals(site, StringComparison.OrdinalIgnoreCase)
                    || !own.Any(o => o.Key != s.Key && AutoFamilies.SiteOf(o).Equals(d, StringComparison.OrdinalIgnoreCase)))
                // geneva's lists take subdomains: a name over or under one a profile already has would take its traffic
                .Where(d => !claimed.Any(c => Nested(d, c)))
                .ToList();
            claimed.UnionWith(domains);
            if (domains.Count > 0)
                result.Add((s.Key, new AutoHostProfile(strategy, false, domains, [])));
        }
        return result;
    }

    /// <summary>One name is the other or under it, either way.</summary>
    private static bool Nested(string a, string b) =>
        a.Equals(b, StringComparison.OrdinalIgnoreCase)
        || a.EndsWith("." + b, StringComparison.OrdinalIgnoreCase)
        || b.EndsWith("." + a, StringComparison.OrdinalIgnoreCase);

    /// <summary>A service the mode is busy with: applied, or being confirmed, searched or found nothing yet.</summary>
    private static bool OwnLife(AutoService s) =>
        s.IsActive || s.Status is AutoStatus.Searching or AutoStatus.Blocked or AutoStatus.Suspected or AutoStatus.NotFound or AutoStatus.Degraded;

    /// <summary>
    /// The sites the name-based process covers: those named in <paramref name="profiles"/> whose ports are all ones it
    /// catches (<see cref="AutoRules.HostTcpPorts"/>).
    /// </summary>
    public static HashSet<string> ByNameCovers(IEnumerable<AutoService> services, IEnumerable<AutoHostProfile> profiles)
    {
        var named = profiles.Where(p => !p.Udp).SelectMany(p => p.Services).ToHashSet(StringComparer.Ordinal);
        var ports = AutoRules.HostTcpPorts.Split(',').Select(p => int.Parse(p, CultureInfo.InvariantCulture)).ToHashSet();
        return [.. services.Where(s => s.Kind == AutoKind.Web && named.Contains(s.Key) && s.Ports.All(ports.Contains)).Select(s => s.Key)];
    }

    /// <summary>The traffic of one service; null when nothing is known to aim at (no address seen).</summary>
    public static AutoTarget? Target(AutoService s)
    {
        string Ports(int fallback) => s.Ports.Count > 0
            ? PortList.Format(PortList.Merge(s.Ports.Select(p => (p, p)).ToList()))
            : fallback.ToString(CultureInfo.InvariantCulture);
        if (s.Kind == AutoKind.LocalPort)
        {
            if (s.LocalPort is < 1 or > 65535)
                return null;
            var lp = s.LocalPort.ToString(CultureInfo.InvariantCulture);
            return new AutoTarget { ByLocalPort = true, TcpPorts = s.Transport == L4Kind.Tcp ? lp : "", UdpPorts = s.Transport == L4Kind.Udp ? lp : "" };
        }
        var addresses = s.Addresses.Select(a => IPAddress.TryParse(a.Ip, out var ip) ? ip : null).Where(a => a is not null).Select(a => a!).ToList();
        if (addresses.Count == 0)
            return null;
        return s.Kind switch
        {
            // a resolver is asked over UDP, and over TCP for big answers
            AutoKind.Dns => new AutoTarget { Addresses = addresses, TcpPorts = "53", UdpPorts = "53" },
            AutoKind.Web => new AutoTarget { Addresses = addresses, TcpPorts = Ports(443) },
            AutoKind.Quic => new AutoTarget { Addresses = addresses, UdpPorts = Ports(443) },
            _ when s.Transport == L4Kind.Udp => new AutoTarget { Addresses = addresses, UdpPorts = Ports(s.Port) },
            _ => new AutoTarget { Addresses = addresses, TcpPorts = Ports(s.Port) },
        };
    }

    /// <summary>
    /// The WinDivert filter of a group (geneva_c's <c>--filter</c>, Windows): outgoing packets to the targets and the
    /// answers from them. The groups' filters do not overlap, so several <c>geneva run</c> work side by side.
    /// </summary>
    public static string WinDivertFilter(IEnumerable<AutoTarget> targets)
    {
        var outs = new List<string>();
        var ins = new List<string>();
        foreach (var t in targets)
        {
            foreach (var (proto, ports) in new[] { ("tcp", t.TcpPorts), ("udp", t.UdpPorts) })
            {
                if (ports.Length == 0)
                    continue;
                if (t.ByLocalPort)
                {
                    outs.Add($"({proto} and {PortMatch(proto + ".SrcPort", ports)})");
                    ins.Add($"({proto} and {PortMatch(proto + ".DstPort", ports)})");
                    continue;
                }
                foreach (var family in new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 })
                {
                    var list = t.Addresses.Where(a => a.AddressFamily == family).Distinct().ToList();
                    if (list.Count == 0)
                        continue;
                    var ip = family == AddressFamily.InterNetwork ? "ip" : "ipv6";
                    outs.Add($"({proto} and {AddrMatch(ip + ".DstAddr", list)} and {PortMatch(proto + ".DstPort", ports)})");
                    ins.Add($"({proto} and {AddrMatch(ip + ".SrcAddr", list)} and {PortMatch(proto + ".SrcPort", ports)})");
                }
            }
        }
        if (outs.Count == 0)
            return "false";
        return $"(outbound and ({string.Join(" or ", outs)})) or (inbound and ({string.Join(" or ", ins)}))";
    }

    private static string AddrMatch(string field, IReadOnlyList<IPAddress> list) =>
        list.Count == 1 ? $"{field} == {list[0]}" : "(" + string.Join(" or ", list.Select(a => $"{field} == {a}")) + ")";

    private static string PortMatch(string field, string ports)
    {
        var parts = PortList.ParseRanges(ports).Select(r => r.From == r.To
            ? $"{field} == {r.From.ToString(CultureInfo.InvariantCulture)}"
            : $"({field} >= {r.From.ToString(CultureInfo.InvariantCulture)} and {field} <= {r.To.ToString(CultureInfo.InvariantCulture)})").ToList();
        return parts.Count == 1 ? parts[0] : "(" + string.Join(" or ", parts) + ")";
    }

    /// <summary>A short description of a target for the log and the page.</summary>
    public static string Describe(AutoTarget t)
    {
        var sb = new StringBuilder();
        if (t.ByLocalPort)
            sb.Append("локальный порт ");
        else
            sb.Append(string.Join(", ", t.Addresses.Take(3))).Append(t.Addresses.Count > 3 ? $" (+{t.Addresses.Count - 3})" : "").Append(' ');
        if (t.TcpPorts.Length > 0)
            sb.Append("tcp ").Append(t.TcpPorts).Append(' ');
        if (t.UdpPorts.Length > 0)
            sb.Append("udp ").Append(t.UdpPorts);
        return sb.ToString().Trim();
    }
}

/// <summary>
/// The strategies the quick check tries before geneva's search: the ones already working for other services, then
/// classic Geneva strategies for the transport (each passes <c>geneva check</c>: tests and the Agent).
/// </summary>
public static class AutoCandidates
{
    /// <summary>TCP: segmentation, fakes with a broken checksum or a low TTL, a RST that the server drops (Geneva's library).</summary>
    public static IReadOnlyList<string> Tcp { get; } =
    [
        @"[TCP:flags:PA]-fragment{tcp:-1:True}-| \/",
        @"[TCP:flags:PA]-fragment{tcp:8:True}-| \/",
        @"[TCP:flags:PA]-fragment{tcp:-1:False}-| \/",
        @"[TCP:flags:PA]-duplicate(tamper{TCP:chksum:corrupt},)-| \/",
        @"[TCP:flags:PA]-duplicate(tamper{IP:ttl:replace:4},)-| \/",
        @"[TCP:flags:PA]-duplicate(tamper{TCP:flags:replace:R}(tamper{TCP:chksum:corrupt},),)-| \/",
        @"[TCP:flags:A]-duplicate(tamper{TCP:flags:replace:R}(tamper{TCP:chksum:corrupt},),)-| \/",
        // Windows sends its SYN as SEC (ECN): both forms
        @"[TCP:flags:S]-duplicate(tamper{TCP:flags:replace:SA},)-| [TCP:flags:SEC]-duplicate(tamper{TCP:flags:replace:SA},)-| \/",
        @"[TCP:flags:PA]-fragment{ip:-1:True}-| \/",
    ];

    /// <summary>UDP: a junk or broken copy before the real datagram (what DPI sees first), IP fragmentation.</summary>
    public static IReadOnlyList<string> Udp { get; } =
    [
        @"[UDP:sport:*]-duplicate(tamper{UDP:load:corrupt},)-| \/",
        @"[UDP:sport:*]-duplicate(tamper{UDP:chksum:corrupt},)-| \/",
        @"[UDP:sport:*]-duplicate(tamper{IP:ttl:replace:3},)-| \/",
        @"[UDP:sport:*]-fragment{ip:-1:True}-| \/",
        @"[UDP:sport:*]-fragment{ip:-1:False}-| \/",
        @"[UDP:sport:*]-duplicate(tamper{UDP:load:corrupt}(duplicate,),)-| \/",
    ];

    /// <summary>
    /// zapret2's working methods as geneva_c 2.0 x-actions (<c>--ext</c>): splits and disorders at the SNI, fakes with
    /// a low or automatic TTL, MD5 or a broken checksum, a fake host, a split TLS record. They act on the ClientHello
    /// only (the default <c>payload=known</c>), whole even when the browser sends it in two packets.
    /// </summary>
    public static IReadOnlyList<string> XTcp { get; } =
    [
        @"[TCP:flags:PA]-xdisorder{pos=1,midsld}-| \/",
        @"[TCP:flags:PA]-xsplit{pos=1,midsld}-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=auto:-2:3-20}(xdisorder{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;md5}(xsplit{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;badsum;tlsmod=rnd,rndsni,dupsid}(xsplit{pos=midsld},)-| \/",
        @"[TCP:flags:PA]-xfakedsplit{pos=midsld;ttl=4}-| \/",
        @"[TCP:flags:PA]-xhostfake{ttl=auto:-2:3-20}-| \/",
        @"[TCP:flags:PA]-xtlsrec{pos=sniext+1}-| \/",
        @"[TCP:flags:PA]-xsplit{pos=sniext+1}-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=4;repeats=2}(xdisorder{pos=midsld},)-| \/",
    ];

    /// <summary>QUIC as zapret2 does it: fake Initials before the real one, the Initial in IP fragments.</summary>
    public static IReadOnlyList<string> XQuic { get; } =
    [
        @"[UDP:dport:443]-xfake{blob=fake_quic_initial;repeats=6;ttl=4}-| \/",
        @"[UDP:dport:443]-xfake{blob=fake_default_quic;repeats=6;badsum}-| \/",
        @"[UDP:dport:443]-xsend{ipfrag;ipfrag_pos_udp=8}(drop,)-| \/",
    ];

    /// <summary>
    /// The rest of zapret2's TCP methods for the wider round: every client-side x-action of geneva_c 2.0 at least once
    /// (splits at other markers and with seqovl, tcpseg, faked disorder, the other foolings, a cloned ClientHello as the
    /// fake, repeater, RST, drip, IP fragments, SYN data, OOB, SYN,ACK, window size). The blockcheck grid adds their
    /// parameter sweeps.
    /// </summary>
    public static IReadOnlyList<string> XTcpWide { get; } =
    [
        @"[TCP:flags:PA]-xsplit{pos=2}-| \/",
        @"[TCP:flags:PA]-xsplit{pos=host}-| \/",
        @"[TCP:flags:PA]-xsplit{pos=1,host,midsld,endhost}-| \/",
        @"[TCP:flags:PA]-xsplit{pos=2,6,10,14,18,22,26,30}-| \/",
        @"[TCP:flags:PA]-xsplit{pos=midsld;seqovl=336;seqovl_pattern=fake_default_tls}-| \/",
        @"[TCP:flags:PA]-xdisorder{pos=2,midsld;seqovl=1}-| \/",
        @"[TCP:flags:PA]-xdisorder{pos=1,midsld;legacy}-| \/",
        @"[TCP:flags:PA]-xtcpseg{pos=0,midsld;ip_id=rnd}-| \/",
        @"[TCP:flags:PA]-xfakeddisorder{pos=midsld;ttl=auto:-2:3-20}-| \/",
        @"[TCP:flags:PA]-xfakedsplit{pos=midsld;md5}-| \/",
        @"[TCP:flags:PA]-xhostfake{midhost=midsld;md5}-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;seq=-10000}(xsplit{pos=1},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ts=-600000}(xsplit{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=auto:-2:3-20;tlsmod=padencap}(xdisorder{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;badsum;repeats=6}-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=auto:-2:3-20;ipfrag}(xsplit{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xtlsclone{blob=c;sni_first=www.google.com}(xfake{blob=c;ttl=auto:-2:3-20}(xsplit{pos=1,midsld},),)-| \/",
        @"[TCP:flags:PA]-xrepeat{repeats=3}(xfake{blob=fake_default_tls;ttl=auto:-2:3-20},xsplit{pos=1,midsld})-| \/",
        @"[TCP:flags:PA]-xrst{badsum}-| \/",
        @"[TCP:flags:PA]-xrst{ttl=auto:-2:3-20}(xsplit{pos=1},)-| \/",
        @"[TCP:flags:PA]-xdrip{n=8;delay=20}-| \/",
        @"[TCP:flags:PA]-xsend{ipfrag;ipfrag_pos_tcp=32}(drop,)-| \/",
        @"[FLOW:n:a]-xsyndata{blob=fake_default_tls;tlsmod=rnd}-| \/",
        @"[FLOW:n:a]-xoob{urp=b}-| \/",
        @"[FLOW:n:a]-xoob{urp=midsld}-| \/",
        @"[FLOW:n:a]-xtlsrec{pos=midsld}(xsplit{pos=1},)-| \/",
        // Windows sends its SYN as SEC (ECN): both forms
        @"[TCP:flags:S]-xsynack-| [TCP:flags:SEC]-xsynack-| \/",
        @"[FLOW:n:a]-xwssize{wsize=1;scale=6}-| \/",
        @"\/ [TCP:flags:SA]-xwsize{wsize=1;scale=6}-|",
        // the other foolings and fake modes: ACK, flags, the timestamp first and no NOPs with a random IP ID, a fake SNI,
        // IPv6 extension headers (an IPv4 packet is left as it is)
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ack=-66000}(xsplit{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;flags-=ACK}(xsplit{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=auto:-2:3-20;tsup;nopdel;ipid=rnd}(xsplit{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=auto:-2:3-20;tlsmod=sni=www.google.com}(xdisorder{pos=1,midsld},)-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ip6ext=hopbyhop2;ttl=auto:-2:3-20}(xsplit{pos=1,midsld},)-| \/",
        // the combinators: only the ClientHello, a stop after it
        @"[TCP:flags:PA]-xwhen{iff=L7:payload:tls_client_hello}(xfake{blob=fake_default_tls;md5}(xsplit{pos=2},),)-| \/",
        @"[TCP:flags:PA]-xcutoff{dir=out}(xfake{blob=fake_default_tls;ttl=auto:-2:3-20}(xsplit{pos=1,midsld},),)-| \/",
    ];

    /// <summary>Plain HTTP (a site on port 80): the Host header's spelling and case, the method's line, a fake request.</summary>
    public static IReadOnlyList<string> XHttp { get; } =
    [
        @"[TCP:flags:PA]-xhttp{hostcase}-| \/",
        @"[TCP:flags:PA]-xhttp{domcase}-| \/",
        @"[TCP:flags:PA]-xhttp{methodeol}-| \/",
        @"[TCP:flags:PA]-xhttp{unixeol}-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_http;ttl=auto:-2:3-20}(xsplit{pos=method+2},)-| \/",
        @"[TCP:flags:PA]-xsplit{pos=method+2,host+1}-| \/",
    ];

    /// <summary>QUIC for the wider round: more fakes and foolings, a padded datagram, fragments out of order.</summary>
    public static IReadOnlyList<string> XQuicWide { get; } =
    [
        @"[UDP:dport:443]-xfake{blob=fake_quic_initial;repeats=11;ttl=auto:-2:3-20}-| \/",
        @"[UDP:dport:443]-xfake{blob=fake_quic_initial;repeats=6;md5;badsum}-| \/",
        @"[UDP:dport:443]-xfake{blob=fake_default_quic;repeats=6;ttl=4;ipfrag}-| \/",
        @"[UDP:dport:443]-xudplen{increment=2}-| \/",
        @"[UDP:dport:443]-xsend{ipfrag;ipfrag_pos_udp=16;ipfrag_disorder}(drop,)-| \/",
    ];

    /// <summary>
    /// Other UDP (WireGuard, OpenVPN, STUN, unknown): zero fakes before the real datagram (low TTL or a broken checksum),
    /// IP fragments, a longer datagram. <c>payload=all</c>: zapret2 knows few of these protocols by their payload.
    /// </summary>
    public static IReadOnlyList<string> XUdp { get; } =
    [
        @"[UDP:sport:*]-xfake{blob=0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000;repeats=6;ttl=4;payload=all}-| \/",
        @"[UDP:sport:*]-xfake{blob=0x00000000000000000000000000000000;repeats=2;badsum;payload=all}-| \/",
        @"[UDP:sport:*]-xsend{ipfrag;ipfrag_pos_udp=8}(drop,)-| \/",
        @"[UDP:sport:*]-xudplen{increment=4;payload=all}-| \/",
    ];

    /// <summary>DHT (torrents): zapret2's <c>dht_dn</c>, the start of the message rewritten.</summary>
    public static IReadOnlyList<string> XDht { get; } =
    [
        @"[UDP:sport:*]-xdhtdn{dn=3}-| \/",
        @"[UDP:sport:*]-xdhtdn{dn=2}-| \/",
    ];

    /// <summary>
    /// Other TCP (OpenVPN over TCP, MTProto, unknown): zapret2's methods on any payload (<c>payload=all</c>), since
    /// zapret2 does not know these protocols by their first bytes.
    /// </summary>
    public static IReadOnlyList<string> XTcpAny { get; } =
    [
        @"[TCP:flags:PA]-xsplit{pos=2;payload=all}-| \/",
        @"[TCP:flags:PA]-xdisorder{pos=2;payload=all}-| \/",
        @"[TCP:flags:PA]-xfake{blob=fake_default_tls;ttl=auto:-2:3-20;payload=all}(xsplit{pos=2;payload=all},)-| \/",
        @"[TCP:flags:PA]-xfakedsplit{pos=2;md5;payload=all}-| \/",
        @"[TCP:flags:PA]-xtcpseg{pos=0,2;ip_id=rnd;payload=all}-| \/",
        @"[FLOW:n:a]-xoob{urp=b}-| \/",
        @"[TCP:flags:PA]-xsend{ipfrag;ipfrag_pos_tcp=16}(drop,)-| \/",
    ];

    /// <summary>
    /// The x-actions for <paramref name="s"/>: the usual few, and on the <paramref name="wide"/> round all the rest,
    /// with every fake of zapret2 (<paramref name="blobs"/>, <see cref="GenevaBlobs"/>) that fits the service's
    /// protocol. Empty without <paramref name="ext"/>.
    /// </summary>
    /// <para><paramref name="round"/>: the fakes go <see cref="AutoRules.FakesPerRound"/> a round, each wider round the
    /// next ones, so a round stays short and the rounds together try every fake.</para>
    public static List<string> XFor(AutoService s, bool ext, bool wide, IEnumerable<string>? blobs = null, int round = 0)
    {
        if (!ext)
            return [];
        // plain HTTP only when the site was never seen on 443: xhttp does nothing to TLS
        bool http = s.Ports.Contains(80) && !s.Ports.Contains(443);
        var all = wide ? BlobCandidates(s, blobs ?? []) : [];
        var fakes = Slice(all, AutoRules.FakesPerRound, round);
        if (s.Kind == AutoKind.Quic)
            return [.. XQuic, .. wide ? XQuicWide : [], .. fakes];
        if (s.Kind == AutoKind.Web || (s.Transport == L4Kind.Tcp && s.App is "tls" or "http"))
            return [.. http || (wide && s.Ports.Contains(80)) ? XHttp : [], .. XTcp, .. wide ? XTcpWide : [], .. fakes];
        if (s.Kind == AutoKind.Dns)
            return [];
        if (s.Transport == L4Kind.Udp)
            return s.App == "dht" ? [.. XDht, .. fakes] : [.. XUdp, .. fakes];
        return [.. XTcpAny, .. fakes];
    }

    /// <summary>
    /// A strategy per fake of zapret2 that fits the service: ClientHellos (low autottl and MD5, each with a split) and
    /// as a seqovl pattern for sites, HTTP requests for port 80, Initials for QUIC, the protocol fakes and zeros for
    /// other UDP and TCP, DHT messages for DHT.
    /// </summary>
    /// <summary>The <paramref name="round"/>-th run of <paramref name="size"/> items, wrapping: rounds walk the whole list.</summary>
    public static List<string> Slice(IReadOnlyList<string> all, int size, int round)
    {
        if (all.Count <= size)
            return [.. all];
        int start = (int)((long)Math.Max(0, round) * size % all.Count);
        return [.. Enumerable.Range(0, size).Select(i => all[(start + i) % all.Count])];
    }

    public static List<string> BlobCandidates(AutoService s, IEnumerable<string> blobs)
    {
        var list = new List<string>();
        var names = blobs.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        IEnumerable<string> Of(params BlobKind[] kinds) => names.Where(n => kinds.Contains(GenevaBlobs.KindOf(n)));
        if (s.Kind == AutoKind.Quic)
        {
            foreach (var b in Of(BlobKind.QuicInitial))
                list.Add($@"[UDP:dport:443]-xfake{{blob={b};repeats=6;ttl=auto:-2:3-20}}-| \/");
        }
        else if (s.Kind == AutoKind.Web || (s.Transport == L4Kind.Tcp && s.App is "tls" or "http"))
        {
            // a site only ever seen on 80 sends no ClientHello
            bool tls = s.Ports.Count == 0 || s.Ports.Contains(443) || !s.Ports.Contains(80);
            foreach (var b in tls ? Of(BlobKind.TlsHello) : [])
            {
                list.Add($@"[TCP:flags:PA]-xfake{{blob={b};ttl=auto:-2:3-20}}(xsplit{{pos=1,midsld}},)-| \/");
                list.Add($@"[TCP:flags:PA]-xfake{{blob={b};md5}}(xdisorder{{pos=1,midsld}},)-| \/");
            }
            if (tls && Of(BlobKind.TlsHello).FirstOrDefault() is { } hello)
                list.Add($@"[TCP:flags:PA]-xsplit{{pos=midsld;seqovl=336;seqovl_pattern={hello}}}-| \/");
            if (s.Ports.Contains(80))
            {
                foreach (var b in Of(BlobKind.Http))
                    list.Add($@"[TCP:flags:PA]-xfake{{blob={b};ttl=auto:-2:3-20}}(xsplit{{pos=method+2}},)-| \/");
            }
        }
        else if (s.Kind == AutoKind.Dns)
        {
        }
        else if (s.Transport == L4Kind.Udp)
        {
            foreach (var b in Of(s.App == "dht" ? [BlobKind.Dht, BlobKind.Zero] : [BlobKind.UdpOther, BlobKind.Zero]))
                list.Add($@"[UDP:sport:*]-xfake{{blob={b};repeats=4;ttl=4;payload=all}}-| \/");
        }
        else
        {
            foreach (var b in Of(BlobKind.TcpOther, BlobKind.Zero, BlobKind.Http))
                list.Add($@"[TCP:flags:PA]-xfake{{blob={b};ttl=auto:-2:3-20;payload=all}}(xsplit{{pos=2;payload=all}},)-| \/");
        }
        return list;
    }

    /// <summary>DNS: Geneva's question compression, then the UDP tricks.</summary>
    public static IReadOnlyList<string> Dns { get; } =
    [
        @"[UDP:dport:53]-tamper{DNS:qd:compress}-| \/",
        @"[UDP:dport:53]-duplicate(tamper{UDP:chksum:corrupt},)-| \/",
    ];

    /// <summary>
    /// What to try on <paramref name="s"/>: shared strategies (imported, or the program's starting set) that name this
    /// service first, then the strategies of the running groups of its transport (so it joins a group instead of
    /// opening a new one), the ones found before, the other shared ones, the classics and <paramref name="extra"/>
    /// (Geneva's library on a wider round), at most <paramref name="max"/>.
    /// </summary>
    /// <para><paramref name="family"/>: the strategy working for another member of the service's family, tried first.
    /// <paramref name="ext"/>: geneva_c knows x-actions (2.0): zapret2's methods (<see cref="XFor"/>) follow the
    /// classics, beyond <paramref name="max"/>; <paramref name="wide"/> adds the rest of them.</para>
    public static List<string> For(AutoService s, IEnumerable<string> running, IEnumerable<string> found,
        IEnumerable<GenevaSharedStrategy>? shared = null, IEnumerable<string>? extra = null, int max = AutoRules.MaxQuickCandidates,
        string? family = null, bool ext = false, bool wide = false, IEnumerable<string>? blobs = null, int round = 0)
    {
        var classics = s.Kind == AutoKind.Dns ? [.. Dns, .. Udp] : s.Transport == L4Kind.Udp ? Udp : Tcp;
        IReadOnlyList<string> xs = XFor(s, ext, wide, blobs, round);
        // a shared (or found) x-strategy may name a fake of zapret2 the Agent does not load: geneva would send nothing
        var loaded = (blobs ?? []).ToHashSet(StringComparer.Ordinal);
        bool Usable(string c) => GenevaStrategyText.Problem(c) is null && (ext || !GenevaStrategyText.NeedsExt(c)) && GenevaBlobs.Available(c, loaded);
        var sharedList = (shared ?? []).ToList();
        var named = sharedList.Where(x => GenevaShare.Names(x, s.Name, s.Host)).Select(x => x.Strategy);
        // the named ones already went first: a duplicate in the weave would spend a pair's seat on nothing
        var others = sharedList.Where(x => !GenevaShare.Names(x, s.Name, s.Host)).Select(x => x.Strategy).Where(x => Fits(s, x));
        // the shared strategies were found for sites and QUIC; a resolver tries its own classics before them.
        // For the rest the shared ones and the classics alternate: a proven strategy leads each pair, and the
        // classics keep their seats. The proven ones hold at most half the round -- the seats the weave leaves
        // go to the x-actions and the library of the wider one (zapret-gui runs the same sizes of rounds, 64
        // and 192, but splits them into a separate proven round and a rest round; without the cap the december
        // 2026 starting set, 71 strategies, would fill even the 64-seat quick one and starve the rest).
        var seats = Math.Max(0, max / 2);
        var head = (family is null ? [] : new[] { family }).Where(c => Fits(s, c))
            .Concat(named.Where(c => Fits(s, c)))
            .Concat(running.Where(c => Fits(s, c)))
            .Concat(found.Where(c => Fits(s, c)))
            .Concat(s.Kind == AutoKind.Dns ? classics.Concat(others) : Interleave(others.Take(seats), classics))
            .Where(Usable)
            .Distinct(StringComparer.Ordinal)
            .Take(max)
            .ToList();
        var rest = xs.Concat((extra ?? []).Where(c => Fits(s, c)))
            .Where(c => Usable(c) && !head.Contains(c, StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .Take(max + xs.Count - Math.Min(head.Count, max));
        return [.. head, .. rest];
    }

    /// <summary>A strategy that can act on the service's packets: TCP trees for TCP, UDP (or DNS, IP) trees for UDP.</summary>
    /// <para>geneva_c 2.0's flow, L7 and meta triggers (<c>[FLOW:n:a]</c>, the blockcheck grid's form) match either
    /// transport: the actions under them decide. An x-action or an L7 payload of one transport only (a TCP split or
    /// OOB, a QUIC Initial) keeps such a strategy to that transport.</para>
    public static bool Fits(AutoService s, string strategy)
    {
        if (strategy.Contains("[FLOW:", StringComparison.OrdinalIgnoreCase) || strategy.Contains("[L7:", StringComparison.OrdinalIgnoreCase)
            || strategy.Contains("[META:", StringComparison.OrdinalIgnoreCase))
        {
            bool tcp = TcpOnly.IsMatch(strategy), udp = UdpOnly.IsMatch(strategy);
            return s.Transport == L4Kind.Udp ? !tcp : !udp;
        }
        return s.Transport == L4Kind.Udp
            ? strategy.Contains("[UDP:", StringComparison.OrdinalIgnoreCase) || strategy.Contains("[IP:", StringComparison.OrdinalIgnoreCase) || strategy.Contains("[DNS", StringComparison.OrdinalIgnoreCase)
            : strategy.Contains("[TCP:", StringComparison.OrdinalIgnoreCase) || strategy.Contains("[IP:", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>geneva_c 2.0's x-actions and L7 payloads that exist for TCP only (docs/EXT.md: X5a, X5b, X8).</summary>
    private static readonly System.Text.RegularExpressions.Regex TcpOnly = new(
        @"(?:^|[-(,])x(?:split|disorder|tcpseg|hostfake|fakedsplit|fakeddisorder|synack|synacksplit|wsize|wssize|syndata|rst|http|oob|tlsrec|drip|tlsclone|synhide)(?=[{(,)-]|$)"
        + @"|payload[:=](?:tls_client_hello|http_req)\b|\[TCP:", System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>geneva_c 2.0's x-actions and L7 payloads that exist for UDP only.</summary>
    private static readonly System.Text.RegularExpressions.Regex UdpOnly = new(
        @"(?:^|[-(,])x(?:udplen|dhtdn|wgobfs|udp2icmp)(?=[{(,)-]|$)|payload[:=](?:quic_initial|dht|wireguard\w*|stun|discord_ip_discovery|dtls\w*)\b|\[UDP:",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>
    /// geneva's search space for the service (<c>--protos</c>). <paramref name="wide"/>: the wider search after the
    /// usual one found nothing twice; a site's search may then change IP headers too (fragments, TTL, options).
    /// </summary>
    public static string Protos(AutoService s, bool wide = false) =>
        s.Kind == AutoKind.Dns ? "UDP,IP,DNS,DNSQR" : s.Transport == L4Kind.Udp ? "UDP,IP" : wide ? "TCP,IP" : "TCP";

    /// <summary>Two lists woven together, the first one's item leading every pair; both run to their end.</summary>
    private static IEnumerable<string> Interleave(IEnumerable<string> first, IEnumerable<string> second)
    {
        using var a = first.GetEnumerator();
        using var b = second.GetEnumerator();
        var moreA = a.MoveNext();
        var moreB = b.MoveNext();
        while (moreA || moreB)
        {
            if (moreA)
            {
                yield return a.Current;
                moreA = a.MoveNext();
            }
            if (moreB)
            {
                yield return b.Current;
                moreB = b.MoveNext();
            }
        }
    }
}

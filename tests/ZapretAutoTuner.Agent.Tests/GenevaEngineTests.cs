using System.Net;
using System.Text.Json.Nodes;
using ZapretAutoTuner.Agent.Geneva;
using ZapretAutoTuner.Core.Geneva.Auto;

namespace ZapretAutoTuner.Agent.Tests;

public class GenevaEngineTests
{
    private static AutoProfile Profile(string strategy, string name, string tcp = "443", string udp = "") =>
        new() { Strategy = strategy, Name = name, Targets = [new AutoTarget { TcpPorts = tcp, UdpPorts = udp }] };

    [Fact]
    public void The_engine_argv_has_no_strategy_of_its_own()
    {
        // a -s of the command would become profile 1 and catch every packet before the file's profiles
        var argv = GenevaEngine.Argv("/state/auto-engine/profiles.ini", 4, 4700, windows: false, workersFeature: true);
        Assert.Equal(
        [
            "run", "--ext", "--ext-profile", "/state/auto-engine/profiles.ini",
            "--ext-workers", "4",
            "-q", "340", "--firewall", "none",
            "-p", "1-65535", "--proto", "tcp,udp",
            "-c", "tcp:4700", "-e", "-", "--stats-interval", "5", "--quiet",
        ], argv);
        Assert.DoesNotContain("-s", argv);
        Assert.DoesNotContain("-f", argv);
        Assert.DoesNotContain("--mark", argv);
    }

    [Fact]
    public void Without_ext_workers_or_on_windows_the_engine_stays_single_threaded()
    {
        // geneva_c's ext_workers is Linux-only: no queues of its own and no --ext-workers anywhere else
        var plain = GenevaEngine.Argv("/p.ini", 4, 4700, windows: false, workersFeature: false);
        Assert.DoesNotContain("--ext-workers", plain);
        Assert.Contains("-q", plain);
        var win = GenevaEngine.Argv(@"C:\p.ini", 4, 4700, windows: true, workersFeature: false);
        Assert.DoesNotContain("--ext-workers", win);
        Assert.DoesNotContain("-q", win);
        Assert.DoesNotContain("--firewall", win);
    }

    [Fact]
    public void The_signature_carries_the_workers_and_the_profile_names_in_order()
    {
        var profiles = new[]
        {
            Profile("[TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/", "p1-tcp-fragment_tcp_34"),
            Profile("[UDP:dport:443]-xfake{blob=fake_quic_initial}-| \\/", "p2-udp-xfake_blob_fake_quic"),
        };
        Assert.Equal("workers 4\np1-tcp-fragment_tcp_34\np2-udp-xfake_blob_fake_quic", GenevaEngine.Signature(4, profiles));
    }

    [Fact]
    public void Decide_starts_the_dead_and_reloads_only_what_geneva_can_take_on_the_fly()
    {
        // nothing runs: start
        Assert.Equal(GenevaEngine.ApplyAction.Start, GenevaEngine.Decide(alive: false, sameSet: true, portsSame: true, filterSame: true, strategiesChanged: false, runtime: false));
        // the set, the port filters or the Windows filter changed: the firewall rules and the profiles must match
        Assert.Equal(GenevaEngine.ApplyAction.Restart, GenevaEngine.Decide(true, sameSet: false, portsSame: true, filterSame: true, strategiesChanged: false, runtime: true));
        Assert.Equal(GenevaEngine.ApplyAction.Restart, GenevaEngine.Decide(true, sameSet: true, portsSame: false, filterSame: true, strategiesChanged: false, runtime: true));
        Assert.Equal(GenevaEngine.ApplyAction.Restart, GenevaEngine.Decide(true, sameSet: true, portsSame: true, filterSame: false, strategiesChanged: false, runtime: true));
        // a changed strategy: geneva_c 2.0.2 reloads it, an older one needs a restart
        Assert.Equal(GenevaEngine.ApplyAction.Restart, GenevaEngine.Decide(true, true, true, true, strategiesChanged: true, runtime: false));
        Assert.Equal(GenevaEngine.ApplyAction.Reload, GenevaEngine.Decide(true, true, true, true, strategiesChanged: true, runtime: true));
        // only the addresses moved between the ipset files: the lists re-read
        Assert.Equal(GenevaEngine.ApplyAction.ReloadLists, GenevaEngine.Decide(true, true, true, true, strategiesChanged: false, runtime: true));
    }

    [Fact]
    public async Task A_restart_settles_into_a_clean_start_and_a_refused_reload_too()
    {
        int stopped = 0, reloaded = 0;
        Task Stop() { stopped++; return Task.CompletedTask; }
        Task<bool> Reload() { reloaded++; return Task.FromResult(false); }

        // a restart is the engine's everyday path (a replaced strategy usually renames its profile): stopping
        // without starting again would leave the firewall queueing into a dead engine — a black hole
        var action = await GenevaEngine.SettleAsync(GenevaEngine.ApplyAction.Restart, Stop, Reload);
        Assert.Equal(GenevaEngine.ApplyAction.Start, action);
        Assert.Equal(1, stopped);
        Assert.Equal(0, reloaded);

        // a reload the engine refused (an arm changed, a list went missing) degrades to a clean start
        action = await GenevaEngine.SettleAsync(GenevaEngine.ApplyAction.Reload, Stop, Reload);
        Assert.Equal(GenevaEngine.ApplyAction.Start, action);
        Assert.Equal(2, stopped);
        Assert.Equal(1, reloaded);

        // a reload geneva took stays a reload, and a reload_lists touches nothing
        action = await GenevaEngine.SettleAsync(GenevaEngine.ApplyAction.Reload, Stop, () => Task.FromResult(true));
        Assert.Equal(GenevaEngine.ApplyAction.Reload, action);
        action = await GenevaEngine.SettleAsync(GenevaEngine.ApplyAction.ReloadLists, Stop, Reload);
        Assert.Equal(GenevaEngine.ApplyAction.ReloadLists, action);
        Assert.Equal(2, stopped);
        Assert.Equal(1, reloaded);
    }

    [Fact]
    public void A_profile_counts_every_fired_tree_its_strategy_holds()
    {
        var strategy = "[TCP:flags:PA]-fragment{tcp:34:True:17}-|disorder(s,c)-| \\/";
        var trees = new[]
        {
            ("fragment{tcp:34:True:17}", 5L),
            ("disorder(s,c)", 3L),
            ("disorder(s,c,2", 2L),    // a longer tree than the strategy's own: not this profile's
            ("xfake{blob=x}", 4L),     // another strategy's tree
            ("", 7L),                  // the no-op of the engine itself never counts
        };
        Assert.Equal(8, GenevaEngine.TriggeredOf(strategy, trees));
        Assert.Equal(0, GenevaEngine.TriggeredOf("", trees));
    }

    [Fact]
    public async Task The_profile_files_are_rewritten_on_every_apply()
    {
        // a reload_lists that kept the old files on the disk would match the engine to the gone addresses
        var dir = Path.Combine(Path.GetTempPath(), "zt-geneva-engine-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var first = new AutoProfile
            {
                Strategy = "[TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/",
                Name = "p1-tcp-fragment",
                Targets = [new AutoTarget { Addresses = [IPAddress.Parse("10.1.1.1"), IPAddress.Parse("10.1.1.2")], TcpPorts = "443" }],
            };
            var second = new AutoProfile { Strategy = "[UDP:dport:443]-fake{ttl:4}-| \\/", Name = "p2-udp-fake", Targets = [new AutoTarget { UdpPorts = "443" }] };
            await GenevaEngine.WriteProfilesAsync(dir, [first, second], CancellationToken.None);
            Assert.Equal("# p1-tcp-fragment\n10.1.1.1\n10.1.1.2\n", await File.ReadAllTextAsync(Path.Combine(dir, "ips-0.txt")));
            var ini = await File.ReadAllTextAsync(Path.Combine(dir, "profiles.ini"));
            Assert.Contains("strategy-file", ini);
            // the addresses moved, the names and the ports stayed (a reload_lists): the files must be fresh
            var moved = new AutoProfile
            {
                Strategy = first.Strategy, Name = first.Name,
                Targets = [new AutoTarget { Addresses = [IPAddress.Parse("10.1.1.3")], TcpPorts = "443" }],
            };
            await GenevaEngine.WriteProfilesAsync(dir, [moved, second], CancellationToken.None);
            Assert.Equal("# p1-tcp-fragment\n10.1.1.3\n", await File.ReadAllTextAsync(Path.Combine(dir, "ips-0.txt")));
            // nothing half-written is left behind
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static JsonObject Flow(string profile, string client, int cport, long @out, long @in, string proto = "tcp") =>
        new()
        {
            ["profile"] = profile,
            ["proto"] = proto,
            ["client"] = client,
            ["cport"] = cport,
            ["server"] = "93.184.216.34",
            ["sport"] = 443,
            ["out"] = new JsonObject { ["n"] = @out },
            ["in"] = new JsonObject { ["n"] = @in },
        };

    private static JsonObject Slice(bool truncated, params JsonObject[] flows) =>
        new() { ["truncated"] = truncated, ["flows"] = new JsonArray([.. flows]) };

    [Fact]
    public void The_flow_book_counts_the_growth_of_each_profile()
    {
        var f = new GenevaEngine.Flows();
        // the first slice: a new flow counts whole
        var grown = f.Feed(Slice(false, Flow("p1", "10.0.0.1", 40000, 10, 2)));
        Assert.Equal((10L, 2L, 1), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
        // the flow grew: only the growth counts
        grown = f.Feed(Slice(false, Flow("p1", "10.0.0.1", 40000, 25, 4)));
        Assert.Equal((15L, 2L, 1), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
        // a second flow of the same profile: its own growth, both live now
        grown = f.Feed(Slice(false, Flow("p1", "10.0.0.1", 40000, 25, 4), Flow("p1", "10.0.0.2", 40001, 7, 1)));
        Assert.Equal((7L, 1L, 2), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
        // the vanished flow is remembered through a truncated slice: its counters do not count twice
        grown = f.Feed(Slice(true, Flow("p1", "10.0.0.2", 40001, 7, 1)));
        Assert.Equal((0L, 0L, 1), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
        grown = f.Feed(Slice(false, Flow("p1", "10.0.0.1", 40000, 30, 6)));
        Assert.Equal((5L, 2L, 1), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
        // a slice that was not truncated forgets the vanished flows: a new flow counts whole again
        grown = f.Feed(Slice(false));
        grown = f.Feed(Slice(false, Flow("p1", "10.0.0.1", 40000, 3, 1)));
        Assert.Equal((3L, 1L, 1), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
        Assert.DoesNotContain("p2", grown);
    }

    [Fact]
    public void The_flow_book_gives_itself_up_rather_than_grow_without_end()
    {
        var f = new GenevaEngine.Flows();
        // every flow of the first slices stays in the book, so it fills up past the limit
        var many = new JsonObject[8193];
        for (int i = 0; i < many.Length; i++)
            many[i] = Flow("p1", "10.0.0.1", 10000 + i, 5, 5);
        var full = f.Feed(Slice(true, [.. many]));
        // the book gave itself up, but this slice's growth stays: the window is not lost
        Assert.Equal((5L * many.Length, 5L * many.Length, many.Length), (full["p1"].Out, full["p1"].In, full["p1"].Flows));
        // a known flow counts whole again, as if never seen
        var grown = f.Feed(Slice(false, Flow("p1", "10.0.0.1", 10000, 5, 5)));
        Assert.Equal((5L, 5L, 1), (grown["p1"].Out, grown["p1"].In, grown["p1"].Flows));
    }

    [Fact]
    public void A_strategy_that_lost_only_its_port_lane_is_told_apart_from_a_fitting_one()
    {
        // two mixed groups (an address and a peer port each); the cap keeps both address lanes but
        // only the first group's peer profile
        static AutoTarget Addr(params byte[] ip) => new() { Addresses = [new IPAddress(ip)], TcpPorts = "443" };
        var peer = new AutoTarget { ByLocalPort = true, UdpPorts = "51820" };
        var s1 = "fragment{tcp:1:True}-| \\/";
        var s2 = "fragment{tcp:2:True}-| \\/";
        var groups = new[]
        {
            new AutoGroup(s1, [], [Addr(1, 2, 3, 4), peer]),
            new AutoGroup(s2, [], [Addr(5, 6, 7, 8), peer]),
        };
        var profiles = AutoPlan.Profiles(groups, maxProfiles: 3);
        Assert.Equal(3, profiles.Count); // both address lanes plus the first peer
        var wanted = new Dictionary<string, List<AutoTarget>> { [s1] = groups[0].Targets.ToList(), [s2] = groups[1].Targets.ToList() };
        var cut = GenevaEngine.CutLanes(wanted, profiles);
        Assert.DoesNotContain(s1, cut);
        Assert.Contains(s2, cut); // the strategy runs for its address, its peer's local port is uncovered
    }
}

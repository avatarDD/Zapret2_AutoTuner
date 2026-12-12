using System.Text.Json.Nodes;
using ZapretAutoTuner.Core.Diagnostics;
using ZapretAutoTuner.Core.Geneva;
using ZapretAutoTuner.Tuning.Geneva;

namespace ZapretAutoTuner.Tuning.Tests;

/// <summary>geneva's search and bypass from the UI's side: the probe answers geneva, progress and results are kept.</summary>
public sealed class GenevaControllerTests
{
    private static ProbeResult Loaded(string host) => new()
    {
        Host = host,
        Address = "192.0.2.1",
        ConnectOk = true,
        TlsOk = true,
        CertValid = true,
        HttpStatus = 200,
        Complete = true,
        BodyBytes = 200_000,
    };

    private static ProbeResult Reset(string host) => new() { Host = host, Address = "192.0.2.1", ConnectOk = true, Error = ProbeError.TlsReset };

    private sealed class Rig
    {
        public FakeGenevaAgent Agent { get; } = new();

        public MemoryGenevaStore Store { get; } = new();

        public List<int> LocalPorts { get; } = [];

        /// <summary>The probe's answer per call: the baseline first.</summary>
        public Func<int, string, ProbeResult> Probe { get; set; } = (n, host) => n == 0 ? Reset(host) : n == 2 ? Loaded(host) : Reset(host);

        public GenevaController Make()
        {
            int calls = 0;
            return new GenevaController(_ => Task.FromResult<IGenevaAgent>(Agent), Store, (host, port, tls, local, _, ct) =>
            {
                lock (LocalPorts)
                    LocalPorts.Add(local);
                return Task.FromResult(Probe(Interlocked.Increment(ref calls) - 1, host));
            });
        }
    }

    private static async Task Until(Func<bool> done)
    {
        for (int i = 0; i < 200 && !done(); i++)
            await Task.Delay(25);
        Assert.True(done());
    }

    [Fact]
    public async Task A_search_probes_every_strategy_from_its_ports_and_keeps_what_loaded()
    {
        var rig = new Rig();
        await using var g = rig.Make();
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);

        // baseline + two strategies, each answered with Geneva's fitness for the probe
        Assert.Equal([-360, -360, 400], rig.Agent.Answers.Select(a => a.Fitness));
        Assert.All(rig.LocalPorts, p => Assert.InRange(p, 30000, 30063));
        Assert.Equal(rig.LocalPorts.Count, rig.LocalPorts.Distinct().Count());
        var start = Assert.Single(rig.Agent.Started);
        Assert.Equal("evolve", start.Mode);
        Assert.Equal("blocked.example", start.Host);

        var s = g.Search;
        Assert.True(s.Blocked);
        Assert.Equal(0, s.Generation);
        Assert.Equal(400, s.BestFitness);
        Assert.Equal("finished", s.Ended?.En);
        Assert.Equal(2, s.Evaluated);
        Assert.Equal(1, s.Succeeded);

        // kept: a new controller (the next start of the program) sees them
        var again = GenevaState.Parse(rig.Store.Json);
        var found = Assert.Single(again.Found);
        Assert.Equal("[TCP:flags:PA]-fragment{tcp:8:True}-| \\/", found.Strategy);
        Assert.Equal("blocked.example", found.Host);
        var progress = again.ProgressOf("blocked.example", 443);
        Assert.NotNull(progress);
        Assert.True(progress.Finished);
        Assert.Equal("blocked.example", again.LastHost);
        Assert.Equal(10, again.Population);
    }

    [Fact]
    public async Task A_baseline_cut_only_when_padded_makes_every_strategy_padded()
    {
        var agent = new FakeGenevaAgent();
        var store = new MemoryGenevaStore();
        var asked = new List<ProbeCriteria>();
        int calls = 0;
        await using var g = new GenevaController(_ => Task.FromResult<IGenevaAgent>(agent), store, (host, port, tls, local, c, ct) =>
        {
            int n = Interlocked.Increment(ref calls) - 1;
            lock (asked)
                asked.Add(c);
            // a small page opens; padded, the flow dies at the 16 KB cut-off — until a strategy (after the baseline) works
            if (c.PadBytes > 0 && n < 3)
                return Task.FromResult(new ProbeResult { Host = host, Address = "192.0.2.1", ConnectOk = true, TlsOk = true, Error = ProbeError.Stalled, StalledAt = 4_000, BytesIn = 4_000, BytesOut = 26_000 });
            return Task.FromResult(Loaded(host) with { BodyBytes = 3_000 });
        });
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);

        // the baseline (plain, then padded) is blocked; the strategies are judged padded
        Assert.Equal(-480, agent.Answers[0].Fitness);
        Assert.Equal(0, asked[0].PadBytes);
        Assert.All(asked.Skip(1), c => Assert.Equal(ProbeCriteria.VolumePad, c.PadBytes));
        Assert.All(asked.Skip(1), c => Assert.Equal(128 * 1024, c.MinBytes));
        Assert.Contains(g.Log, l => l.Contains("обрыв на 16 КБ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Several_workers_are_probed_side_by_side_each_from_its_own_ports()
    {
        var agent = new FakeGenevaAgent();
        agent.Strategies.Add("[TCP:flags:PA]-fragment{tcp:-1:False}-| \\/");
        var store = new MemoryGenevaStore();
        var ports = new List<int>();
        int calls = 0, inFlight = 0, maxInFlight = 0;
        await using var g = new GenevaController(_ => Task.FromResult<IGenevaAgent>(agent), store, async (host, port, tls, local, _, ct) =>
        {
            int n = Interlocked.Increment(ref calls) - 1;
            lock (ports)
                ports.Add(local);
            if (n == 0)
                return Reset(host); // the baseline, alone
            int now = Interlocked.Increment(ref inFlight);
            lock (ports)
                maxInFlight = Math.Max(maxInFlight, now);
            // the probes wait for each other: one at a time would never see two in flight
            for (int i = 0; i < 80 && Volatile.Read(ref maxInFlight) < 2; i++)
                await Task.Delay(25, ct);
            Interlocked.Decrement(ref inFlight);
            return Loaded(host);
        });
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3, Workers = 3 }, default);
        await Until(() => !g.SearchRunning);

        Assert.Equal(3, Assert.Single(agent.Started).Workers);
        Assert.True(maxInFlight >= 2, $"probes in flight at most {maxInFlight}");
        // every strategy got its answer, by its id, and each probe used its worker's block of ports
        Assert.Equal(4, agent.Answers.Count);
        Assert.Equal(agent.Answers.Count, agent.Answers.Select(a => a.Id).Distinct().Count());
        Assert.Contains(ports, p => p is >= 30064 and <= 30127);
        Assert.Contains(ports, p => p is >= 30128 and <= 30191);
        Assert.Equal(3, GenevaState.Parse(store.Json).Found.Count);
        Assert.Equal("finished", g.Search.Ended?.En);
    }

    [Fact]
    public async Task The_search_view_counts_the_strategies_being_checked_at_once()
    {
        var agent = new FakeGenevaAgent();
        agent.Strategies.Add("[TCP:flags:PA]-fragment{tcp:-1:False}-| \\/");
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        await using var g = new GenevaController(_ => Task.FromResult<IGenevaAgent>(agent), new MemoryGenevaStore(), async (host, port, tls, local, _, ct) =>
        {
            if (Interlocked.Increment(ref calls) == 1)
                return Reset(host); // the baseline, alone
            await release.Task.WaitAsync(ct);
            return Loaded(host);
        });
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3, Workers = 3 }, default);

        // the page shows all three workers busy, not one strategy at a time
        await Until(() => g.Search.Probing == 3);
        Assert.Equal(3, g.Search.Workers);
        Assert.Equal(3, Assert.Single(g.Searches).Probing);
        release.SetResult();
        await Until(() => !g.SearchRunning);
        Assert.Equal(0, g.Search.Probing);
    }

    [Fact]
    public async Task The_auto_mode_runs_searches_side_by_side_and_stops_them_one_by_one()
    {
        var rig = new Rig { Probe = (n, host) => Reset(host) };
        rig.Agent.Hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var g = rig.Make();
        var a = await g.StartSearchAsync(new GenevaSearchSettings { Host = "a.example", Population = 10, Generations = 3 }, default, auto: true);
        var b = await g.StartSearchAsync(new GenevaSearchSettings { Host = "b.example", Population = 10, Generations = 3 }, default, auto: true);
        Assert.NotEqual(a, b);
        Assert.Equal(["a.example", "b.example"], g.Searches.Select(x => x.Host));
        Assert.All(g.Searches, x => Assert.True(x.Auto));
        // the user's search goes alone, and one target is searched once
        await Assert.ThrowsAsync<GenevaRefusedException>(() => g.StartSearchAsync(new GenevaSearchSettings { Host = "c.example" }, default));
        await Assert.ThrowsAsync<GenevaRefusedException>(() => g.StartSearchAsync(new GenevaSearchSettings { Host = "a.example" }, default, auto: true));
        Assert.False(g.UserSearchRunning);
        // the page's and MCP's Stop are for the user's searches: the mode's go on
        await g.StopUserSearchesAsync();
        Assert.Equal(2, g.Searches.Count);
        Assert.Empty(rig.Agent.Stopped);
        // each search gets its own baseline answer (the same request id in two searches)
        await Until(() => { lock (rig.Agent.Answers) return rig.Agent.Answers.Count(x => x.Id == 1) == 2; });

        await g.StopSearchAsync(a, default);
        await Until(() => g.Searches.Count == 1);
        Assert.Equal("b.example", Assert.Single(g.Searches).Host);
        Assert.True(g.SearchRunning);
        Assert.Equal([a], rig.Agent.Stopped);

        rig.Agent.Hold.SetResult();
        await Until(() => !g.SearchRunning);
        Assert.Equal("b.example", g.Search.Host);
        Assert.Equal("finished", g.Search.Ended?.En);
    }

    [Fact]
    public void Split_threads_give_each_auto_search_its_share()
    {
        var rig = new Rig();
        var g = rig.Make();
        g.AutoSplit = false;
        g.Workers = 8;
        Assert.Equal((1, 8), (g.AutoSearches, g.AutoWorkers));
        g.AutoSplit = true;
        Assert.Equal((4, 2), (g.AutoSearches, g.AutoWorkers));
        g.Workers = 3;
        Assert.Equal((3, 1), (g.AutoSearches, g.AutoWorkers));
        g.Workers = 1;
        Assert.Equal((1, 1), (g.AutoSearches, g.AutoWorkers));
        Assert.True(GenevaState.Parse(rig.Store.Json).AutoSplit);
    }

    [Fact]
    public void An_older_state_merges_in_without_replacing_anything()
    {
        var t = DateTimeOffset.Parse("2026-11-01T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        var now = new GenevaState
        {
            Found = [new GenevaFoundStrategy { Host = "a.com", Strategy = "S1", Fitness = 300 }],
            Searches = [new GenevaSearchProgress { Host = "a.com", Population = 20 }],
            Auto = new GenevaAutoState { Services = [new() { Key = "web:a.com", Name = "a.com", Strategy = "new" }] },
            Workers = 4,
        };
        var old = new GenevaState
        {
            Found = [new GenevaFoundStrategy { Host = "a.com", Strategy = "S1", Fitness = 390 }, new GenevaFoundStrategy { Host = "b.com", Strategy = "S2", Fitness = 380 }],
            Searches = [new GenevaSearchProgress { Host = "a.com", Population = 40 }, new GenevaSearchProgress { Host = "b.com", Population = 20 }],
            Imported = [new GenevaImportedStrategy { Strategy = "S3", Services = ["c.com"], Imported = t }],
            Auto = new GenevaAutoState { Enabled = true, Services = [new() { Key = "web:a.com", Name = "a.com", Strategy = "old" }, new() { Key = "web:b.com", Name = "b.com" }] },
            Active = new GenevaActiveRun { Strategy = "S2" },
            Workers = 1,
        };
        var m = now.MergedWith(old, t);
        Assert.Equal(["S1", "S2"], m.Found.Select(f => f.Strategy));
        Assert.Equal(390, m.Found[0].Fitness);
        Assert.Equal(20, m.ProgressOf("a.com", 443)!.Population);
        Assert.NotNull(m.ProgressOf("b.com", 443));
        Assert.Equal("S3", Assert.Single(m.Imported).Strategy);
        Assert.Equal("new", m.Auto.Services.Single(s => s.Key == "web:a.com").Strategy);
        Assert.Contains(m.Auto.Services, s => s.Key == "web:b.com");
        Assert.True(m.Auto.Enabled);
        Assert.Equal("S2", m.Active!.Strategy);
        Assert.Equal(4, m.Workers);
    }

    [Fact]
    public void Workers_and_imports_are_kept_and_imports_never_replace()
    {
        var store = new MemoryGenevaStore();
        var g = new GenevaController(_ => throw new InvalidOperationException(), store, (h, p, t, l, _, ct) => Task.FromResult(Reset(h)));
        Assert.Equal(32, g.Workers);
        g.Workers = 4;
        g.Workers = 99;
        Assert.Equal(32, g.Workers);
        Assert.Equal(1, g.Import([new GenevaSharedStrategy { Strategy = "[TCP:flags:PA]-drop-| \\/", Services = ["a.example"] }]));
        Assert.Equal(1, g.Import([
            new GenevaSharedStrategy { Strategy = "[TCP:flags:PA]-drop-| \\/", Services = ["b.example", "A.example"] },
            new GenevaSharedStrategy { Strategy = "[UDP:sport:*]-drop-| \\/" },
        ]));
        var state = GenevaState.Parse(store.Json);
        Assert.Equal(32, state.Workers);
        Assert.Equal(2, state.Imported.Count);
        Assert.Equal(["a.example", "b.example"], state.Imported[0].Services);
        // the starting set comes after the user's imports
        Assert.Equal(state.Imported.Count + GenevaShare.Preset.Count, state.Shared().Count());
        g.RemoveImported("[UDP:sport:*]-drop-| \\/");
        Assert.Single(GenevaState.Parse(store.Json).Imported);
    }

    [Fact]
    public async Task An_open_site_is_not_searched()
    {
        var rig = new Rig { Probe = (n, host) => Loaded(host) };
        await using var g = rig.Make();
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "open.example" }, default);
        await Until(() => !g.SearchRunning);
        Assert.False(g.Search.Blocked);
        Assert.Contains("nothing to search", g.Search.Ended?.En, StringComparison.Ordinal);
        Assert.Single(rig.Agent.Answers);
        Assert.Empty(GenevaState.Parse(rig.Store.Json).Found);
    }

    [Fact]
    public async Task A_probe_that_throws_still_answers_geneva()
    {
        var rig = new Rig { Probe = (n, host) => n == 0 ? Reset(host) : throw new InvalidOperationException("broken probe") };
        await using var g = rig.Make();
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);
        Assert.Equal([-360, -400, -400], rig.Agent.Answers.Select(a => a.Fitness));
        Assert.Contains("broken probe", rig.Agent.Answers[1].Detail, StringComparison.Ordinal);
        Assert.Empty(GenevaState.Parse(rig.Store.Json).Found);
    }

    [Fact]
    public async Task A_stopped_search_can_be_continued()
    {
        var rig = new Rig();
        // the probe never answers until the search is stopped
        var gate = new TaskCompletionSource();
        await using var g = new GenevaController(_ => Task.FromResult<IGenevaAgent>(rig.Agent), rig.Store, async (host, port, tls, local, _, ct) =>
        {
            await gate.Task.WaitAsync(ct);
            return Reset(host);
        });
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await g.StopSearchAsync();
        gate.SetResult();
        await Until(() => !g.SearchRunning);
        Assert.Equal("stopped", g.Search.Ended?.En);
        Assert.True(g.Search.Stopped);
        var p = GenevaState.Parse(rig.Store.Json).ProgressOf("blocked.example", 443);
        Assert.NotNull(p);
        Assert.False(p.Finished);

        // the population of the saved search, whatever the fields say now: geneva refuses a changed one
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 50, Generations = 2, Resume = true }, default);
        Assert.True(rig.Agent.Started[^1].Resume);
        Assert.Equal(10, rig.Agent.Started[^1].Population);
        Assert.Equal(3, rig.Agent.Started[^1].Generations);
        await g.StopSearchAsync();
    }

    [Fact]
    public async Task Busy_local_ports_stop_the_search_instead_of_failing_strategies()
    {
        var rig = new Rig
        {
            Probe = (n, host) => n == 0 ? Reset(host) : new ProbeResult { Host = host, Address = "", Error = ProbeError.Other, ErrorDetail = ProbeDetail.LocalPortPrefix + "30001 AccessDenied" },
        };
        await using var g = rig.Make();
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);
        Assert.Single(rig.Agent.Answers); // the baseline only
        Assert.Contains("local ports", g.Search.Ended?.En, StringComparison.Ordinal);
        Assert.Equal(1 + GenevaController.MaxPortAttempts, rig.LocalPorts.Count);
    }

    [Fact]
    public async Task Busy_refuses_and_one_search_at_a_time()
    {
        var rig = new Rig();
        await using var g = rig.Make();
        g.Busy = () => "protection runs";
        var e = await Assert.ThrowsAsync<GenevaRefusedException>(() => g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example" }, default));
        Assert.Equal("protection runs", e.Message);
        await Assert.ThrowsAsync<GenevaRefusedException>(() => g.StartRunAsync("\\/", "443", false, default));
        Assert.Empty(rig.Agent.Started);
        await Assert.ThrowsAsync<GenevaRefusedException>(() => g.StartSearchAsync(new GenevaSearchSettings { Host = "not a host" }, default));
    }

    [Fact]
    public async Task The_bypass_shows_live_counters_and_comes_back_after_a_restart()
    {
        var rig = new Rig();
        await using (var g = rig.Make())
        {
            await g.StartRunAsync("[TCP:flags:PA]-fragment{tcp:8:True}-| \\/", "443", autoStart: true, default);
            await Until(() => g.Run.Ready);
            Assert.Equal("nft", g.Run.Firewall);
            Assert.Equal(BypassEngine.Geneva, g.Engine);
            var id = rig.Agent.Started[0].Mode == "run" ? "g1" : throw new InvalidOperationException();
            rig.Agent.Push(id, new JsonObject { ["ev"] = "stats", ["uptime_ms"] = 2000, ["pkts_out"] = 100, ["pkts_in"] = 80, ["triggered"] = 5, ["out_trees"] = new JsonArray(new JsonObject { ["tree"] = "[TCP:flags:PA]-fragment{tcp:8:True}-|", ["fired"] = 5 }) });
            rig.Agent.Push(id, new JsonObject { ["ev"] = "stats", ["uptime_ms"] = 4000, ["pkts_out"] = 300, ["pkts_in"] = 180, ["triggered"] = 9 });
            await Until(() => g.Run.Stats?.PktsOut == 300);
            Assert.Equal(100, g.Run.RateOut, 1);
            Assert.Equal([5, 4], g.Run.TriggeredHistory);

            await g.PauseRunAsync(true, default);
            Assert.Equal(["pause"], rig.Agent.Commands);

            // the program closes: the Agent stops geneva; the choice to bring it back stays
        }
        await using (var g = rig.Make())
        {
            Assert.True(await g.RestoreAsync(default));
            Assert.Equal("run", rig.Agent.Started[^1].Mode);
            Assert.Equal("443", rig.Agent.Started[^1].Ports);
            await g.StopRunAsync(forget: true);
            await Until(() => !g.RunRunning);
            Assert.Equal("stopped", g.Run.Ended?.En);
        }
        await using (var g = rig.Make())
        {
            // turned off by the user: it does not come back
            Assert.False(await g.RestoreAsync(default));
        }
    }

    [Fact]
    public async Task A_new_never_touch_list_restarts_the_running_bypass_with_it()
    {
        var rig = new Rig();
        await using var g = rig.Make();
        await g.StartRunAsync("[TCP:flags:PA]-fragment{tcp:8:True}-| \\/", "443", autoStart: true, default);
        await Until(() => g.RunRunning);
        Assert.Empty(rig.Agent.Started[0].ExcludeSubnets);
        // the important list changes nothing for the bypass
        g.Lists = g.Lists with { Important = ["youtube.com"] };
        Assert.Null(g.ListsRestart);
        g.Lists = g.Lists with { Excluded = ["203.0.113.0/24", "vpn.example"] };
        Assert.NotNull(g.ListsRestart);
        await g.ListsRestart!;
        Assert.Equal(["g1"], rig.Agent.Stopped);
        var again = rig.Agent.Started[^1];
        Assert.Equal("run", again.Mode);
        Assert.Equal(["203.0.113.0/24"], again.ExcludeSubnets);
        Assert.Equal(["vpn.example"], again.ExcludeDomains);
        Assert.True(g.RunRunning);
        Assert.True(g.State.Active?.AutoStart);
    }

    [Fact]
    public void A_damaged_state_starts_fresh_and_found_strategies_merge()
    {
        // geneva (its "Авто" mode) is the default engine; a saved choice is kept as it was
        Assert.Equal(BypassEngine.Geneva, GenevaState.Parse("{not json").Engine);
        Assert.Equal(BypassEngine.Nfqws2, GenevaState.Parse(new GenevaState { Engine = BypassEngine.Nfqws2 }.Serialize()).Engine);
        var s = new GenevaState()
            .WithFound([new GenevaFoundStrategy { Host = "a.example", Strategy = "x \\/", Fitness = 300, Runs = 1 }])
            .WithFound([new GenevaFoundStrategy { Host = "A.example", Strategy = "x \\/", Fitness = 390, Runs = 3 }]);
        var f = Assert.Single(s.Found);
        Assert.Equal(390, f.Fitness);
        Assert.Equal(3, f.Runs);
        var round = GenevaState.Parse((s with { Engine = BypassEngine.Geneva }).Serialize());
        Assert.Equal(BypassEngine.Geneva, round.Engine);
        Assert.Single(round.Found);
    }

    [Fact]
    public async Task A_finished_search_opens_what_it_found_in_the_programs_browser_through_a_short_bypass()
    {
        var rig = new Rig();
        await using var g = rig.Make();
        var opened = new List<(string Host, int Port, bool Ready)>();
        g.Browser = new GenevaBrowser(() => true, (host, port, _, address, ct) =>
        {
            // the strategy runs while the page opens
            lock (opened)
                opened.Add((host, port, rig.Agent.Started.Count(r => r.Mode == "run") > rig.Agent.Stopped.Count(id => rig.Agent.Started[int.Parse(id[1..], System.Globalization.CultureInfo.InvariantCulture) - 1].Mode == "run")));
            Assert.Null(address);
            return Task.FromResult<PageLoad?>(new PageLoad { Url = GenevaBrowserCheck.Url(host, port), LoadFired = true });
        });
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);

        var run = Assert.Single(rig.Agent.Started, r => r.Mode == "run");
        Assert.Equal("[TCP:flags:PA]-fragment{tcp:8:True}-| \\/", run.Strategy);
        Assert.Equal("443", run.Ports);
        Assert.StartsWith("geneva-check:", run.Tag, StringComparison.Ordinal);
        Assert.Equal([("blocked.example", 443, true)], opened);
        // the short bypass is gone, the verdict is kept with the strategy, and the page's own bypass never came up
        Assert.Contains("g2", rig.Agent.Stopped);
        Assert.False(g.Run.Running);
        Assert.True(Assert.Single(GenevaState.Parse(rig.Store.Json).Found).Browser);
        Assert.Equal("finished", g.Search.Ended?.En);
    }

    [Fact]
    public async Task A_found_strategy_that_does_not_open_in_the_browser_is_marked()
    {
        var rig = new Rig();
        await using var g = rig.Make();
        g.Browser = new GenevaBrowser(() => true, (host, port, _, _, _) => Task.FromResult<PageLoad?>(new PageLoad { Url = GenevaBrowserCheck.Url(host, port), Error = "net::ERR_CONNECTION_RESET" }));
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);
        Assert.False(Assert.Single(GenevaState.Parse(rig.Store.Json).Found).Browser);
        Assert.Contains(g.Log, l => l.Contains("не открылся во встроенном браузере", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_the_switch_or_the_browser_there_is_no_final_check()
    {
        foreach (var (on, has) in new[] { (false, true), (true, false) })
        {
            var rig = new Rig();
            await using var g = rig.Make();
            int opens = 0;
            g.BrowserCheck = on;
            g.Browser = new GenevaBrowser(() => has, (_, _, _, _, _) =>
            {
                Interlocked.Increment(ref opens);
                return Task.FromResult<PageLoad?>(null);
            });
            await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
            await Until(() => !g.SearchRunning);
            Assert.DoesNotContain(rig.Agent.Started, r => r.Mode == "run");
            Assert.Equal(0, opens);
            Assert.Null(Assert.Single(GenevaState.Parse(rig.Store.Json).Found).Browser);
        }
    }

    [Fact]
    public async Task On_443_the_sites_related_resources_go_through_the_strategy_and_must_load()
    {
        var rig = new Rig();
        await using var g = rig.Make();
        g.Browser = new GenevaBrowser(() => true, (host, port, _, _, _) => Task.FromResult<PageLoad?>(new PageLoad
        {
            Url = GenevaBrowserCheck.Url(host, port),
            LoadFired = true,
            Requests =
            [
                new PageRequest { Url = "https://blocked.example/", ResourceType = "document", Status = 200, Duration = TimeSpan.FromSeconds(1) },
                new PageRequest { Url = "https://video.blocked.example/v.mp4", ResourceType = "media", Error = "net::ERR_CONNECTION_RESET" },
                // another site's resource: its own business, only logged
                new PageRequest { Url = "https://cdn.other.example/app.js", ResourceType = "script", Error = "net::ERR_CONNECTION_RESET" },
            ],
        }));
        await g.StartSearchAsync(new GenevaSearchSettings { Host = "blocked.example", Population = 10, Generations = 3 }, default);
        await Until(() => !g.SearchRunning);
        Assert.False(Assert.Single(GenevaState.Parse(rig.Store.Json).Found).Browser);
        Assert.Contains(g.Log, l => l.Contains("не загрузились связанные ресурсы", StringComparison.Ordinal) && l.Contains("video.blocked.example", StringComparison.Ordinal));
        Assert.Contains(g.Log, l => l.Contains("по ним стратегию не судим", StringComparison.Ordinal) && l.Contains("cdn.other.example", StringComparison.Ordinal));
    }
}

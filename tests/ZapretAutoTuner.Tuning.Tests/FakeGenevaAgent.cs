using System.Runtime.CompilerServices;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using ZapretAutoTuner.Protocol;
using ZapretAutoTuner.Tuning.Geneva;

namespace ZapretAutoTuner.Tuning.Tests;

/// <summary>
/// geneva in the Agent as its protocol describes it: a search asks for the baseline, then for each of
/// <see cref="Strategies"/>, waits for every answer, reports a generation and the result; a run reports ready and then
/// whatever the test pushes. Shared with the MCP tests.
/// </summary>
internal sealed class FakeGenevaAgent : IGenevaAgent
{
    private readonly Dictionary<string, Channel<GenevaOutput>> _streams = [];
    private readonly Dictionary<(string Search, long Id), TaskCompletionSource<int>> _answers = [];
    private readonly Lock _lock = new();
    private int _next;

    public List<string> Strategies { get; } = ["[TCP:flags:PA]-drop-| \\/", "[TCP:flags:PA]-fragment{tcp:8:True}-| \\/"];

    public List<GenevaStartRequest> Started { get; } = [];

    public List<(long Id, int Fitness, string Detail)> Answers { get; } = [];

    public List<string> Commands { get; } = [];

    public List<string> Stopped { get; } = [];

    /// <summary>Searches wait for this after their baseline (tests that see several run at once); null: they go on.</summary>
    public TaskCompletionSource? Hold { get; set; }

    /// <summary>The Agent refuses every start with this text.</summary>
    public string? Refuse { get; set; }

    public Task<GenevaStartReply> StartAsync(GenevaStartRequest request, CancellationToken ct)
    {
        if (Refuse is { } why)
            throw new GenevaRefusedException(why);
        string id;
        var ch = Channel.CreateUnbounded<GenevaOutput>();
        lock (_lock)
        {
            id = "g" + ++_next;
            _streams[id] = ch;
            Started.Add(request);
        }
        if (request.Mode == "evolve")
            _ = Task.Run(() => SearchAsync(id, ch.Writer, request));
        else
        {
            Event(ch.Writer, new JsonObject { ["ev"] = "start", ["proto"] = 1, ["mode"] = "run" });
            Event(ch.Writer, new JsonObject { ["ev"] = "ready", ["backend"] = "nfqueue", ["firewall"] = "nft" });
        }
        return Task.FromResult(new GenevaStartReply { Id = id, Pid = 1000 + _next, Strategy = request.Strategy });
    }

    private static void Event(ChannelWriter<GenevaOutput> w, JsonObject e)
    {
        e["ts"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        w.TryWrite(new GenevaOutput { Event = e.ToJsonString() });
    }

    private async Task<int> AskAsync(string search, ChannelWriter<GenevaOutput> w, long id, string strategy, int worker = 0)
    {
        var tcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_lock)
            _answers[(search, id)] = tcs;
        int from = 30000 + 64 * worker;
        Event(w, new JsonObject { ["ev"] = "eval_request", ["id"] = id, ["strategy"] = strategy, ["run"] = 0, ["lports"] = $"{from}-{from + 63}" });
        return await tcs.Task;
    }

    private async Task SearchAsync(string search, ChannelWriter<GenevaOutput> w, GenevaStartRequest r)
    {
        Event(w, new JsonObject { ["ev"] = "start", ["proto"] = 1, ["mode"] = "evolve", ["population"] = r.Population, ["generations"] = r.Generations, ["resume"] = r.Resume });
        int baseline = await AskAsync(search, w, 1, "");
        Event(w, new JsonObject { ["ev"] = "baseline", ["blocked"] = baseline < 0, ["fitness"] = baseline, ["outcome"] = baseline < 0 ? "reset" : "ok" });
        if (baseline > 0)
        {
            Event(w, new JsonObject { ["ev"] = "exit", ["code"] = 7, ["reason"] = "not_blocked" });
            w.TryWrite(new GenevaOutput { Exited = true, ExitCode = 7 });
            return;
        }
        if (Hold is { } hold)
            await hold.Task;
        var results = new List<(string S, int F)>();
        long id = 2;
        if (r.Workers > 1)
        {
            // geneva_c 1.2: the workers ask at once, each from its own ports, and take the answers in any order
            var asks = Strategies.Select((st, i) => (St: st, Task: AskAsync(search, w, id + i, st, i % r.Workers))).ToList();
            id += asks.Count;
            foreach (var (st, t) in asks)
            {
                int f = await t;
                results.Add((st, f));
                Event(w, new JsonObject { ["ev"] = "eval", ["strategy"] = st, ["fitness"] = f, ["runs"] = 1, ["outcome"] = f > 0 ? "ok" : "failed", ["detail"] = "external" });
            }
        }
        else
        {
            foreach (var s in Strategies)
            {
                int f = await AskAsync(search, w, id++, s);
                results.Add((s, f));
                Event(w, new JsonObject { ["ev"] = "eval", ["strategy"] = s, ["fitness"] = f, ["runs"] = 1, ["outcome"] = f > 0 ? "ok" : "failed", ["detail"] = "external" });
            }
        }
        var best = results.OrderByDescending(x => x.F).First();
        Event(w, new JsonObject { ["ev"] = "generation", ["gen"] = 0, ["unique"] = results.Count, ["evaluated"] = results.Count, ["avg_fitness"] = results.Average(x => x.F), ["best_fitness"] = best.F, ["best"] = best.S });
        Event(w, new JsonObject
        {
            ["ev"] = "result",
            ["stopped"] = false,
            ["best"] = new JsonArray([.. results.Where(x => x.F > 0).Select(x => (JsonNode)new JsonObject { ["strategy"] = x.S, ["avg_fitness"] = x.F, ["runs"] = 1 })]),
        });
        w.TryWrite(new GenevaOutput { Log = "389\t1\t" + best.S });
        Event(w, new JsonObject { ["ev"] = "exit", ["code"] = 0, ["reason"] = "done" });
        w.TryWrite(new GenevaOutput { Exited = true, ExitCode = 0 });
    }

    /// <summary>A stats event (or any other) of the run with this id.</summary>
    public void Push(string id, JsonObject e)
    {
        lock (_lock)
            Event(_streams[id].Writer, e);
    }

    public Task StopAsync(string id, CancellationToken ct)
    {
        Channel<GenevaOutput>? ch;
        lock (_lock)
        {
            Stopped.Add(id);
            _streams.TryGetValue(id, out ch);
            foreach (var a in _answers.Where(x => x.Key.Search == id).Select(x => x.Value))
                a.TrySetCanceled();
        }
        if (ch is not null)
        {
            // as geneva: a search whose input closed fails its evaluation (code 1); a run leaves on the stop command
            bool search = Started[int.Parse(id[1..], System.Globalization.CultureInfo.InvariantCulture) - 1].Mode == "evolve";
            Event(ch.Writer, new JsonObject { ["ev"] = "exit", ["code"] = search ? 1 : 0, ["reason"] = search ? "error" : "control" });
            ch.Writer.TryWrite(new GenevaOutput { Exited = true, ExitCode = search ? 1 : 0 });
        }
        return Task.CompletedTask;
    }

    public async IAsyncEnumerable<GenevaOutput> WatchAsync(string id, [EnumeratorCancellation] CancellationToken ct)
    {
        Channel<GenevaOutput> ch;
        lock (_lock)
            ch = _streams[id];
        await foreach (var o in ch.Reader.ReadAllAsync(ct))
        {
            yield return o;
            if (o.Exited)
                yield break;
        }
    }

    public Task AnswerAsync(string id, long requestId, int fitness, string detail, CancellationToken ct)
    {
        TaskCompletionSource<int>? tcs;
        lock (_lock)
        {
            Answers.Add((requestId, fitness, detail));
            _answers.Remove((id, requestId), out tcs);
        }
        tcs?.TrySetResult(fitness);
        return Task.CompletedTask;
    }

    public Task<GenevaControlReply> ControlAsync(string id, string cmd, string? strategy, CancellationToken ct)
    {
        string json = "{\"ok\":true}";
        lock (_lock)
        {
            Commands.Add(cmd);
            // the engine's stats carry the Agent's per-profile counters; the fake hands over what the test set
            if (cmd == "stats" && id == "engine" && EngineStats is { } es)
                json = es.ToJsonString();
        }
        return Task.FromResult(new GenevaControlReply { Ok = true, Json = json });
    }

    /// <summary>Every "Авто" apply, in order.</summary>
    public List<GenevaAutoApplyRequest> AutoApplied { get; } = [];

    /// <summary>The Agent answers "Авто" applies as a Windows without address filters would.</summary>
    public bool AutoLimited { get; set; }

    /// <summary>Strategies whose group does not start (left out of the reply, as the Agent does).</summary>
    public HashSet<string> AutoRefused { get; } = new(StringComparer.Ordinal);

    /// <summary>geneva_c 2.0: site strategies by name, x-actions.</summary>
    public bool AutoByName { get; set; }

    /// <summary>geneva_c 2.0.2: every group is a profile of one engine process, not a process of its own.</summary>
    public bool AutoEngine { get; set; }

    /// <summary>The engine's answer to <c>stats</c>, with the Agent's per-profile counters (id "engine").</summary>
    public JsonObject? EngineStats { get; set; }

    public Task<GenevaAutoApplyReply> AutoApplyAsync(GenevaAutoApplyRequest request, CancellationToken ct)
    {
        var reply = new GenevaAutoApplyReply { Limited = AutoLimited, ByName = AutoByName, Ext = AutoByName };
        if (AutoByName && request.Hosts.Count > 0)
        {
            reply.Host = new GenevaAutoGroupState { Id = "autohost", Queue = 404, Pid = 1 };
            reply.Host.Requested.AddRange(request.Hosts.Select(h => h.Strategy));
        }
        lock (_lock)
        {
            AutoApplied.Add(request.Clone());
            if (!AutoLimited)
            {
                if (AutoEngine)
                {
                    reply.Engine = true;
                    int n = 0;
                    foreach (var g in request.Groups)
                    {
                        if (AutoRefused.Contains(g.Strategy))
                        {
                            reply.Problems.Add(g.Strategy + ": refused");
                            continue;
                        }
                        // one process: every group shares the id and the first queue, the strategy tells them apart
                        var state = new GenevaAutoGroupState { Strategy = g.Strategy, Id = "engine", Queue = 340, Pid = 1 };
                        state.Requested.Add(g.Strategy);
                        reply.Groups.Add(state);
                        reply.Profiles.Add(new GenevaAutoProfileState { Name = $"p{n++}-s", Strategy = g.Strategy });
                    }
                }
                else
                {
                    int q = 340;
                    foreach (var g in request.Groups)
                    {
                        if (AutoRefused.Contains(g.Strategy))
                        {
                            reply.Problems.Add(g.Strategy + ": refused");
                            continue;
                        }
                        var state = new GenevaAutoGroupState { Strategy = g.Strategy, Id = "auto" + q, Queue = q++, Pid = 1 };
                        state.Requested.Add(g.Strategy);
                        reply.Groups.Add(state);
                    }
                }
            }
        }
        return Task.FromResult(reply);
    }

    public Task<GenevaInfoReply> InfoAsync(CancellationToken ct) => Task.FromResult(new GenevaInfoReply { VersionJson = "{\"version\":\"1.0.0\",\"proto\":1}" });
}

/// <summary>The saved state in memory.</summary>
internal sealed class MemoryGenevaStore : IGenevaStore
{
    public string? Json { get; set; }

    public int Saves { get; private set; }

    public string? Load() => Json;

    public void Save(string json)
    {
        Json = json;
        Saves++;
    }
}

using System.Net;
using System.Text;
using ZapretAutoTuner.Core.Engine;
using ZapretAutoTuner.Core.Geneva;
using ZapretAutoTuner.Core.Geneva.Auto;
using ZapretAutoTuner.Core.Model;
using ZapretAutoTuner.Core.Packets;

namespace ZapretAutoTuner.Core.Tests;

/// <summary>geneva's "Авто" mode (skill geneva, §9): observation, the book's states, what is applied and how.</summary>
public class AutoTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static AutoSample Sample(string key, AutoHealth health, DateTime time, AutoKind kind = AutoKind.Web, L4Kind transport = L4Kind.Tcp,
        string ip = "203.0.113.5", int port = 443, string app = "tls", int localPort = 50000) => new()
        {
            Key = key,
            Kind = kind,
            Transport = transport,
            Name = key,
            Host = kind == AutoKind.Web ? "www.example.com" : null,
            App = app,
            Server = new IPEndPoint(IPAddress.Parse(ip), port),
            LocalPort = localPort,
            Time = time,
            Health = health,
            Why = health == AutoHealth.Ok ? "" : "сброс",
        };

    // ---- observation

    [Fact]
    public void Observer_reads_a_reset_TLS_flow_as_a_failed_site()
    {
        var hello = ClientHelloBuilder.BuildRecord(ClientHelloSpec.Get("chrome141"), new ClientHelloOptions { Sni = "www.example.com" });
        var packets = TestPackets.Capture(
            TestPackets.Tcp("192.168.1.2", 50001, "203.0.113.5", 443, TcpFlags.Syn, 1, 0),
            TestPackets.Tcp("203.0.113.5", 443, "192.168.1.2", 50001, TcpFlags.Syn | TcpFlags.Ack, 100, 2),
            TestPackets.Tcp("192.168.1.2", 50001, "203.0.113.5", 443, TcpFlags.Ack, 2, 101),
            TestPackets.Tcp("192.168.1.2", 50001, "203.0.113.5", 443, TcpFlags.Psh | TcpFlags.Ack, 2, 101, hello),
            TestPackets.Tcp("203.0.113.5", 443, "192.168.1.2", 50001, TcpFlags.Rst, 101, 0, ttl: 250));
        var flows = FlowAnalyzer.Analyze(packets);
        var samples = AutoObserver.Observe(flows, T0.AddSeconds(30));
        var s = Assert.Single(samples);
        Assert.Equal("web:example.com", s.Key);
        Assert.Equal(AutoKind.Web, s.Kind);
        Assert.Equal(AutoHealth.Failed, s.Health);
        Assert.Equal("www.example.com", s.Host);
        // the browser's ClientHello is kept: the trial replays it besides the page load
        Assert.Equal(hello, Assert.Single(s.Replay));
    }

    [Fact]
    public void Observer_skips_the_LAN_and_the_searchs_own_ports()
    {
        var packets = TestPackets.Capture(
            TestPackets.Udp("192.168.1.2", 50002, "192.168.1.1", 53, TestPackets.DnsQuery("example.com")),
            TestPackets.Udp("192.168.1.2", GenevaArgv.LocalPortsBase, "203.0.113.9", 443, [1, 2, 3]));
        Assert.Empty(AutoObserver.Observe(FlowAnalyzer.Analyze(packets), T0.AddSeconds(30)));
    }

    [Fact]
    public void One_datagram_back_is_an_answer_and_one_unanswered_is_not_yet_a_failure()
    {
        var wg = new byte[148];
        wg[0] = 1;
        var answered = TestPackets.Capture(
            TestPackets.Udp("192.168.1.2", 50010, "203.0.113.7", 51820, wg),
            TestPackets.Udp("203.0.113.7", 51820, "192.168.1.2", 50010, new byte[92]));
        Assert.Equal(AutoHealth.Ok, Assert.Single(AutoObserver.Observe(FlowAnalyzer.Analyze(answered), T0.AddSeconds(30))).Health);
        var once = TestPackets.Capture(TestPackets.Udp("192.168.1.2", 50011, "203.0.113.7", 51820, wg));
        Assert.Empty(AutoObserver.Observe(FlowAnalyzer.Analyze(once), T0.AddSeconds(30)));
    }

    [Fact]
    public void Observer_keys_DNS_by_the_resolver_and_keeps_the_query_for_a_replay()
    {
        var packets = TestPackets.Capture(
            TestPackets.Udp("192.168.1.2", 50003, "8.8.8.8", 53, TestPackets.DnsQuery("example.com")),
            TestPackets.Udp("192.168.1.2", 50003, "8.8.8.8", 53, TestPackets.DnsQuery("example.com")));
        var s = Assert.Single(AutoObserver.Observe(FlowAnalyzer.Analyze(packets), T0.AddSeconds(30)));
        Assert.Equal("dns:8.8.8.8", s.Key);
        Assert.Equal(AutoKind.Dns, s.Kind);
        Assert.Equal(AutoHealth.Failed, s.Health);
        Assert.NotEmpty(s.Replay);
    }

    [Fact]
    public void Observer_keys_DHT_by_its_local_port()
    {
        var query = Encoding.ASCII.GetBytes("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe");
        var packets = TestPackets.Capture(TestPackets.Udp("192.168.1.2", 6881, "198.51.100.7", 51413, query));
        var s = Assert.Single(AutoObserver.Observe(FlowAnalyzer.Analyze(packets), T0.AddSeconds(30)));
        Assert.Equal("port:udp:6881", s.Key);
        Assert.Equal(AutoKind.LocalPort, s.Kind);
        Assert.Equal(AutoHealth.Failed, s.Health);
        Assert.Empty(s.Replay);
    }

    [Fact]
    public void OpenVpn_and_DHT_are_told_by_their_first_packet()
    {
        var reset = new byte[14];
        reset[0] = 7 << 3;
        Assert.True(AutoObserver.IsOpenVpn(reset, tcp: false));
        var tcp = new byte[16];
        tcp[1] = 14;
        tcp[2] = 7 << 3;
        Assert.True(AutoObserver.IsOpenVpn(tcp, tcp: true));
        reset[0] = (7 << 3) | 1;
        Assert.False(AutoObserver.IsOpenVpn(reset, tcp: false));
        Assert.True(AutoObserver.IsDht("d1:rd2:id20:abcdefghij0123456789e1:t2:aa1:y1:re"u8));
        Assert.False(AutoObserver.IsDht("GET / HTTP/1.1\r\n\r\n"u8));
    }

    [Fact]
    public void WireGuard_and_ICE_checks_are_not_replayed()
    {
        Assert.False(AutoObserver.CanReplay("wireguard", AppProtocol.WireGuard, [[1, 0, 0, 0]]));
        Assert.True(AutoObserver.CanReplay("openvpn", AppProtocol.Unknown, [[0x38, 1, 2]]));
        Assert.True(AutoObserver.CanReplay("stun", AppProtocol.Stun, [TestPackets.Stun()]));
        Assert.False(AutoObserver.CanReplay("udp", AppProtocol.Unknown, []));
    }

    [Fact]
    public void Plain_and_unknown_payloads_are_neither_kept_nor_replayed()
    {
        // a plain HTTP request carries cookies, an unknown protocol may log in: only handshakes are sent again
        Assert.False(AutoObserver.CanReplay("http", AppProtocol.Http, ["GET / HTTP/1.1\r\nCookie: s=1\r\n\r\n"u8.ToArray()]));
        Assert.False(AutoObserver.CanReplay("tcp", AppProtocol.Unknown, [[1, 2, 3]]));
        Assert.False(AutoObserver.CanReplay("udp", AppProtocol.Unknown, [[1, 2, 3]]));
        Assert.True(AutoObserver.CanReplay("dns", AppProtocol.Dns, [TestPackets.DnsQuery("example.com")]));
    }

    // ---- the book

    [Fact]
    public void Three_failures_without_a_success_make_a_suspect_and_the_probe_decides()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0), Sample("web:a.com", AutoHealth.Failed, T0.AddSeconds(1))], T0.AddSeconds(2));
        book.Evaluate(T0.AddSeconds(2));
        Assert.Equal(AutoStatus.Watching, book.Find("web:a.com")!.Status);

        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0.AddSeconds(3))], T0.AddSeconds(4));
        book.Evaluate(T0.AddSeconds(4));
        Assert.Equal(AutoStatus.Suspected, book.Find("web:a.com")!.Status);
        Assert.Equal("web:a.com", book.NextToConfirm(T0.AddSeconds(4))!.Key);

        book.Confirmed("web:a.com", AutoConfirm.Blocked, T0.AddSeconds(5));
        Assert.Equal(AutoStatus.Blocked, book.Find("web:a.com")!.Status);
        Assert.Equal("web:a.com", book.NextToSearch(T0.AddSeconds(5))!.Key);
    }

    [Fact]
    public void One_success_in_the_window_is_not_a_block()
    {
        var book = new AutoBook();
        book.Feed([.. Enumerable.Range(0, 5).Select(i => Sample("web:a.com", AutoHealth.Failed, T0.AddSeconds(i))), Sample("web:a.com", AutoHealth.Ok, T0.AddSeconds(6))], T0.AddSeconds(7));
        book.Evaluate(T0.AddSeconds(7));
        Assert.Equal(AutoStatus.Watching, book.Find("web:a.com")!.Status);
    }

    [Fact]
    public void An_open_site_waits_an_hour_and_an_address_block_six()
    {
        var book = new AutoBook();
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:a.com", AutoHealth.Failed, T0.AddSeconds(i))),
            .. Enumerable.Range(0, 3).Select(i => Sample("web:b.com", AutoHealth.NoConnection, T0.AddSeconds(i), ip: "203.0.113.6"))], T0.AddSeconds(3));
        book.Evaluate(T0.AddSeconds(3));
        book.Confirmed("web:a.com", AutoConfirm.NotBlocked, T0.AddSeconds(4));
        book.Confirmed("web:b.com", AutoConfirm.IpBlocked, T0.AddSeconds(4));
        Assert.Equal(AutoStatus.NotBlocked, book.Find("web:a.com")!.Status);
        Assert.Equal(T0.AddSeconds(4) + AutoRules.NotBlockedPause, book.Find("web:a.com")!.NextCheck);
        Assert.Equal(AutoStatus.IpBlocked, book.Find("web:b.com")!.Status);
        Assert.Equal(T0.AddSeconds(4) + AutoRules.IpBlockedPause, book.Find("web:b.com")!.NextCheck);
        Assert.Null(book.NextToSearch(T0.AddHours(1)));
    }

    [Fact]
    public void QUIC_failing_while_TCP_works_is_a_fallback()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Ok, T0),
            Sample("quic:a.com", AutoHealth.Failed, T0, AutoKind.Quic, L4Kind.Udp, app: "quic"),
            Sample("quic:a.com", AutoHealth.Failed, T0.AddSeconds(1), AutoKind.Quic, L4Kind.Udp, app: "quic")], T0.AddSeconds(2));
        book.Evaluate(T0.AddSeconds(2));
        Assert.Equal(AutoStatus.Fallback, book.Find("quic:a.com")!.Status);
        Assert.Null(book.NextToConfirm(T0.AddSeconds(2)));
    }

    [Fact]
    public void A_service_without_a_probe_is_blocked_after_two_unknown_checks()
    {
        var book = new AutoBook();
        DateTime t = T0;
        void Fail(int n)
        {
            for (int i = 0; i < n; i++)
            {
                t = t.AddSeconds(1);
                book.Feed([Sample("ep:wireguard:udp:203.0.113.7:51820", AutoHealth.Failed, t, AutoKind.Endpoint, L4Kind.Udp, "203.0.113.7", 51820, "wireguard")], t);
            }
            book.Evaluate(t);
        }
        Fail(2);
        Assert.Equal(AutoStatus.Suspected, book.Find("ep:wireguard:udp:203.0.113.7:51820")!.Status);
        Assert.Equal("", book.Confirmed("ep:wireguard:udp:203.0.113.7:51820", AutoConfirm.Unknown, t));
        Assert.Equal(AutoStatus.Suspected, book.Find("ep:wireguard:udp:203.0.113.7:51820")!.Status);
        Fail(1);
        book.Confirmed("ep:wireguard:udp:203.0.113.7:51820", AutoConfirm.Unknown, t.AddMinutes(1));
        Assert.Equal(AutoStatus.Blocked, book.Find("ep:wireguard:udp:203.0.113.7:51820")!.Status);
    }

    [Fact]
    public void An_applied_strategy_that_fails_again_is_degraded_then_searched_again()
    {
        var book = new AutoBook();
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:a.com", AutoHealth.Failed, T0.AddSeconds(i)))], T0.AddSeconds(3));
        book.Evaluate(T0.AddSeconds(3));
        book.Confirmed("web:a.com", AutoConfirm.Blocked, T0.AddSeconds(4));
        book.Searching("web:a.com", T0.AddSeconds(5));
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, T0.AddSeconds(6));
        Assert.True(book.Find("web:a.com")!.IsActive);

        var t = T0.AddMinutes(1);
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:a.com", AutoHealth.Failed, t.AddSeconds(i)))], t.AddSeconds(3));
        book.Evaluate(t.AddSeconds(3));
        var s = book.Find("web:a.com")!;
        Assert.Equal(AutoStatus.Degraded, s.Status);
        Assert.True(s.IsActive);

        book.Confirmed("web:a.com", AutoConfirm.Blocked, t.AddSeconds(4));
        Assert.Equal(AutoStatus.Blocked, s.Status);
        Assert.False(s.IsActive);
    }

    private static AutoBook AppliedSite(out AutoService s, DateTime at)
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, at)], at);
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, at);
        s = book.Find("web:a.com")!;
        return book;
    }

    [Fact]
    public void A_weakened_strategy_is_checked_although_some_connections_still_pass()
    {
        var book = AppliedSite(out var s, T0);
        var t = T0.AddMinutes(1);
        // two of five fail: a bad network, not a weakened bypass
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:a.com", AutoHealth.Ok, t.AddSeconds(i))),
            .. Enumerable.Range(3, 2).Select(i => Sample("web:a.com", AutoHealth.Failed, t.AddSeconds(i)))], t.AddSeconds(5));
        book.Evaluate(t.AddSeconds(5));
        Assert.Equal(AutoStatus.Applied, s.Status);

        // six of nine fail: the old rule ("not one success") would keep it for good
        book.Feed([.. Enumerable.Range(10, 4).Select(i => Sample("web:a.com", AutoHealth.Failed, t.AddSeconds(i)))], t.AddSeconds(15));
        var log = book.Evaluate(t.AddSeconds(15));
        Assert.Equal(AutoStatus.Degraded, s.Status);
        Assert.StartsWith("обход ослаб: не прошли 6 из 9", s.Why, StringComparison.Ordinal);
        Assert.Contains(log, l => l.Contains("обход ослаб", StringComparison.Ordinal));
        Assert.Same(s, book.NextToConfirm(t.AddSeconds(16)));
    }

    [Fact]
    public void A_pinned_weakened_strategy_only_warns()
    {
        var book = AppliedSite(out var s, T0);
        book.Pin("web:a.com", true);
        var t = T0.AddMinutes(1);
        book.Feed([.. Enumerable.Range(0, 6).Select(i => Sample("web:a.com", AutoHealth.Failed, t.AddSeconds(i))),
            Sample("web:a.com", AutoHealth.Ok, t.AddSeconds(7))], t.AddSeconds(8));
        book.Evaluate(t.AddSeconds(8));
        Assert.Equal(AutoStatus.Applied, s.Status);
        Assert.StartsWith("закреплена", s.Why, StringComparison.Ordinal);
    }

    [Fact]
    public void An_applied_strategy_is_checked_routinely_while_the_service_is_used()
    {
        var book = AppliedSite(out var s, T0);
        // not before its time
        Assert.Null(book.NextRoutineCheck(T0.AddMinutes(29)));
        var t = T0 + AutoRules.RoutineCheck;
        // not used for a while: nothing to check
        Assert.Null(book.NextRoutineCheck(t.AddMinutes(1)));
        book.Feed([Sample("web:a.com", AutoHealth.Ok, t)], t);
        Assert.Same(s, book.NextRoutineCheck(t.AddMinutes(1)));
        // a search on its addresses holds them: not now
        Assert.Null(book.NextRoutineCheck(t.AddMinutes(1), _ => false));

        // passed: the next one in half an hour
        Assert.Equal("", book.RoutineChecked("web:a.com", AutoCandidates.Tcp[0], true, t.AddMinutes(1)));
        Assert.Equal(AutoStatus.Applied, s.Status);
        Assert.Null(book.NextRoutineCheck(t.AddMinutes(2)));

        // failed: degraded, and the probe with the bypass decides once more
        book.Feed([Sample("web:a.com", AutoHealth.Ok, t.AddMinutes(30))], t.AddMinutes(30));
        var u = t.AddMinutes(1) + AutoRules.RoutineCheck;
        Assert.Same(s, book.NextRoutineCheck(u));
        // the verdict on a strategy replaced meanwhile says nothing
        Assert.Equal("", book.RoutineChecked("web:a.com", AutoCandidates.Tcp[1], false, u));
        Assert.Equal(AutoStatus.Applied, s.Status);
        Assert.Contains("плановая проверка", book.RoutineChecked("web:a.com", AutoCandidates.Tcp[0], false, u), StringComparison.Ordinal);
        Assert.Equal(AutoStatus.Degraded, s.Status);
        Assert.Same(s, book.NextToConfirm(u));
        Assert.Contains("оставляю", book.Confirmed("web:a.com", AutoConfirm.NotBlocked, u.AddSeconds(30)), StringComparison.Ordinal);
        Assert.Equal(AutoStatus.Applied, s.Status);
    }

    [Fact]
    public void An_important_service_failing_with_its_bypass_is_checked_at_once_and_first()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:youtube.com", AutoHealth.Failed, T0), Sample("web:a.com", AutoHealth.Failed, T0)], T0);
        book.Applied("web:youtube.com", AutoCandidates.Tcp[0], 400, T0);
        book.Applied("web:a.com", AutoCandidates.Tcp[1], 400, T0);
        var yt = book.Find("web:youtube.com")!;
        var a = book.Find("web:a.com")!;
        Assert.Equal(AutoPriority.Important, yt.Priority);
        Assert.Equal(AutoPriority.Normal, a.Priority);

        // stalls among many passing flows: too few for "weakened" (6 and at least as many as the successes)
        var t = T0.AddMinutes(6);
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:youtube.com", AutoHealth.Failed, t.AddSeconds(i))),
            .. Enumerable.Range(3, 10).Select(i => Sample("web:youtube.com", AutoHealth.Ok, t.AddSeconds(i))),
            .. Enumerable.Range(0, 3).Select(i => Sample("web:a.com", AutoHealth.Failed, t.AddSeconds(i))),
            .. Enumerable.Range(3, 10).Select(i => Sample("web:a.com", AutoHealth.Ok, t.AddSeconds(i)))], t.AddSeconds(15));
        book.Evaluate(t.AddSeconds(15));
        Assert.Equal(AutoStatus.Applied, yt.Status);
        Assert.Equal((3, 10), AutoBook.SinceChecked(yt, t.AddSeconds(15)));

        // the important one does not wait for the half-hour turn; the other one does
        Assert.True(AutoBook.Troubled(yt, t.AddSeconds(16)));
        Assert.False(AutoBook.Troubled(a, t.AddSeconds(16)));
        Assert.Same(yt, book.NextRoutineCheck(t.AddSeconds(16)));
        Assert.Null(book.NextRoutineCheck(t.AddSeconds(16), x => x != yt));

        // three stalls among a hundred passing flows: noise, not trouble
        var busy = book.Find("web:youtube.com")!.Clone();
        busy.Oks.AddRange(Enumerable.Range(0, 30).Select(i => t.AddSeconds(i)));
        Assert.False(AutoBook.Troubled(busy, t.AddSeconds(16)));
        // nor failures older than the window, when the service went quiet
        Assert.False(AutoBook.Troubled(yt, t + AutoRules.Window + TimeSpan.FromMinutes(1)));

        // checked and passed: the same failures do not call for it again, and new ones wait TroubleRecheck
        var c = t.AddSeconds(20);
        Assert.Equal("", book.RoutineChecked("web:youtube.com", AutoCandidates.Tcp[0], true, c));
        Assert.Equal((0, 0), AutoBook.SinceChecked(yt, c));
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:youtube.com", AutoHealth.Failed, c.AddSeconds(30 + i)))], c.AddMinutes(1));
        Assert.False(AutoBook.Troubled(yt, c.AddMinutes(1)));
        Assert.Null(book.NextRoutineCheck(c.AddMinutes(1)));
        Assert.True(AutoBook.Troubled(yt, c + AutoRules.TroubleRecheck));

        // failed: degraded, and its probe with the bypass comes before a less important suspicion
        Assert.Contains("плановая проверка", book.RoutineChecked("web:youtube.com", AutoCandidates.Tcp[0], false, c + AutoRules.TroubleRecheck), StringComparison.Ordinal);
        Assert.Equal(AutoStatus.Degraded, yt.Status);
        Assert.Same(yt, book.NextToConfirm(c + AutoRules.TroubleRecheck));
    }

    [Fact]
    public void A_pinned_important_strategy_is_never_troubled()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:youtube.com", AutoHealth.Failed, T0)], T0);
        book.Applied("web:youtube.com", AutoCandidates.Tcp[0], 400, T0);
        book.Pin("web:youtube.com", true);
        var t = T0.AddMinutes(6);
        book.Feed([.. Enumerable.Range(0, 3).Select(i => Sample("web:youtube.com", AutoHealth.Failed, t.AddSeconds(i)))], t.AddSeconds(5));
        Assert.False(AutoBook.Troubled(book.Find("web:youtube.com")!, t.AddSeconds(5)));
        Assert.Null(book.NextRoutineCheck(t.AddSeconds(5)));
    }

    [Fact]
    public void A_pinned_strategy_is_not_checked_routinely()
    {
        var book = AppliedSite(out _, T0);
        book.Pin("web:a.com", true);
        var t = T0 + AutoRules.RoutineCheck;
        book.Feed([Sample("web:a.com", AutoHealth.Ok, t)], t);
        Assert.Null(book.NextRoutineCheck(t.AddMinutes(1)));
    }

    [Fact]
    public void A_search_that_found_nothing_backs_off_doubling_up_to_a_day()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0)], T0);
        var s = book.Find("web:a.com")!;
        var pauses = new List<TimeSpan>();
        for (int i = 0; i < 7; i++)
        {
            book.NotFound("web:a.com", T0, cooldown: true);
            pauses.Add(s.NextCheck!.Value - T0);
        }
        Assert.Equal([1, 2, 4, 8, 16, 24, 24], pauses.Select(p => (int)p.TotalHours));
        book.Evaluate(T0.AddHours(25));
        Assert.Equal(AutoStatus.Blocked, s.Status);
    }

    [Fact]
    public void Without_the_cooldown_every_failed_search_retries_within_a_quarter()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0), Sample("web:b.com", AutoHealth.Failed, T0)], T0);
        var a = book.Find("web:a.com")!;
        var b = book.Find("web:b.com")!;
        // the checkbox off (zapret-gui v0.27.00): every service, however many attempts it already had
        for (int i = 0; i < 3; i++)
            book.NotFound("web:a.com", T0, cooldown: false);
        Assert.Equal(AutoRules.RetryPauseFlat, a.NextCheck!.Value - T0);
        Assert.Contains("15 мин", a.Why, StringComparison.Ordinal);
        // an important one still waits its flat half hour: important services never lean on the cooldown
        book.SetUserPriority("web:b.com", AutoUserPriority.Important);
        book.NotFound("web:b.com", T0, cooldown: false);
        Assert.Equal(AutoRules.RetryPauseImportant, b.NextCheck!.Value - T0);
        Assert.Contains("30 мин", b.Why, StringComparison.Ordinal);
        // with the cooldown on the important pause stays flat while the ordinary one grows
        book.NotFound("web:b.com", T0, cooldown: true);
        Assert.Equal(AutoRules.RetryPauseImportant, b.NextCheck!.Value - T0);
        book.NotFound("web:a.com", T0, cooldown: true);
        Assert.Equal(8, (int)(a.NextCheck!.Value - T0).TotalHours);
        Assert.Contains("8 ч", a.Why, StringComparison.Ordinal);
    }

    [Fact]
    public void Reset_forgets_the_strategy()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0)], T0);
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, T0);
        book.Reset("web:a.com", T0.AddSeconds(1));
        var s = book.Find("web:a.com")!;
        Assert.Equal(AutoStatus.Watching, s.Status);
        Assert.Null(s.Strategy);
        Assert.False(s.IsActive);
    }

    [Fact]
    public void A_search_cut_by_a_power_loss_is_searched_again_after_the_restart()
    {
        // the state is saved on every transition: the last save before the power went off says "searching"
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0)], T0);
        book.Confirmed("web:a.com", AutoConfirm.Blocked, T0);
        book.Searching("web:a.com", T0.AddSeconds(1));
        var saved = book.Snapshot();
        Assert.Equal(AutoStatus.Searching, Assert.Single(saved).Status);

        var restarted = new AutoBook(saved);
        var s = restarted.Find("web:a.com")!;
        Assert.Equal(AutoStatus.Blocked, s.Status);
        Assert.Equal("подбор прерван, продолжу", s.Why);
        Assert.Same(s, restarted.NextToSearch(T0.AddMinutes(1)));
    }

    // ---- what is applied

    [Fact]
    public void Groups_join_services_of_one_strategy_and_the_trial_comes_first()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Ok, T0), Sample("web:b.com", AutoHealth.Ok, T0, ip: "203.0.113.6"),
            Sample("dns:8.8.8.8", AutoHealth.Failed, T0, AutoKind.Dns, L4Kind.Udp, "8.8.8.8", 53, "dns")], T0);
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, T0);
        book.Applied("web:b.com", AutoCandidates.Tcp[0], 400, T0);
        var groups = AutoPlan.Groups(book.Services, (book.Find("dns:8.8.8.8")!, AutoCandidates.Dns[0]));
        Assert.Equal(2, groups.Count);
        Assert.Equal(AutoCandidates.Dns[0], groups[0].Strategy);
        Assert.Equal("53", groups[0].Targets[0].TcpPorts);
        Assert.Equal("53", groups[0].Targets[0].UdpPorts);
        Assert.Equal(["web:a.com", "web:b.com"], groups[1].Services.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Strategies_over_the_limit_are_named_as_left_out_and_the_trial_keeps_its_place()
    {
        // three working strategies on three addresses, room for two: the third runs nowhere and must be named
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Ok, T0), Sample("web:b.com", AutoHealth.Ok, T0, ip: "203.0.113.6"),
            Sample("web:c.com", AutoHealth.Ok, T0, ip: "203.0.113.7"), Sample("web:d.com", AutoHealth.Failed, T0, ip: "203.0.113.8")], T0);
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, T0);
        book.Applied("web:b.com", AutoCandidates.Tcp[0], 400, T0);
        book.Applied("web:c.com", AutoCandidates.Tcp[1], 400, T0);
        List<string> left = [];
        var groups = AutoPlan.Groups(book.Services, [], null, left, maxGroups: 1);
        Assert.Equal(["web:a.com", "web:b.com"], Assert.Single(groups).Services.Order(StringComparer.Ordinal));
        Assert.Equal(["web:c.com"], left);

        // a trial always gets its place; the working groups give way
        left.Clear();
        groups = AutoPlan.Groups(book.Services, [(book.Find("web:d.com")!, AutoCandidates.Tcp[2])], null, left, maxGroups: 2);
        Assert.Equal(2, groups.Count);
        Assert.Equal(AutoCandidates.Tcp[2], groups[0].Strategy);
        Assert.Equal(["web:c.com"], left);

        // the default leaves room for 16
        left.Clear();
        Assert.Equal(2, AutoPlan.Groups(book.Services, [], null, left).Count);
        Assert.Empty(left);
    }

    [Fact]
    public void Every_trial_gets_a_group_even_over_the_limit()
    {
        // four searches in parallel and room for two: a trial without a group would fail every strategy it tries
        var book = new AutoBook();
        var ips = new[] { "203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8", "203.0.113.9" };
        book.Feed([.. ips.Select((ip, i) => Sample($"web:s{i}.com", AutoHealth.Failed, T0, ip: ip))], T0);
        book.Applied("web:s4.com", AutoCandidates.Tcp[0], 400, T0);
        List<string> left = [];
        var groups = AutoPlan.Groups(book.Services,
            [.. Enumerable.Range(0, 4).Select(i => (book.Find($"web:s{i}.com")!, AutoCandidates.Tcp[i + 1]))], null, left, maxGroups: 2);
        Assert.Equal(4, groups.Count);
        Assert.Equal(["web:s4.com"], left);
    }

    [Fact]
    public void The_engines_groups_go_past_the_queues_limit()
    {
        // 70 working strategies with an address each: the engine's profiles (maxGroups 200) keep them all, the
        // older per-strategy queues (the ceiling of 64) would have cut at 64 whatever the caller asked
        var book = new AutoBook();
        book.Feed([.. Enumerable.Range(0, 70).Select(i => Sample($"web:s{i}.com", AutoHealth.Failed, T0, ip: $"203.0.113.{5 + i}"))], T0);
        for (int i = 0; i < 70; i++)
            book.Applied($"web:s{i}.com", $"[TCP:flags:PA]-fake{i}-| \\/", 400, T0);
        List<string> left = [];
        var groups = AutoPlan.Groups(book.Services, [], null, left, maxGroups: AutoRules.MaxProfiles);
        Assert.Equal(70, groups.Count);
        Assert.Empty(left);
        // past the queues' 64 nothing more fits, trials included: the mode's own ceiling, not the user's setting
        left.Clear();
        groups = AutoPlan.Groups(book.Services, [], null, left, maxGroups: AutoRules.MaxGroupsLimit);
        Assert.Equal(64, groups.Count);
        Assert.Equal(6, left.Count);
    }

    [Fact]
    public void A_strategy_left_without_a_group_is_not_judged()
    {
        // its bypass is not running: its failing flows say nothing about the strategy
        var book = AppliedSite(out var s, T0);
        book.LeftOut = new HashSet<string>(StringComparer.Ordinal) { "web:a.com" };
        var t = T0.AddMinutes(1);
        book.Feed([.. Enumerable.Range(0, 10).Select(i => Sample("web:a.com", AutoHealth.Failed, t.AddSeconds(i)))], t.AddSeconds(10));
        book.Evaluate(t.AddSeconds(10));
        Assert.Equal(AutoStatus.Applied, s.Status);
        // long after: the routine check and the detector would take it if it ran
        var late = t + AutoRules.RoutineCheck + AutoRules.DetectorHold;
        book.Feed([Sample("web:a.com", AutoHealth.Ok, late)], late);
        Assert.Null(book.NextRoutineCheck(late));
        Assert.Empty(book.Detect("host", "a.com", AutoRules.DetectorClasses.First(), late));
        book.LeftOut = new HashSet<string>(StringComparer.Ordinal);
        Assert.Same(s, book.NextRoutineCheck(late));
        book.LeftOut = new HashSet<string>(StringComparer.Ordinal) { "web:a.com" };

        // back in a group: only what happens from then on counts
        book.LeftOut = new HashSet<string>(StringComparer.Ordinal);
        book.Evaluate(t.AddSeconds(20));
        Assert.Equal(AutoStatus.Applied, s.Status);
    }

    [Fact]
    public void A_server_that_does_not_answer_with_the_bypass_keeps_the_strategy_for_a_while()
    {
        var book = AppliedSite(out var s, T0);
        var t = T0 + AutoRules.RoutineCheck;
        book.Feed([Sample("web:a.com", AutoHealth.Ok, t)], t);
        book.RoutineChecked("web:a.com", AutoCandidates.Tcp[0], false, t);
        Assert.Equal(AutoStatus.Degraded, s.Status);
        for (int i = 1; i < AutoRules.TimeoutsToDrop; i++)
        {
            Assert.Contains("оставляю", book.Confirmed("web:a.com", AutoConfirm.IpBlocked, t), StringComparison.Ordinal);
            Assert.Equal(AutoStatus.Degraded, s.Status);
            Assert.True(s.IsActive);
            Assert.Null(book.NextToConfirm(t.AddMinutes(1)));
            t += AutoRules.TimeoutRecheck;
            Assert.Same(s, book.NextToConfirm(t));
        }
        // still no answer: an address block after all
        book.Confirmed("web:a.com", AutoConfirm.IpBlocked, t);
        Assert.Equal(AutoStatus.IpBlocked, s.Status);
        Assert.Equal(0, s.Timeouts);
    }

    [Fact]
    public void A_pinned_strategy_stays_applied_when_its_server_does_not_answer()
    {
        var book = AppliedSite(out var s, T0);
        book.Pin("web:a.com", true);
        var t = T0.AddMinutes(1);
        book.CheckNow("web:a.com", t);
        Assert.Equal(AutoStatus.Degraded, s.Status);
        Assert.Contains("закреплена", book.Confirmed("web:a.com", AutoConfirm.IpBlocked, t), StringComparison.Ordinal);
        Assert.Equal(AutoStatus.Applied, s.Status);
        Assert.Equal(0, s.Timeouts);
    }

    [Fact]
    public void Group_queues_skip_the_name_based_process_and_the_detector()
    {
        var queues = Enumerable.Range(0, AutoRules.MaxGroupsLimit).Select(AutoRules.GroupQueue).ToList();
        Assert.Equal(340, queues[0]);
        Assert.Equal(341, queues[1]);
        Assert.Equal(403, queues[^1]);
        Assert.Equal(queues.Count, queues.Distinct().Count());
        Assert.DoesNotContain(AutoRules.HostQueue, queues);
        Assert.DoesNotContain(AutoRules.ObserveQueue, queues);
        // behind the groups' range: the name-based process and the detector
        Assert.Equal(404, AutoRules.HostQueue);
        Assert.Equal(405, AutoRules.ObserveQueue);
        // no queue past the range: the caller reports no free queue
        Assert.Equal(0, AutoRules.GroupQueue(AutoRules.MaxGroupsLimit));
        Assert.Equal(0, AutoRules.GroupQueue(-1));
    }

    [Fact]
    public void Profiles_split_address_and_port_targets_of_one_strategy()
    {
        var web = new AutoTarget { Addresses = [IPAddress.Parse("203.0.113.1")], TcpPorts = "443" };
        var peer = new AutoTarget { ByLocalPort = true, TcpPorts = "6881" };
        var groups = new List<AutoGroup> { new("[TCP:flags:PA]-fragment{tcp:34}-|", ["web:a.com", "p2p:x"], [web, peer]) };
        var profiles = AutoPlan.Profiles(groups);
        Assert.Equal(2, profiles.Count);
        // the address profile first, the peer second
        Assert.Single(profiles[0].Targets);
        Assert.False(profiles[0].PortOnly);
        Assert.Equal([IPAddress.Parse("203.0.113.1")], profiles[0].Addresses);
        Assert.Equal("443", profiles[0].TcpPorts);
        Assert.Equal("", profiles[0].UdpPorts);
        Assert.True(profiles[1].PortOnly);
        Assert.Empty(profiles[1].Addresses);
        // a local port is the client's: it never lands in the profile's port filter
        Assert.Equal("", profiles[1].TcpPorts);
        Assert.Equal("tcp", profiles[1].PortProto);
        // the name carries the place, transport, kind and the strategy's head
        Assert.StartsWith("p1-tcp-", profiles[0].Name);
        Assert.Contains("fragment_tcp_34", profiles[0].Name);
        Assert.StartsWith("p2-tcp-peer-", profiles[1].Name);
        // one strategy, one peer: nothing to split
        Assert.Single(AutoPlan.Profiles(new List<AutoGroup> { new("[TCP:flags:PA]-fragment{tcp:34}-|", ["web:a.com"], [web]) }));
        Assert.Single(AutoPlan.Profiles(new List<AutoGroup> { new("[TCP:flags:PA]-fragment{tcp:34}-|", ["p2p:x"], [peer]) }));
        Assert.Empty(AutoPlan.Profiles(new List<AutoGroup> { new("[TCP:flags:PA]-fragment{tcp:34}-|", ["web:a.com"], []) }));
    }

    [Fact]
    public void Profile_names_are_one_ascii_word_and_udp_profiles_say_so()
    {
        Assert.StartsWith("p1-udp", AutoPlan.ProfileName("[UDP:dport:443]-fake{ttl=1}-|", 1, udp: true));
        Assert.StartsWith("p12-tcp-peer-", AutoPlan.ProfileName("[TCP:flags:PA]-fake{ttl=1}-|", 12, udp: false, kind: "peer"));
        // spaces and brackets cannot break the ini's section name; 40 characters of the strategy at most
        var longName = AutoPlan.ProfileName("[TCP:flags:PA]-x fake{ttl=1}-| " + new string('a', 60), 1, udp: false);
        Assert.DoesNotContain(' ', longName);
        Assert.DoesNotContain(']', longName);
        Assert.True(longName.Length <= 60);
        // a strategy of nothing printable at all still names the profile
        Assert.EndsWith("-s", AutoPlan.ProfileName("///", 1, udp: false));
    }

    [Fact]
    public void Profile_ini_uses_port_filters_ipset_files_and_strategy_files()
    {
        static AutoTarget Target(bool peer = false, string tcp = "443", string udp = "") =>
            peer ? new AutoTarget { ByLocalPort = true, TcpPorts = tcp, UdpPorts = udp } :
                new AutoTarget { Addresses = [IPAddress.Parse("203.0.113.4")], TcpPorts = tcp, UdpPorts = udp };
        var groups = new List<AutoGroup>
        {
            new("[TCP:flags:PA]-fragment{tcp:34}-|", ["web:a.com"], [Target()]),
            new("[UDP:dport:443]-fake{ttl=1}-|", ["quic:b.com"], [Target(tcp: "", udp: "443"), Target(peer: true, tcp: "", udp: "443")]),
        };
        var profiles = AutoPlan.Profiles(groups);
        var ini = AutoPlan.ProfileIni(profiles, "/engine");
        Assert.Contains("[profile p1-tcp-", ini);
        Assert.Contains("fragment_tcp_34", ini);
        Assert.Contains("filter-tcp = 443\n", ini);
        // the paths inside the ini are the platform's own (geneva takes both separators): expect them built
        // the same way the ini builds them, so the assert holds on Windows too
        Assert.Contains($"ipset = {Path.Combine("/engine", "ips-0.txt")}\n", ini);
        Assert.Contains($"strategy-file = {Path.Combine("/engine", "strategy-0.txt")}\n", ini);
        // the quic profile: udp only, its own files
        Assert.Contains("filter-udp = 443\n", ini);
        Assert.DoesNotContain("filter-tcp = 1-65535", ini);
        // the peer profile: no addresses, so no ipset; all ports of the one protocol it names
        Assert.Contains("filter-udp = 1-65535\n", ini);
        var peerStart = ini.IndexOf("[profile p3-udp-peer-", StringComparison.Ordinal);
        Assert.True(peerStart > 0);
        Assert.DoesNotContain("ipset", ini[peerStart..]);
    }

    [Fact]
    public void Profiles_union_the_port_filters_and_merge_addresses()
    {
        var t1 = new AutoTarget { Addresses = [IPAddress.Parse("203.0.113.1")], TcpPorts = "443" };
        var t2 = new AutoTarget { Addresses = [IPAddress.Parse("203.0.113.2"), IPAddress.Parse("203.0.113.1")], TcpPorts = "80,443" };
        var groups = new List<AutoGroup> { new("[TCP:flags:PA]-fragment{tcp:34}-|", ["web:a.com", "web:b.com"], [t1, t2]) };
        var profile = AutoPlan.Profiles(groups).Single();
        Assert.Equal("80,443", profile.TcpPorts);
        Assert.Equal(2, profile.Addresses.Count);
    }

    [Fact]
    public void Profiles_put_the_port_only_ones_behind_every_address_profile()
    {
        // geneva gives a packet to the first profile that matches, in the ini's order: a port-only profile takes any
        // address (its filter is all ports of a protocol, no ipset), so it would swallow the traffic of every address
        // profile behind it (zapret-gui's test_peer_profile_goes_last)
        var peer = new AutoTarget { ByLocalPort = true, TcpPorts = "6881" };
        var site = new AutoTarget { Addresses = [IPAddress.Parse("203.0.113.9")], TcpPorts = "443" };
        var groups = new List<AutoGroup>
        {
            new("[TCP:flags:PA]-fake{ttl=1}-|", ["p2p:x"], [peer]),
            new("[TCP:flags:PA]-fragment{tcp:34}-|", ["web:a.com"], [site]),
        };
        var profiles = AutoPlan.Profiles(groups);
        Assert.Equal(2, profiles.Count);
        Assert.False(profiles[0].PortOnly);
        Assert.True(profiles[1].PortOnly);
        // the numbering follows the final order, so the files (ips-N/strategy-N) match the ini's sections
        Assert.StartsWith("p1-tcp-", profiles[0].Name);
        Assert.StartsWith("p2-tcp-peer-", profiles[1].Name);
    }

    [Fact]
    public void PortsUnion_skips_only_the_parts_that_do_not_parse()
    {
        // a malformed part must not drop the whole spec: the profile's filter would then silently widen to all ports
        Assert.Equal("443", AutoPlan.PortsUnion(["443", "~80"]));
        Assert.Equal("80,443", AutoPlan.PortsUnion(["80,~x,443", ""]));
        Assert.Equal("", AutoPlan.PortsUnion(["~80"]));
        Assert.Equal("1000-1002,2000", AutoPlan.PortsUnion(["1000-1002", "2000"]));
    }

    [Fact]
    public void Profiles_stop_at_the_limit()
    {
        var groups = Enumerable.Range(0, AutoRules.MaxProfiles).Select(i =>
            new AutoGroup($"[TCP:flags:PA]-fragment{{tcp:{i}}}-|", [$"web:a{i}.com"],
                [new AutoTarget { Addresses = [IPAddress.Parse($"203.0.113.{i % 250 + 1}")], TcpPorts = "443" }])).ToList();
        Assert.Equal(AutoRules.MaxProfiles, AutoPlan.Profiles(groups).Count);
        Assert.Equal(3, AutoPlan.Profiles(groups, maxProfiles: 3).Count);
    }

    [Fact]
    public void Waiting_counts_the_blocked_services_due_for_a_search()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0), Sample("web:b.com", AutoHealth.Failed, T0, ip: "203.0.113.6"),
            Sample("web:c.com", AutoHealth.Ok, T0, ip: "203.0.113.7")], T0);
        Assert.Equal(0, book.Waiting(T0));
        book.Confirmed("web:a.com", AutoConfirm.Blocked, T0);
        book.Confirmed("web:b.com", AutoConfirm.Blocked, T0);
        Assert.Equal(2, book.Waiting(T0));
        book.Searching("web:a.com", T0);
        Assert.Equal(1, book.Waiting(T0));
        Assert.Same(book.Find("web:b.com"), book.NextToSearch(T0));
    }

    [Fact]
    public void Several_services_on_trial_at_once_each_get_their_group_first()
    {
        // the "Авто" mode searching two services side by side: both tried strategies run, before the working ones
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Ok, T0), Sample("web:b.com", AutoHealth.Failed, T0, ip: "203.0.113.6"),
            Sample("dns:8.8.8.8", AutoHealth.Failed, T0, AutoKind.Dns, L4Kind.Udp, "8.8.8.8", 53, "dns")], T0);
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, T0);
        var groups = AutoPlan.Groups(book.Services, [(book.Find("dns:8.8.8.8")!, AutoCandidates.Dns[0]), (book.Find("web:b.com")!, AutoCandidates.Tcp[1])]);
        Assert.Equal(3, groups.Count);
        Assert.Equal(new HashSet<string> { AutoCandidates.Dns[0], AutoCandidates.Tcp[1] }, groups.Take(2).Select(g => g.Strategy).ToHashSet());
        Assert.Equal(["web:a.com"], groups[2].Services);
        // the services on trial are left to their address groups, not to the names
        Assert.Empty(AutoPlan.HostProfiles(book.Services, ["web:a.com"]));
        Assert.Single(AutoPlan.HostProfiles(book.Services, Array.Empty<string>()));
    }

    [Fact]
    public void Services_on_one_address_or_one_site_are_not_searched_side_by_side()
    {
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Failed, T0), Sample("web:b.com", AutoHealth.Failed, T0),
            Sample("web:c.com", AutoHealth.Failed, T0, ip: "203.0.113.9"), Sample("quic:a.com", AutoHealth.Failed, T0, AutoKind.Quic, L4Kind.Udp, "203.0.113.77", 443, "quic")], T0);
        var a = book.Find("web:a.com")!;
        Assert.True(AutoBook.Overlap(a, book.Find("web:b.com")!)); // one CDN address
        Assert.False(AutoBook.Overlap(a, book.Find("web:c.com")!));
        Assert.True(AutoBook.Overlap(a, book.Find("quic:a.com")!)); // one site
        foreach (var k in new[] { "web:a.com", "web:b.com", "web:c.com" })
            book.Confirmed(k, AutoConfirm.Blocked, T0);
        book.Searching("web:a.com", T0);
        var busy = new[] { book.Find("web:a.com")! };
        Assert.Equal("web:c.com", book.NextToSearch(T0.AddMinutes(1), x => !busy.Any(b => AutoBook.Overlap(x, b)))?.Key);
    }

    [Fact]
    public void Each_search_slot_has_its_own_queue_ports_and_database()
    {
        var s = new GenevaSearchSettings { Host = "a.example", Workers = 8 };
        var first = GenevaArgv.Evolve(s, "c", "d", null);
        var third = GenevaArgv.Evolve(s, "c", "d", null, slot: 2);
        string After(List<string> argv, string key) => argv[argv.IndexOf(key) + 1];
        Assert.Equal("331", After(first, "-q"));
        Assert.Equal("29184", After(first, "--local-ports"));
        Assert.Equal("333", After(third, "-q"));
        Assert.Equal("31744", After(third, "--local-ports"));
        Assert.Equal((29184, 32767), GenevaArgv.AllLocalPorts);
        // every slot's workers stay below Linux's ephemeral ports; a side slot holds at most 8 of them
        Assert.True(GenevaArgv.AllLocalPorts.To < 32768);
        var wide = s with { Workers = 32 };
        Assert.Equal("32", After(GenevaArgv.Evolve(wide, "c", "d", null), "--workers"));
        Assert.Equal("8", After(GenevaArgv.Evolve(wide, "c", "d", null, slot: 1), "--workers"));
        Assert.Equal(GenevaArgv.LocalPortsOf(0) + 32 * GenevaArgv.LocalPortsCount, GenevaArgv.LocalPortsOf(1));
        Assert.Equal(GenevaArgv.LocalPortsOf(1) + 8 * GenevaArgv.LocalPortsCount, GenevaArgv.LocalPortsOf(2));
        // eight workers of the last slot stay below the "Авто" groups' ports and every slot's range is apart
        Assert.True(GenevaArgv.LocalPortsOf(GenevaArgv.MaxSearches - 1) + GenevaArgv.MaxWorkers * GenevaArgv.LocalPortsCount <= 65535);
        Assert.True(GenevaArgv.EvalQueueOf(GenevaArgv.MaxSearches - 1) < 340);
        Assert.Throws<ArgumentOutOfRangeException>(() => GenevaArgv.Evolve(s, "c", "d", null, slot: GenevaArgv.MaxSearches));
    }

    [Fact]
    public void Two_groups_never_queue_the_same_address_and_transport()
    {
        // two sites behind one CDN address with different strategies, and a resolver on the same address
        var book = new AutoBook();
        book.Feed([Sample("web:a.com", AutoHealth.Ok, T0, ip: "203.0.113.5"), Sample("web:b.com", AutoHealth.Ok, T0, ip: "203.0.113.5"),
            Sample("web:c.com", AutoHealth.Ok, T0, ip: "203.0.113.5"),
            Sample("dns:203.0.113.5", AutoHealth.Ok, T0, AutoKind.Dns, L4Kind.Udp, "203.0.113.5", 53, "dns")], T0);
        book.Applied("web:a.com", AutoCandidates.Tcp[0], 400, T0);
        book.Applied("web:b.com", AutoCandidates.Tcp[0], 400, T0);
        book.Applied("web:c.com", AutoCandidates.Tcp[1], 400, T0);
        book.Applied("dns:203.0.113.5", AutoCandidates.Dns[0], 400, T0);
        var groups = AutoPlan.Groups(book.Services);
        // the bigger group keeps the address for TCP; the resolver keeps it for UDP only
        var tcp = groups.Single(g => g.Strategy == AutoCandidates.Tcp[0]);
        Assert.Contains(tcp.Targets, t => t.TcpPorts.Length > 0 && t.Addresses.Contains(IPAddress.Parse("203.0.113.5")));
        Assert.DoesNotContain(groups, g => g.Strategy == AutoCandidates.Tcp[1]);
        var dns = groups.Single(g => g.Strategy == AutoCandidates.Dns[0]);
        var t = Assert.Single(dns.Targets);
        Assert.Equal("", t.TcpPorts);
        Assert.Equal("53", t.UdpPorts);
    }

    [Fact]
    public void A_peer_to_peer_program_is_aimed_at_by_its_local_port()
    {
        var s = new AutoService { Key = "port:udp:6881", Kind = AutoKind.LocalPort, Transport = L4Kind.Udp, LocalPort = 6881 };
        var t = AutoPlan.Target(s)!;
        Assert.True(t.ByLocalPort);
        Assert.Equal("6881", t.UdpPorts);
        Assert.Empty(t.Addresses);
        var f = AutoPlan.WinDivertFilter([t]);
        Assert.Contains("udp.SrcPort == 6881", f, StringComparison.Ordinal);
        Assert.Contains("udp.DstPort == 6881", f, StringComparison.Ordinal);
    }

    [Fact]
    public void WinDivert_filter_names_the_addresses_ports_and_both_directions()
    {
        var t = new AutoTarget { Addresses = [IPAddress.Parse("203.0.113.5"), IPAddress.Parse("2001:db8::5")], TcpPorts = "443" };
        var f = AutoPlan.WinDivertFilter([t]);
        Assert.Contains("outbound", f, StringComparison.Ordinal);
        Assert.Contains("inbound", f, StringComparison.Ordinal);
        Assert.Contains("ip.DstAddr == 203.0.113.5", f, StringComparison.Ordinal);
        Assert.Contains("ipv6.DstAddr == 2001:db8::5", f, StringComparison.Ordinal);
        Assert.Contains("tcp.DstPort == 443", f, StringComparison.Ordinal);
        Assert.Contains("tcp.SrcPort == 443", f, StringComparison.Ordinal);
        Assert.Equal("false", AutoPlan.WinDivertFilter([]));
    }

    [Fact]
    public void Candidates_are_valid_strategies_and_fit_the_transport()
    {
        foreach (var c in AutoCandidates.Tcp.Concat(AutoCandidates.Udp).Concat(AutoCandidates.Dns))
            Assert.Null(GenevaStrategyText.Problem(c));
        var udp = new AutoService { Kind = AutoKind.Endpoint, Transport = L4Kind.Udp };
        var list = AutoCandidates.For(udp, [AutoCandidates.Tcp[0], AutoCandidates.Udp[3]], []);
        Assert.Equal(AutoCandidates.Udp[3], list[0]);
        Assert.DoesNotContain(AutoCandidates.Tcp[0], list);
        Assert.True(list.Count <= AutoRules.MaxQuickCandidates);
        Assert.Equal("UDP,IP,DNS,DNSQR", AutoCandidates.Protos(new AutoService { Kind = AutoKind.Dns, Transport = L4Kind.Udp }));
        Assert.Equal("TCP", AutoCandidates.Protos(new AutoService { Kind = AutoKind.Web }));
    }

    // ---- the firewall of the groups

    private static readonly NftQueueRule AutoRule = new()
    {
        QueueNum = 340,
        TcpPorts = "443",
        Targets = [IPAddress.Parse("203.0.113.5")],
        Incoming = true,
        SkipMark = 0x20000000,
    };

    [Fact]
    public void Nft_rules_of_a_group_skip_genevas_own_packets()
    {
        var s = NftRuleset.Build([AutoRule]);
        Assert.Contains("meta mark & 0x20000000 == 0 ", s, StringComparison.Ordinal);
        Assert.Contains("tcp dport", s, StringComparison.Ordinal);
        Assert.Contains("queue num 340", s, StringComparison.Ordinal);
    }

    [Fact]
    public void Rules_by_local_port_match_the_source_port_going_out()
    {
        var r = AutoRule with { Targets = [], TcpPorts = "", UdpPorts = "6881", BySourcePort = true };
        var nft = NftRuleset.Build([r]);
        Assert.Contains("udp sport { 6881 }", nft, StringComparison.Ordinal);
        Assert.Contains("udp dport { 6881 }", nft, StringComparison.Ordinal);
        var ipt = IptablesRuleset.Build([r], ipv6: false);
        Assert.Contains("-A ztuner_post -m mark ! --mark 0x20000000/0x20000000 -p udp -m multiport --sports 6881", ipt, StringComparison.Ordinal);
        Assert.Contains("--dports 6881", ipt, StringComparison.Ordinal);
    }

    [Fact]
    public void Replay_searches_name_their_target_apart_from_the_page()
    {
        Assert.NotEqual(GenevaArgv.TargetKey("8.8.8.8", 53, GenevaArgv.WebProbe), GenevaArgv.TargetKey("8.8.8.8", 53, GenevaArgv.ReplayProbe));
        var settings = new GenevaSearchSettings { Host = "8.8.8.8", Port = 53, Probe = GenevaArgv.ReplayProbe, Protos = "UDP,IP,DNS,DNSQR" };
        Assert.Empty(settings.Problems());
        Assert.NotEmpty((settings with { Probe = "exec" }).Problems());
        Assert.NotEmpty((settings with { Protos = "TCP,HTTP" }).Problems());
    }
}

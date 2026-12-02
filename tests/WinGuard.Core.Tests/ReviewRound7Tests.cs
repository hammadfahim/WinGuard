using System.Globalization;
using WinGuard.Core.Config;
using WinGuard.Core.Detection;
using WinGuard.Core.Engine;
using WinGuard.Core.Firewall;
using WinGuard.Core.Model;
using Xunit;

namespace WinGuard.Core.Tests;

/// <summary>
/// The five defects of the 0.3.3 code review: history replayed from a log folder that was not there
/// at the first poll, a scoped ban widened by the failures still on their way when enforcement
/// resumed, an RDP exclusion rule beaten by event order, settings that reached the firewall late,
/// and a per-protocol threshold of 0 banning at the first failure.
/// </summary>
public sealed class ReviewRound7Tests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    private const string Attacker = "203.0.113.77";
    private const string FailedRegex = @"FAILED ip=(?<ipaddress>\S+)";

    private static readonly PortSet RdpPort = PortSet.Parse(["3389"]);
    private static readonly PortSet RdpAndSql = PortSet.Parse(["1433", "3389"]);

    private readonly string _dir = Directory.CreateTempSubdirectory("winguard-round7-").FullName;

    public void Dispose() => Directory.Delete(_dir, true);

    // ---------- a source that had no files ----------

    [Fact]
    public void A_folder_that_appears_after_the_first_poll_does_not_replay_the_history_in_it()
    {
        var folder = Path.Combine(_dir, "offline-volume");
        var settings = SourceOn(Path.Combine(folder, "*.log"));
        var detector = CustomLogDetectorPollTests.NewDetector();
        var sink = CustomLogDetectorPollTests.NewSink();
        detector.PollOnce(settings, sink);

        // The volume comes online with last year's logs on it.
        Directory.CreateDirectory(folder);
        var old = Path.Combine(folder, "2025.log");
        File.WriteAllText(old, "FAILED ip=203.0.113.1\nFAILED ip=203.0.113.2\n");
        Backdate(old);
        detector.PollOnce(settings, sink);

        Assert.Empty(CustomLogDetectorPollTests.Drain(sink));

        // The file is followed from where it ended.
        File.AppendAllText(old, "FAILED ip=203.0.113.3\n");
        detector.PollOnce(settings, sink);

        Assert.Equal(new[] { "203.0.113.3" }, CustomLogDetectorPollTests.Drain(sink).Select(f => f.IpAddress));
    }

    [Fact]
    public void An_empty_folder_that_fills_with_old_files_does_not_replay_them()
    {
        // A mount point before its volume is mounted lists fine, and holds nothing.
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "mount-point")).FullName;
        var settings = SourceOn(Path.Combine(folder, "*.log"));
        var detector = CustomLogDetectorPollTests.NewDetector();
        var sink = CustomLogDetectorPollTests.NewSink();
        detector.PollOnce(settings, sink);

        var old = Path.Combine(folder, "2025.log");
        File.WriteAllText(old, "FAILED ip=203.0.113.1\n");
        Backdate(old);
        detector.PollOnce(settings, sink);

        Assert.Empty(CustomLogDetectorPollTests.Drain(sink));
    }

    [Fact]
    public void A_copy_made_now_of_an_old_log_is_history_too()
    {
        var folder = Path.Combine(_dir, "restored");
        var settings = SourceOn(Path.Combine(folder, "*.log"));
        var detector = CustomLogDetectorPollTests.NewDetector();
        var sink = CustomLogDetectorPollTests.NewSink();
        detector.PollOnce(settings, sink);

        // A copy is created now and keeps the write time of its original.
        Directory.CreateDirectory(folder);
        var copy = Path.Combine(folder, "app.log");
        File.WriteAllText(copy, "FAILED ip=203.0.113.1\n");
        File.SetLastWriteTimeUtc(copy, DateTime.UtcNow.AddDays(-30));
        detector.PollOnce(settings, sink);

        Assert.Empty(CustomLogDetectorPollTests.Drain(sink));
    }

    [Fact]
    public void A_log_created_after_the_first_poll_is_still_read_from_its_first_line()
    {
        var folder = Path.Combine(_dir, "not-yet");
        var settings = SourceOn(Path.Combine(folder, "*.log"));
        var detector = CustomLogDetectorPollTests.NewDetector();
        var sink = CustomLogDetectorPollTests.NewSink();
        detector.PollOnce(settings, sink);

        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "app.log"), "FAILED ip=203.0.113.1\n");
        detector.PollOnce(settings, sink);

        Assert.Equal(new[] { "203.0.113.1" }, CustomLogDetectorPollTests.Drain(sink).Select(f => f.IpAddress));
    }

    [Fact]
    public void A_single_log_file_that_does_not_exist_yet_is_read_from_its_first_line_when_created()
    {
        var path = Path.Combine(_dir, "later.log");
        var settings = SourceOn(path);
        var detector = CustomLogDetectorPollTests.NewDetector();
        var sink = CustomLogDetectorPollTests.NewSink();
        detector.PollOnce(settings, sink);

        File.WriteAllText(path, "FAILED ip=203.0.113.1\n");
        detector.PollOnce(settings, sink);

        Assert.Equal(new[] { "203.0.113.1" }, CustomLogDetectorPollTests.Drain(sink).Select(f => f.IpAddress));
    }

    [Fact]
    public void Only_a_source_that_had_no_files_judges_them_by_their_age()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "daily")).FullName;
        File.WriteAllText(Path.Combine(folder, "monday.log"), "x\n");
        var sources = new WatchedSources();
        sources.Resolve("s", Path.Combine(folder, "*.log"), "*");
        sources.EndCycle();

        // The next daily log under a source that has files is new whatever its timestamps say.
        var tuesday = Path.Combine(folder, "tuesday.log");
        File.WriteAllText(tuesday, "x\n");
        Backdate(tuesday);
        var resolved = sources.Resolve("s", Path.Combine(folder, "*.log"), "*");

        Assert.True(resolved.ReadNewFilesFromStart);
        Assert.True(resolved.ReadFromStart(tuesday));
    }

    // ---------- a scoped ban and the failures still on their way ----------

    [Fact]
    public async Task Failures_arriving_as_report_only_ends_do_not_count_as_coming_around_the_ban()
    {
        await using var h = await EngineHarness.StartAsync(T0, s =>
        {
            Profiles(s);
            s.ReportOnly = true;
        });
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");
        h.Time.Advance(TimeSpan.FromMinutes(10));

        // The rule is written only now, ten minutes into the ban.
        h.Settings.ReportOnly = false;
        await h.Engine.ApplySettingsChangeAsync();
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");

        Assert.Equal(RdpPort, h.Firewall.PortsOf(Attacker));
        Assert.Equal(1, (await h.Store.GetBanAsync(Attacker))!.OffenseCount);
    }

    [Fact]
    public async Task Failures_arriving_while_a_ban_has_no_rule_yet_do_not_count_either()
    {
        await using var h = await EngineHarness.StartAsync(T0, s =>
        {
            Profiles(s);
            s.ReportOnly = true;
        });
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");
        h.Time.Advance(TimeSpan.FromMinutes(10));

        // Switched off, and no reconcile has run: the firewall still holds nothing for this ban.
        h.Settings.ReportOnly = false;
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");

        Assert.Equal(1, (await h.Store.GetBanAsync(Attacker))!.OffenseCount);
        Assert.Equal("Rdp", (await h.Store.GetBanAsync(Attacker))!.PortScope);
    }

    [Fact]
    public async Task Once_the_rule_has_settled_failures_through_an_open_port_still_widen_the_ban()
    {
        await using var h = await EngineHarness.StartAsync(T0, s =>
        {
            Profiles(s);
            s.ReportOnly = true;
        });
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");
        h.Time.Advance(TimeSpan.FromMinutes(10));
        h.Settings.ReportOnly = false;
        await h.Engine.ApplySettingsChangeAsync();

        h.Time.Advance(TimeSpan.FromMinutes(2));
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");

        Assert.Equal(PortSet.All, h.Firewall.PortsOf(Attacker));
        Assert.Equal(2, (await h.Store.GetBanAsync(Attacker))!.OffenseCount);
    }

    [Fact]
    public async Task Failures_arriving_right_after_a_widening_do_not_widen_the_ban_again()
    {
        await using var h = await EngineHarness.StartAsync(T0, Profiles);
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625");
        h.Time.Advance(TimeSpan.FromMinutes(10));
        await SendThresholdAsync(h, ProtocolSource.MsSql, null);
        Assert.Equal(RdpAndSql, h.Firewall.PortsOf(Attacker));

        // The SQL connections opened before the new rule are still failing.
        await SendThresholdAsync(h, ProtocolSource.MsSql, null);

        Assert.Equal(RdpAndSql, h.Firewall.PortsOf(Attacker));
        Assert.Equal(2, (await h.Store.GetBanAsync(Attacker))!.OffenseCount);
    }

    // ---------- an excluded RDP attempt whose 140 arrives first ----------

    [Fact]
    public async Task A_burst_of_excluded_attempts_does_not_ban_when_every_140_arrives_before_its_4625()
    {
        await using var h = await EngineHarness.StartAsync(T0, s => s.Rdp.ExclusionRules = ["TargetUserName=svc-*"]);
        var attempts = h.Settings.ThresholdFor(ProtocolSource.Rdp);

        for (var i = 0; i < attempts; i++)
        {
            await h.ProcessAsync(h.Fail(Attacker, ProtocolSource.Rdp, user: null, at: Settled, detector: "140"));
        }

        Assert.Null(await h.Store.GetBanAsync(Attacker));
        Assert.Empty(h.Firewall.BlockCalls);

        for (var i = 0; i < attempts; i++)
        {
            var excluded = h.Fail(Attacker, ProtocolSource.Rdp, user: "svc-backup", at: Settled, detector: "4625");
            excluded.IsExcluded = true;
            await h.ProcessAsync(excluded);
        }

        await LetVerdictsSettleAsync(h);

        Assert.Null(await h.Store.GetBanAsync(Attacker));
        Assert.Empty(h.Firewall.BlockCalls);
    }

    [Fact]
    public async Task A_140_that_no_4625_excuses_bans_once_the_wait_is_over()
    {
        await using var h = await EngineHarness.StartAsync(T0, s => s.Rdp.ExclusionRules = ["TargetUserName=svc-*"]);
        h.Engine.DeferredVerdictDelay = TimeSpan.FromMilliseconds(100);

        await SendThresholdAsync(h, ProtocolSource.Rdp, "140", user: null, at: Settled);
        Assert.Null(await h.Store.GetBanAsync(Attacker));

        await LetVerdictsSettleAsync(h);

        Assert.NotNull(await h.Store.GetBanAsync(Attacker));
        Assert.Contains(Attacker, h.Firewall.BlockCalls);
    }

    [Fact]
    public async Task A_140_confirmed_by_ordinary_4625s_bans_once_the_wait_is_over()
    {
        await using var h = await EngineHarness.StartAsync(T0, s => s.Rdp.ExclusionRules = ["TargetUserName=svc-*"]);

        h.Engine.DeferredVerdictDelay = TimeSpan.FromMilliseconds(100);

        await SendThresholdAsync(h, ProtocolSource.Rdp, "140", user: null, at: Settled);
        await SendThresholdAsync(h, ProtocolSource.Rdp, "4625", user: "administrator", at: Settled);
        await LetVerdictsSettleAsync(h);

        Assert.Equal(1, (await h.Store.GetBanAsync(Attacker))!.OffenseCount);
    }

    [Theory]
    [InlineData]
    [InlineData("IpAddress=198.51.100.1")]
    public async Task Without_a_rule_only_the_4625_can_answer_a_140_bans_at_once(params string[] rules)
    {
        await using var h = await EngineHarness.StartAsync(T0, s => s.Rdp.ExclusionRules = rules);

        await SendThresholdAsync(h, ProtocolSource.Rdp, "140", user: null);

        Assert.NotNull(await h.Store.GetBanAsync(Attacker));
        Assert.Equal(0, h.Engine.DeferredVerdictCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(false, "IpAddress=198.51.100.1", " ")]
    [InlineData(false, "IpAddress=198.51.100.1,IpAddress!=198.51.100.2")]
    [InlineData(true, "TargetUserName=svc-*")]
    [InlineData(true, "IpAddress=198.51.100.1", "IpAddress=198.51.100.1,LogonType=3")]
    public void Rules_that_need_more_than_the_address_are_told_apart(bool expected, params string[] rules) =>
        Assert.Equal(expected, ExclusionEvaluator.HasRulesBeyondIp(rules));

    // ---------- settings reaching the engine ----------

    [Fact]
    public async Task A_settings_change_enforces_what_report_only_recorded_without_waiting_for_housekeeping()
    {
        await using var h = await EngineHarness.StartAsync(T0, s => s.ReportOnly = true);
        await SendThresholdAsync(h, ProtocolSource.MsSql, null);
        Assert.Null(h.Firewall.PortsOf(Attacker));

        h.Settings.ReportOnly = false;
        await h.Engine.ApplySettingsChangeAsync();

        Assert.Equal(PortSet.All, h.Firewall.PortsOf(Attacker));
    }

    [Fact]
    public async Task A_shorter_housekeeping_interval_takes_effect_without_waiting_out_the_old_one()
    {
        // The harness starts with six hours, and the engine's timer runs on real time.
        await using var h = await EngineHarness.StartAsync(T0);

        h.Settings.HousekeepingInterval = TimeSpan.FromSeconds(1);
        await h.Engine.ApplySettingsChangeAsync();

        // Each pass records the time it ran at. Under the old interval none would come for hours.
        var applied = await LastAliveAsync(h);
        h.Time.Advance(TimeSpan.FromMinutes(1));
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (await LastAliveAsync(h) <= applied && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }

        Assert.True(await LastAliveAsync(h) > applied);
    }

    // ---------- thresholds ----------

    [Theory]
    [InlineData(0)]
    [InlineData(-3)]
    public void A_protocol_threshold_of_zero_or_less_is_no_override(int threshold)
    {
        var settings = new WinGuardSettings { FailedLoginThreshold = 5 };
        settings.Rdp.Threshold = threshold;
        settings.MsSql.Threshold = threshold;
        settings.Ftp.Threshold = threshold;

        // Before and after normalization: the engine may see either.
        Assert.Equal(5, settings.ThresholdFor(ProtocolSource.Rdp));
        settings.Normalize();

        Assert.Null(settings.Rdp.Threshold);
        Assert.Null(settings.MsSql.Threshold);
        Assert.Null(settings.Ftp.Threshold);
        Assert.Equal(5, settings.ThresholdFor(ProtocolSource.MsSql));
        Assert.Equal(5, settings.ThresholdFor(ProtocolSource.Ftp));
    }

    [Fact]
    public void A_positive_protocol_threshold_is_kept()
    {
        var settings = new WinGuardSettings { FailedLoginThreshold = 5 };
        settings.Rdp.Threshold = 1;

        settings.Normalize();

        Assert.Equal(1, settings.ThresholdFor(ProtocolSource.Rdp));
    }

    [Fact]
    public async Task One_failure_does_not_ban_under_a_protocol_threshold_of_zero()
    {
        await using var h = await EngineHarness.StartAsync(T0, s => s.MsSql.Threshold = 0);

        await h.ProcessAsync(h.Fail(Attacker));

        Assert.Null(await h.Store.GetBanAsync(Attacker));
    }

    [Fact]
    public void Null_sources_are_dropped_by_normalization()
    {
        var settings = new WinGuardSettings();
        settings.CustomSources.Add(null!);
        settings.CustomSources.Add(new CustomLogSource { Name = "kept" });
        settings.Ftp.Sources.Add(null!);

        settings.Normalize();

        Assert.Equal("kept", Assert.Single(settings.CustomSources).Name);
        Assert.Empty(settings.Ftp.Sources);
    }

    // ---------- helpers ----------

    private static void Profiles(WinGuardSettings settings)
    {
        settings.Rdp.BlockedPorts = ["3389"];
        settings.MsSql.BlockedPorts = ["1433"];
    }

    private static WinGuardSettings SourceOn(string pathGlob) => new()
    {
        CustomSources = [new CustomLogSource { Name = "app", PathGlob = pathGlob, Regex = FailedRegex }],
    };

    /// <summary>Makes a file look as if it was created and last written a year ago.</summary>
    private static void Backdate(string path)
    {
        var then = DateTime.UtcNow.AddDays(-365);
        File.SetCreationTimeUtc(path, then);
        File.SetLastWriteTimeUtc(path, then);
    }

    // The fake clock does not move while a verdict waits (its timer runs on real time), so the
    // attempts are dated a little back: old enough to be past the de-dup window when judged.
    private static readonly DateTime Settled = T0.UtcDateTime - TimeSpan.FromSeconds(5);

    private static async Task SendThresholdAsync(EngineHarness h, ProtocolSource source, string? detector, string? user = "test-user", DateTime? at = null)
    {
        for (var i = 0; i < h.Settings.ThresholdFor(source); i++)
        {
            await h.ProcessAsync(h.Fail(Attacker, source, user, at, detector));
        }
    }

    /// <summary>Waits, in real time, until every held verdict has been given.</summary>
    private static async Task LetVerdictsSettleAsync(EngineHarness h)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (h.Engine.DeferredVerdictCount > 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.Equal(0, h.Engine.DeferredVerdictCount);
    }

    private static async Task<DateTime> LastAliveAsync(EngineHarness h)
    {
        var all = await h.Store.GetAllSettingsAsync(CancellationToken.None);
        return all.TryGetValue("engine_last_alive_utc", out var text)
            ? DateTime.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            : DateTime.MinValue;
    }
}

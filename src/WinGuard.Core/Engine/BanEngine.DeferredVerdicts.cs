using Microsoft.Extensions.Logging;
using WinGuard.Core.Config;
using WinGuard.Core.Detection;
using WinGuard.Core.Model;

namespace WinGuard.Core.Engine;

/// <summary>
/// One RDP attempt is logged twice, as a Security 4625 and as an RdpCoreTS 140, and the two arrive
/// in either order. Only the 4625 names the account, so only it can match an exclusion rule about
/// accounts or logon types. When the 140 comes first it is counted, and the count is taken back if
/// the 4625 turns out to be excluded. That is too late when the 140 was the failure that crossed the
/// threshold: the address is banned by then, for an attempt the administrator excluded. A service
/// account with a stale password, the usual reason for such a rule, produces exactly that burst.
/// <para>
/// So where such rules exist, a 140 that would ban waits for its 4625: the verdict is given once
/// the de-dup window has passed, on the failures that are still counted then.
/// </para>
/// </summary>
public sealed partial class BanEngine
{
    /// <summary>The detector name of RdpCoreTS 140 events, which carry an address and nothing else.</summary>
    private const string RdpCoreTsDetectorName = "140";

    /// <summary>How long a verdict waits: the de-dup window, and time for the 4625 to be delivered.</summary>
    internal TimeSpan DeferredVerdictDelay { get; set; } = RdpDeduplicator.Window + TimeSpan.FromSeconds(1);

    // Past this many waiting addresses a 140 bans at once, as it does without exclusion rules.
    private const int MaxDeferredVerdicts = 10_000;

    // Addresses with a verdict waiting, and when the latest attempt asking for one is settled (under _gate).
    private readonly Dictionary<string, DateTime> _deferredVerdicts = new(StringComparer.Ordinal);

    /// <summary>How many addresses have a verdict waiting. A plain read off the gate, for tests and diagnostics.</summary>
    internal int DeferredVerdictCount => _deferredVerdicts.Count;

    /// <summary>True for a live 140 while an exclusion rule exists that only its 4625 can be held against.</summary>
    private static bool AwaitsLogonEvent(FailedLogin failed, WinGuardSettings settings) =>
        failed.Source == ProtocolSource.Rdp
        && !failed.IsReplayed
        && string.Equals(failed.Detector, RdpCoreTsDetectorName, StringComparison.Ordinal)
        && ExclusionEvaluator.HasRulesBeyondIp(settings.Rdp.ExclusionRules);

    /// <summary>
    /// Puts off the verdict on this address. Returns <see langword="false"/> when too many are
    /// waiting already, and the caller bans now. Call under the gate.
    /// </summary>
    private bool DeferVerdict(FailedLogin failed, DateTime now, CancellationToken ct)
    {
        var ip = failed.IpAddress;
        var due = now + DeferredVerdictDelay;
        if (_deferredVerdicts.ContainsKey(ip))
        {
            // The waiting verdict looks again once this attempt is settled too.
            _deferredVerdicts[ip] = due;
            return true;
        }

        if (_deferredVerdicts.Count >= MaxDeferredVerdicts)
        {
            return false;
        }

        _deferredVerdicts[ip] = due;
        _ = Task.Run(() => JudgeWhenSettledAsync(failed, due, ct), CancellationToken.None);
        return true;
    }

    private async Task JudgeWhenSettledAsync(FailedLogin failed, DateTime due, CancellationToken ct)
    {
        var ip = failed.IpAddress;
        try
        {
            while (true)
            {
                var wait = due - NowUtc();
                if (wait > TimeSpan.Zero)
                {
                    await Task.Delay(wait, _timeProvider, ct).ConfigureAwait(false);
                }

                await _gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    await JudgeSettledFailuresAsync(failed, ct).ConfigureAwait(false);

                    // An attempt that arrived meanwhile is not settled yet. Once the address is
                    // banned no further one gets this far, so this ends.
                    if (_deferredVerdicts.TryGetValue(ip, out var latest) && latest > due)
                    {
                        due = latest;
                        continue;
                    }

                    _deferredVerdicts.Remove(ip);
                    return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    // Left in place, the entry would swallow every later verdict on this address.
                    _deferredVerdicts.Remove(ip);
                    _logger.LogError(ex, "BanEngine could not give the held verdict on {Ip}; its failures stay counted.", ip);
                    return;
                }
                finally
                {
                    _gate.Release();
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Stopping: the failures are in the store, and the next one after a start bans.
        }
    }

    /// <summary>
    /// The verdict that was put off: bans when the failures old enough to be settled still cross the
    /// threshold. Those of an excluded attempt have been taken back by now. Call under the gate.
    /// </summary>
    private async Task JudgeSettledFailuresAsync(FailedLogin failed, CancellationToken ct)
    {
        var ip = failed.IpAddress;
        var settings = _settingsAccessor();
        if (_matcher.IsWhitelisted(ip) || IsTemporarilyTrusted(ip, settings))
        {
            return;
        }

        var (current, rowKnown) = await FindBanAsync(ip, ct).ConfigureAwait(false);
        var now = NowUtc();
        var isBanned = current is not null && (current.IsPermanent || current.ExpiresUtc > now);
        if (isBanned && BanCovers(current!, failed, settings) && !CameAroundScopedBan(current!, failed, settings))
        {
            return;
        }

        var window = settings.CountWindowFor(failed.Source);
        if (window <= TimeSpan.Zero)
        {
            window = settings.CountWindow;
        }

        var count = await CountFailuresBetweenAsync(failed, now - window, now - RdpDeduplicator.Window, ct).ConfigureAwait(false);
        var threshold = Math.Max(1, settings.ThresholdFor(failed.Source));
        var rule = await EvaluateRulesAsync(failed, count, threshold, settings.Rules, now, ct).ConfigureAwait(false);
        if (count < threshold && rule is null)
        {
            _logger.LogDebug("No ban for {Ip}: the attempts that crossed the threshold were excluded.", ip);
            return;
        }

        await EnforceVerdictAsync(failed, count, rule, current, rowKnown, isBanned, settings, now, ct).ConfigureAwait(false);
    }
}

using VelaShell.Plugin.Cli;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary><see cref="PublishWait.Run" /> 纯逻辑轮询器(退避、人工复核、超时、429、断网、摘要不一致)的离线测试。</summary>
[TestClass]
[TestCategory("Plugins")]
public class PublishWaitTests
{
    private sealed class FakeClock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
        public void Advance(TimeSpan delta) => Now += delta;
    }

    private static PublishVersionStatus Status(string state, bool final = false, string? fileSha256 = "abc123", PublishScanFinding[]? findings = null) =>
        new()
        {
            PluginId = "acme.snippets",
            Version = "1.0.0",
            Status = state switch
            {
                "published" => "Published",
                "withdrawn" => "Withdrawn",
                "rejected" or "errored" => "Rejected",
                _ => "Quarantined"
            },
            State = state,
            Final = final,
            FileSha256 = fileSha256,
            Scan = findings is null ? null : new PublishScanReport { Verdict = "Failed", Findings = findings }
        };

    [TestMethod]
    public void PendingThenPublished_PollsWithBackoffCappedAt15Seconds()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        Queue<PublishVersionStatus> seq = new([
            Status("pending"),
            Status("pending"),
            Status("pending"),
            Status("pending"),
            Status("published", final: true)
        ]);
        List<TimeSpan> sleeps = [];

        WaitOutcome outcome = PublishWait.Run(
            () => seq.Dequeue(),
            d => { sleeps.Add(d); clock.Advance(d); },
            clock,
            TimeSpan.FromMinutes(10),
            expectedFileSha256: "abc123");

        Assert.AreEqual(0, outcome.ExitCode);
        Assert.AreEqual("published", outcome.Result);
        Assert.HasCount(4, sleeps);
        Assert.AreEqual(TimeSpan.FromSeconds(5), sleeps[0]);
        Assert.AreEqual(TimeSpan.FromSeconds(10), sleeps[1]);
        Assert.AreEqual(TimeSpan.FromSeconds(15), sleeps[2]);
        Assert.AreEqual(TimeSpan.FromSeconds(15), sleeps[3]);
    }

    [TestMethod]
    public void PendingPendingPublished_SleepsTwice()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        Queue<PublishVersionStatus> seq = new([Status("pending"), Status("pending"), Status("published", final: true)]);
        List<TimeSpan> sleeps = [];

        WaitOutcome outcome = PublishWait.Run(
            () => seq.Dequeue(),
            d => { sleeps.Add(d); clock.Advance(d); },
            clock,
            TimeSpan.FromMinutes(5),
            expectedFileSha256: null);

        Assert.AreEqual(0, outcome.ExitCode);
        Assert.AreEqual("published", outcome.Result);
        Assert.HasCount(2, sleeps);
        Assert.AreEqual(TimeSpan.FromSeconds(5), sleeps[0]);
    }

    [TestMethod]
    public void NeedsReview_Returns2ImmediatelyWithoutSleeping()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        int sleeps = 0;

        WaitOutcome outcome = PublishWait.Run(
            () => Status("needs_review", final: false),
            _ => sleeps++,
            clock,
            TimeSpan.FromMinutes(5),
            expectedFileSha256: null);

        Assert.AreEqual(2, outcome.ExitCode);
        Assert.AreEqual("needs_review", outcome.Result);
        Assert.AreEqual(0, sleeps, "遇到 needs_review 必须立即退出,不继续睡");
    }

    [TestMethod]
    public void RejectedAndErrored_Return1WithFindings()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        PublishScanFinding[] findings = [new() { Code = "CONTENT_BLOCKED_TYPE", Severity = "Blocking", Message = "Found exe", Path = "bad.exe" }];

        WaitOutcome rejected = PublishWait.Run(() => Status("rejected", true, findings: findings), _ => { }, clock, TimeSpan.FromMinutes(1), null);
        Assert.AreEqual(1, rejected.ExitCode);
        Assert.AreEqual("rejected", rejected.Result);
        Assert.AreEqual("CONTENT_BLOCKED_TYPE", rejected.Status?.Scan?.Findings[0].Code);

        WaitOutcome errored = PublishWait.Run(() => Status("errored", true), _ => { }, clock, TimeSpan.FromMinutes(1), null);
        Assert.AreEqual(1, errored.ExitCode);
        Assert.AreEqual("errored", errored.Result);
    }

    [TestMethod]
    public void TimeoutWhilePending_Returns2()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));

        WaitOutcome outcome = PublishWait.Run(
            () => Status("pending"),
            d => clock.Advance(d),
            clock,
            TimeSpan.FromSeconds(20),
            expectedFileSha256: null);

        Assert.AreEqual(2, outcome.ExitCode);
        Assert.IsTrue(outcome.TimedOut);
        Assert.AreEqual("pending", outcome.Result);
    }

    [TestMethod]
    public void RateLimited429_HonorsRetryAfter_AndThreeNetworkErrorsFailWith1()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        List<TimeSpan> sleeps = [];
        int call = 0;

        WaitOutcome recovered = PublishWait.Run(
            () =>
            {
                call++;
                if (call == 1)
                {
                    throw new MarketRequestException(429, "rate_limited", "Too fast", retryAfter: TimeSpan.FromSeconds(7));
                }
                return Status("published", final: true);
            },
            d => { sleeps.Add(d); clock.Advance(d); },
            clock,
            TimeSpan.FromMinutes(5),
            expectedFileSha256: null);

        Assert.AreEqual(0, recovered.ExitCode);
        Assert.HasCount(1, sleeps);
        Assert.IsGreaterThanOrEqualTo(TimeSpan.FromSeconds(7), sleeps[0]);

        // 连续 3 次网络错误 -> 退出码 1
        int netCalls = 0;
        WaitOutcome failed = PublishWait.Run(
            () =>
            {
                netCalls++;
                throw new MarketRequestException(null, null, "network down", isNetworkError: true);
            },
            d => clock.Advance(d),
            clock,
            TimeSpan.FromMinutes(5),
            expectedFileSha256: null);

        Assert.AreEqual(1, failed.ExitCode);
        Assert.AreEqual(3, netCalls);
        Assert.IsNotNull(failed.Error);
    }

    [TestMethod]
    public void FileSha256Mismatch_Returns1WithWarning()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));

        WaitOutcome outcome = PublishWait.Run(
            () => Status("published", final: true, fileSha256: "different-hash"),
            _ => { },
            clock,
            TimeSpan.FromMinutes(5),
            expectedFileSha256: "expected-local-hash");

        Assert.AreEqual(1, outcome.ExitCode);
        Assert.IsNotNull(outcome.DigestMismatchWarning);
        Assert.Contains("does not match", outcome.DigestMismatchWarning, StringComparison.OrdinalIgnoreCase);
    }

    [TestMethod]
    public void RateLimited429_LargeRetryAfter_IsClampedToRemainingTimeout()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        List<TimeSpan> sleeps = [];
        TimeSpan timeout = TimeSpan.FromSeconds(60);

        WaitOutcome outcome = PublishWait.Run(
            () => throw new MarketRequestException(429, "rate_limited", "Too fast", retryAfter: TimeSpan.FromSeconds(3600)),
            d => { sleeps.Add(d); clock.Advance(d); },
            clock,
            timeout,
            expectedFileSha256: null);

        TimeSpan totalSlept = sleeps.Aggregate(TimeSpan.Zero, (a, b) => a + b);
        Assert.AreEqual(2, outcome.ExitCode);
        Assert.IsTrue(outcome.TimedOut);
        Assert.AreEqual("pending", outcome.Result);
        Assert.IsNull(outcome.Status);
        Assert.IsLessThanOrEqualTo(timeout, totalSlept, $"累计等待 {totalSlept} 超过了 --timeout {timeout}");
        Assert.IsGreaterThan(TimeSpan.Zero, totalSlept);
    }

    [TestMethod]
    public void NormalBackoffAndNetworkError_SleepsAreClampedToRemainingTimeout()
    {
        // 正常 pending 退避: timeout=12s -> 第 1 次睡 5s, 第 2 次计划 10s 但被截断到剩余 7s, 累计 12s
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        List<TimeSpan> sleeps = [];
        TimeSpan timeout = TimeSpan.FromSeconds(12);

        WaitOutcome pendingOutcome = PublishWait.Run(
            () => Status("pending"),
            d => { sleeps.Add(d); clock.Advance(d); },
            clock,
            timeout,
            expectedFileSha256: null);

        TimeSpan totalPendingSleep = sleeps.Aggregate(TimeSpan.Zero, (a, b) => a + b);
        Assert.AreEqual(2, pendingOutcome.ExitCode);
        Assert.IsTrue(pendingOutcome.TimedOut);
        Assert.IsLessThanOrEqualTo(timeout, totalPendingSleep);
        CollectionAssert.AreEqual((TimeSpan[])[TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(7)], sleeps);

        // 断网重试: timeout=3s, 单次计划 5s -> 截断到 3s 后按超时返回 2
        FakeClock netClock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        List<TimeSpan> netSleeps = [];
        TimeSpan netTimeout = TimeSpan.FromSeconds(3);

        WaitOutcome netOutcome = PublishWait.Run(
            () => throw new MarketRequestException(null, null, "network down", isNetworkError: true),
            d => { netSleeps.Add(d); netClock.Advance(d); },
            netClock,
            netTimeout,
            expectedFileSha256: null);

        TimeSpan totalNetSleep = netSleeps.Aggregate(TimeSpan.Zero, (a, b) => a + b);
        Assert.AreEqual(2, netOutcome.ExitCode);
        Assert.IsTrue(netOutcome.TimedOut);
        Assert.IsNull(netOutcome.Status);
        Assert.IsLessThanOrEqualTo(netTimeout, totalNetSleep);
    }
}

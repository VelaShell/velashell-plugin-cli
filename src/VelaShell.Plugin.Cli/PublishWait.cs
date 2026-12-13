namespace VelaShell.Plugin.Cli;

/// <summary><see cref="PublishWait.Run" /> 的等待结论。</summary>
internal sealed record WaitOutcome
{
    /// <summary>命令行退出码:0=已发布,1=被拒/故障/已撤回/摘要不一致/连续断网,2=待人工复核或超时仍在等待。</summary>
    public int ExitCode { get; init; }

    /// <summary>简短结果名(published / needs_review / pending / rejected / errored / withdrawn / mismatch / error)。</summary>
    public string Result { get; init; } = "";

    /// <summary>最后一次拿到的版本状态(连续断网首轮失败时可能为空)。</summary>
    public PublishVersionStatus? Status { get; init; }

    /// <summary>是否因达到超时而停止轮询。</summary>
    public bool TimedOut { get; init; }

    /// <summary>商店返回的 fileSha256 与本地刚推的包不一致时的告警说明。</summary>
    public string? DigestMismatchWarning { get; init; }

    /// <summary>导致中止的请求异常(如 401/403/连续 3 次网络故障)。</summary>
    public MarketRequestException? Error { get; init; }
}

/// <summary>
/// <c>push --wait</c> 与 <c>status &lt;id&gt;@&lt;ver&gt; --wait</c> 的纯逻辑轮询器。
/// 不直接调 <see cref="Thread.Sleep(TimeSpan)" /> 也不直接读系统时钟,测试可注入假睡眠与假时钟秒级跑完。
/// </summary>
internal static class PublishWait
{
    /// <summary>默认最大等待时长(900 秒 = 15 分钟)。</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(900);

    /// <summary>初始轮询间隔(5 秒)。</summary>
    public static readonly TimeSpan InitialInterval = TimeSpan.FromSeconds(5);

    /// <summary>连续状态不变时的退避上限(15 秒)。</summary>
    public static readonly TimeSpan MaxInterval = TimeSpan.FromSeconds(15);

    /// <summary>允许连续容忍的网络故障次数上限(第 3 次失败直接以 1 结束)。</summary>
    public const int MaxConsecutiveNetworkErrors = 3;

    /// <summary>按状态与退避策略持续轮询直到终态、需人工复核、超时或故障。</summary>
    public static WaitOutcome Run(
        Func<PublishVersionStatus> poll,
        Action<TimeSpan> sleep,
        TimeProvider clock,
        TimeSpan timeout,
        string? expectedFileSha256)
    {
        DateTimeOffset started = clock.GetUtcNow();
        TimeSpan currentInterval = InitialInterval;
        string? previousState = null;
        PublishVersionStatus? lastStatus = null;
        int consecutiveNetworkErrors = 0;

        while (true)
        {
            try
            {
                PublishVersionStatus status = poll();
                consecutiveNetworkErrors = 0;
                lastStatus = status;

                if (!string.IsNullOrEmpty(expectedFileSha256)
                    && !string.IsNullOrEmpty(status.FileSha256)
                    && !string.Equals(expectedFileSha256, status.FileSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return new WaitOutcome
                    {
                        ExitCode = 1,
                        Result = "mismatch",
                        Status = status,
                        DigestMismatchWarning =
                            $"The package on the marketplace (fileSha256 {status.FileSha256}) does not match "
                            + $"the package you just pushed ({expectedFileSha256})."
                    };
                }

                string state = status.State.ToLowerInvariant();
                switch (state)
                {
                    case "published":
                        return new WaitOutcome { ExitCode = 0, Result = "published", Status = status };
                    case "needs_review":
                        // 人工复核可能要等很久,不占着 CI,立即以退出码 2 结束。
                        return new WaitOutcome { ExitCode = 2, Result = "needs_review", Status = status };
                    case "rejected":
                        return new WaitOutcome { ExitCode = 1, Result = "rejected", Status = status };
                    case "errored":
                        return new WaitOutcome { ExitCode = 1, Result = "errored", Status = status };
                    case "withdrawn":
                        return new WaitOutcome { ExitCode = 1, Result = "withdrawn", Status = status };
                }

                if (status.Final)
                {
                    return new WaitOutcome { ExitCode = 1, Result = state, Status = status };
                }

                if (clock.GetUtcNow() - started >= timeout)
                {
                    return new WaitOutcome { ExitCode = 2, Result = "pending", Status = status, TimedOut = true };
                }

                // 连续轮询结果没有变化时,从 5 秒逐步退避到 15 秒封顶。
                TimeSpan delay = previousState is not null && string.Equals(previousState, state, StringComparison.Ordinal)
                    ? TimeSpan.FromSeconds(Math.Min(MaxInterval.TotalSeconds, currentInterval.TotalSeconds + 5))
                    : InitialInterval;
                previousState = state;
                currentInterval = delay;

                sleep(delay);
                if (clock.GetUtcNow() - started >= timeout)
                {
                    return new WaitOutcome { ExitCode = 2, Result = "pending", Status = lastStatus, TimedOut = true };
                }
            }
            catch (MarketRequestException ex) when (ex.StatusCode == 429)
            {
                consecutiveNetworkErrors = 0;
                if (clock.GetUtcNow() - started >= timeout)
                {
                    return new WaitOutcome { ExitCode = 2, Result = "pending", Status = lastStatus, TimedOut = true };
                }
                TimeSpan wait = ex.RetryAfter is { } retryAfter && retryAfter > currentInterval
                    ? retryAfter
                    : currentInterval;
                sleep(wait);
                if (clock.GetUtcNow() - started >= timeout)
                {
                    return new WaitOutcome { ExitCode = 2, Result = "pending", Status = lastStatus, TimedOut = true };
                }
            }
            catch (MarketRequestException ex) when (ex.IsNetworkError)
            {
                consecutiveNetworkErrors++;
                if (consecutiveNetworkErrors >= MaxConsecutiveNetworkErrors)
                {
                    return new WaitOutcome { ExitCode = 1, Result = "error", Status = lastStatus, Error = ex };
                }
                if (clock.GetUtcNow() - started >= timeout)
                {
                    return new WaitOutcome { ExitCode = 2, Result = "pending", Status = lastStatus, TimedOut = true };
                }
                sleep(currentInterval);
                if (clock.GetUtcNow() - started >= timeout)
                {
                    return new WaitOutcome { ExitCode = 2, Result = "pending", Status = lastStatus, TimedOut = true };
                }
            }
            catch (MarketRequestException ex)
            {
                return new WaitOutcome { ExitCode = 1, Result = "error", Status = lastStatus, Error = ex };
            }
        }
    }
}

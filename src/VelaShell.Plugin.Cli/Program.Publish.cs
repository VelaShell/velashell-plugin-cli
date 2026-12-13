using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using VelaShell.PluginSdk;
using VelaShell.PluginSdk.Manifest;
using VelaShell.PluginSdk.Packaging;

namespace VelaShell.Plugin.Cli;

/// <summary><c>push</c> 命令的核心入参(脱离全局命令行解析与静态 Console,便于离线单测直调)。</summary>
internal sealed record PushRequest(
    string PackagePath,
    string? ReleaseNotes = null,
    bool SkipDuplicate = false,
    bool Json = false,
    bool Wait = false,
    TimeSpan? Timeout = null);

/// <summary><c>status</c> 命令的核心入参。</summary>
internal sealed record StatusRequest(
    string? Target = null,
    bool Wait = false,
    TimeSpan? Timeout = null,
    bool Json = false);

/// <summary><c>withdraw</c> 命令的核心入参。</summary>
internal sealed record WithdrawRequest(
    string Target,
    bool Yes = false,
    bool Json = false);

/// <summary>
/// 发布相关子命令(<c>push</c> / <c>status</c> / <c>withdraw</c>)的入口与核心实现。
/// 退出码约定:0 成功、1 失败、2 尚未得出结论(pending / needs_review / --wait 超时)。
/// </summary>
internal static partial class Program
{
    private static readonly HashSet<string> PublishBooleanFlags = new(StringComparer.Ordinal)
    {
        "--wait",
        "--json",
        "--yes",
        "--skip-duplicate",
        "--trusted",
        "--allow-insecure-http"
    };

    private static readonly JsonSerializerOptions PublishJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        WriteIndented = false
    };

    /// <summary>
    /// 面向发布新命令的参数解析器:已知布尔开关绝不把紧随其后的位置参数吞成自己的值
    /// (老命令仍用 <see cref="CliOptions" />,行为零改动)。
    /// </summary>
    internal sealed class PublishOptions
    {
        private readonly Dictionary<string, string?> _named = new(StringComparer.Ordinal);

        public List<string> Positional { get; } = [];

        public static PublishOptions Parse(string[] args)
        {
            PublishOptions options = new();
            for (int i = 0; i < args.Length; i++)
            {
                string token = args[i];
                if (!token.StartsWith('-'))
                {
                    options.Positional.Add(token);
                    continue;
                }
                if (PublishBooleanFlags.Contains(token))
                {
                    options._named[token] = null;
                    continue;
                }
                options._named[token] = i + 1 < args.Length && !args[i + 1].StartsWith('-') ? args[++i] : null;
            }
            return options;
        }

        public bool Has(string name) => _named.ContainsKey(name);

        public string? Get(string name) => _named.TryGetValue(name, out string? value) ? value : null;
    }

    private static int Push(string[] args)
    {
        PublishOptions options = PublishOptions.Parse(args);
        bool json = options.Has("--json");
        try
        {
            string packagePath = options.Positional.FirstOrDefault()
                ?? throw new CliException("Missing package path. Usage: vela-plugin push <package.vpx> [options]");
            string? releaseNotes = ReadReleaseNotesOption(options);
            bool skipDuplicate = options.Has("--skip-duplicate");
            bool wait = options.Has("--wait");
            TimeSpan? timeout = ParseTimeoutOption(options);
            bool allowInsecureHttp = options.Has("--allow-insecure-http");

            if (options.Has("--trusted"))
            {
                string? source = options.Get("--source");
                string? audience = options.Get("--audience");
                using var trusted = new TrustedPublisher(source, audience, allowInsecureHttp);
                MarketPublisher? statusPublisher = null;
                try
                {
                    // --trusted --wait 时若同时配了 VELA_PLUGIN_API_KEY / --api-key,走详细状态接口;否则轮询公开接口。
                    string? optionalKey = options.Get("--api-key") ?? Environment.GetEnvironmentVariable(MarketPublisher.ApiKeyEnvironmentVariable);
                    if (wait && !string.IsNullOrEmpty(optionalKey))
                    {
                        statusPublisher = new MarketPublisher(source, optionalKey, allowInsecureHttp);
                    }
                    PushRequest trustedRequest = new(packagePath, releaseNotes, skipDuplicate, json, wait, timeout);
                    return TrustedPushCore(trustedRequest, trusted, statusPublisher, Console.Out, Console.Error);
                }
                finally
                {
                    statusPublisher?.Dispose();
                }
            }

            string apiKey = MarketPublisher.ResolveApiKey(options.Get("--api-key"));
            using var publisher = new MarketPublisher(options.Get("--source"), apiKey, allowInsecureHttp);
            PushRequest request = new(packagePath, releaseNotes, skipDuplicate, json, wait, timeout);
            return PushCore(request, publisher, Console.Out, Console.Error);
        }
        catch (Exception ex) when (ex is CliException or MarketRequestException or VpxFormatException or PluginManifestException or IOException)
        {
            return WriteCommandFailure("push", json, ex, Console.Out, Console.Error);
        }
    }

    private static int Status(string[] args)
    {
        PublishOptions options = PublishOptions.Parse(args);
        bool json = options.Has("--json");
        try
        {
            string? target = options.Positional.FirstOrDefault();
            bool wait = options.Has("--wait");
            TimeSpan? timeout = ParseTimeoutOption(options);
            bool allowInsecureHttp = options.Has("--allow-insecure-http");

            string apiKey = MarketPublisher.ResolveApiKey(options.Get("--api-key"));
            using var publisher = new MarketPublisher(options.Get("--source"), apiKey, allowInsecureHttp);
            StatusRequest request = new(target, wait, timeout, json);
            return StatusCore(request, publisher, Console.Out, Console.Error);
        }
        catch (Exception ex) when (ex is CliException or MarketRequestException or IOException)
        {
            return WriteCommandFailure("status", json, ex, Console.Out, Console.Error);
        }
    }

    private static int Withdraw(string[] args)
    {
        PublishOptions options = PublishOptions.Parse(args);
        bool json = options.Has("--json");
        try
        {
            string target = options.Positional.FirstOrDefault()
                ?? throw new CliException("Missing version target. Usage: vela-plugin withdraw <id>@<version> --yes");
            bool yes = options.Has("--yes");
            bool allowInsecureHttp = options.Has("--allow-insecure-http");

            // 先在本地完成格式与 --yes 校验,不通过绝不连网也不要求密钥。
            if (!TrySplitExactVersionTarget(target, out _, out _))
            {
                return WriteError("withdraw", json,
                    $"Invalid target '{target}'. Expected <id>@<version> (for example, acme.snippets@1.0.0).",
                    null, null, Console.Out, Console.Error);
            }
            if (!yes)
            {
                return WriteError("withdraw", json,
                    $"Withdrawing {target} will physically delete this published package from the marketplace and cannot be undone. Pass --yes to confirm.",
                    null, null, Console.Out, Console.Error);
            }

            string apiKey = MarketPublisher.ResolveApiKey(options.Get("--api-key"));
            using var publisher = new MarketPublisher(options.Get("--source"), apiKey, allowInsecureHttp);
            return WithdrawCore(new WithdrawRequest(target, yes, json), publisher, Console.Out, Console.Error);
        }
        catch (Exception ex) when (ex is CliException or MarketRequestException or IOException)
        {
            return WriteCommandFailure("withdraw", json, ex, Console.Out, Console.Error);
        }
    }

    /// <summary>执行 <c>withdraw</c> 核心逻辑:校验 <c>&lt;id&gt;@&lt;version&gt;</c> 与 <c>--yes</c> 后调用商店撤回接口。</summary>
    internal static int WithdrawCore(
        WithdrawRequest request,
        MarketPublisher publisher,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (!TrySplitExactVersionTarget(request.Target, out string id, out string version))
        {
            return WriteError("withdraw", request.Json,
                $"Invalid target '{request.Target}'. Expected <id>@<version> (for example, acme.snippets@1.0.0).",
                null, null, stdout, stderr);
        }
        if (!request.Yes)
        {
            return WriteError("withdraw", request.Json,
                $"Withdrawing {id}@{version} will physically delete this published package from the marketplace and cannot be undone. Pass --yes to confirm.",
                null, null, stdout, stderr);
        }

        try
        {
            publisher.Withdraw(id, version);
        }
        catch (MarketRequestException ex)
        {
            return WriteCommandFailure("withdraw", request.Json, ex, stdout, stderr);
        }

        if (request.Json)
        {
            WriteJson(stdout, new
            {
                ok = true,
                command = "withdraw",
                market = publisher.BaseUrl,
                pluginId = id,
                version,
                result = "withdrawn",
                state = "withdrawn",
                final = true,
                findings = Array.Empty<object>()
            });
        }
        else
        {
            stdout.WriteLine($"Withdrew {id}@{version} from {publisher.BaseUrl}.");
        }
        return 0;
    }

    private static bool TrySplitExactVersionTarget(string? target, out string id, out string version)
    {
        id = "";
        version = "";
        if (string.IsNullOrWhiteSpace(target))
        {
            return false;
        }
        int at = target.IndexOf('@', StringComparison.Ordinal);
        if (at <= 0 || at >= target.Length - 1)
        {
            return false;
        }
        string left = target[..at];
        string right = target[(at + 1)..];
        if (right.Contains('@', StringComparison.Ordinal) || string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
        {
            return false;
        }
        id = left;
        version = right;
        return true;
    }

    /// <summary>执行 <c>push</c> 核心逻辑:校验本地包 → 读清单 → 流式上传 → 可选等待检测结果。</summary>
    internal static int PushCore(
        PushRequest request,
        MarketPublisher publisher,
        TextWriter stdout,
        TextWriter stderr,
        Action<TimeSpan>? sleep = null,
        TimeProvider? clock = null)
    {
        string fullPath = Path.GetFullPath(request.PackagePath);
        if (!File.Exists(fullPath))
        {
            return WriteError("push", request.Json, $"Package not found: {fullPath}", null, null, stdout, stderr);
        }

        PluginManifest manifest;
        long packageSize;
        string? localFileSha256 = null;
        try
        {
            packageSize = new FileInfo(fullPath).Length;
            manifest = ReadPackageManifest(fullPath);
            if (request.Wait)
            {
                localFileSha256 = PluginInstaller.FileDigest(fullPath);
            }
        }
        catch (Exception ex) when (ex is VpxFormatException or PluginManifestException or CliException or IOException)
        {
            return WriteCommandFailure("push", request.Json, ex, stdout, stderr);
        }

        // --json 时人读的提示全部走 stderr,保持 stdout 只有一个纯 JSON 对象。
        TextWriter progressOut = request.Json ? stderr : stdout;
        progressOut.WriteLine($"pushing {manifest.Id} {manifest.Version} ({Format.Bytes(packageSize)}) to {publisher.BaseUrl}");

        PublishPushResult result;
        try
        {
            result = publisher.Push(fullPath, request.ReleaseNotes);
        }
        catch (MarketRequestException ex)
        {
            return WriteCommandFailure("push", request.Json, ex, stdout, stderr);
        }

        if (result.Duplicate)
        {
            if (request.SkipDuplicate)
            {
                if (request.Json)
                {
                    WriteJson(stdout, new
                    {
                        ok = true,
                        command = "push",
                        market = publisher.BaseUrl,
                        pluginId = manifest.Id,
                        version = manifest.Version,
                        result = "duplicate",
                        state = "published",
                        final = true,
                        findings = Array.Empty<object>()
                    });
                }
                else
                {
                    stdout.WriteLine($"Skipped {manifest.Id} {manifest.Version}: already published (--skip-duplicate).");
                }
                return 0;
            }

            string dupMessage = $"{manifest.Id} {manifest.Version} is already published. "
                                + "Bump the version number, or pass --skip-duplicate to ignore already-published versions.";
            return WriteError("push", request.Json, dupMessage, null, 409, stdout, stderr);
        }

        string pluginId = string.IsNullOrEmpty(result.PluginId) ? manifest.Id : result.PluginId;
        string version = string.IsNullOrEmpty(result.Version) ? manifest.Version : result.Version;

        if (!request.Wait)
        {
            if (request.Json)
            {
                WriteJson(stdout, new
                {
                    ok = true,
                    command = "push",
                    market = publisher.BaseUrl,
                    pluginId,
                    version,
                    result = "accepted",
                    state = "pending",
                    final = false,
                    findings = Array.Empty<object>()
                });
            }
            else
            {
                stdout.WriteLine($"Accepted {pluginId} {version} (status: {result.Status ?? "Quarantined"}).");
                stdout.WriteLine($"Track status with: vela-plugin status {pluginId}@{version}");
            }
            return 0;
        }

        progressOut.WriteLine($"Accepted {pluginId} {version}; waiting for marketplace inspection...");
        WaitOutcome outcome = PublishWait.Run(
            () => publisher.GetStatus(pluginId, version),
            sleep ?? Thread.Sleep,
            clock ?? TimeProvider.System,
            request.Timeout ?? PublishWait.DefaultTimeout,
            localFileSha256);

        return RenderWaitOutcome("push", publisher.BaseUrl, pluginId, version, outcome, request.Json, stdout, stderr);
    }

    /// <summary>执行 <c>push --trusted</c> 核心逻辑:校验本地包 → 申请 OIDC 令牌并上传 → 可选等待发布结果。</summary>
    internal static int TrustedPushCore(
        PushRequest request,
        TrustedPublisher trusted,
        MarketPublisher? statusPublisher,
        TextWriter stdout,
        TextWriter stderr,
        Action<TimeSpan>? sleep = null,
        TimeProvider? clock = null)
    {
        string fullPath = Path.GetFullPath(request.PackagePath);
        if (!File.Exists(fullPath))
        {
            return WriteError("push", request.Json, $"Package not found: {fullPath}", null, null, stdout, stderr);
        }

        PluginManifest manifest;
        long packageSize;
        string? localFileSha256 = null;
        try
        {
            packageSize = new FileInfo(fullPath).Length;
            manifest = ReadPackageManifest(fullPath);
            if (request.Wait && statusPublisher is not null)
            {
                localFileSha256 = PluginInstaller.FileDigest(fullPath);
            }
        }
        catch (Exception ex) when (ex is VpxFormatException or PluginManifestException or CliException or IOException)
        {
            return WriteCommandFailure("push", request.Json, ex, stdout, stderr);
        }

        TextWriter progressOut = request.Json ? stderr : stdout;
        progressOut.WriteLine($"pushing {manifest.Id} {manifest.Version} ({Format.Bytes(packageSize)}) to {trusted.BaseUrl} (trusted OIDC)");

        PublishPushResult result;
        try
        {
            result = trusted.Push(fullPath, request.ReleaseNotes);
        }
        catch (MarketRequestException ex)
        {
            return WriteCommandFailure("push", request.Json, ex, stdout, stderr);
        }

        if (result.Duplicate)
        {
            if (request.SkipDuplicate)
            {
                if (request.Json)
                {
                    WriteJson(stdout, new
                    {
                        ok = true,
                        command = "push",
                        market = trusted.BaseUrl,
                        pluginId = manifest.Id,
                        version = manifest.Version,
                        result = "duplicate",
                        state = "published",
                        final = true,
                        findings = Array.Empty<object>()
                    });
                }
                else
                {
                    stdout.WriteLine($"Skipped {manifest.Id} {manifest.Version}: already published (--skip-duplicate).");
                }
                return 0;
            }

            string dupMessage = $"{manifest.Id} {manifest.Version} is already published. "
                                + "Bump the version number, or pass --skip-duplicate to ignore already-published versions.";
            return WriteError("push", request.Json, dupMessage, null, 409, stdout, stderr);
        }

        string pluginId = string.IsNullOrEmpty(result.PluginId) ? manifest.Id : result.PluginId;
        string version = string.IsNullOrEmpty(result.Version) ? manifest.Version : result.Version;

        if (!request.Wait)
        {
            if (request.Json)
            {
                WriteJson(stdout, new
                {
                    ok = true,
                    command = "push",
                    market = trusted.BaseUrl,
                    pluginId,
                    version,
                    result = "accepted",
                    state = "pending",
                    final = false,
                    findings = Array.Empty<object>()
                });
            }
            else
            {
                stdout.WriteLine($"Accepted {pluginId} {version} (status: {result.Status ?? "Quarantined"}).");
            }
            return 0;
        }

        if (statusPublisher is not null)
        {
            progressOut.WriteLine($"Accepted {pluginId} {version}; waiting for marketplace inspection...");
            WaitOutcome outcome = PublishWait.Run(
                () => statusPublisher.GetStatus(pluginId, version),
                sleep ?? Thread.Sleep,
                clock ?? TimeProvider.System,
                request.Timeout ?? PublishWait.DefaultTimeout,
                localFileSha256);
            return RenderWaitOutcome("push", trusted.BaseUrl, pluginId, version, outcome, request.Json, stdout, stderr);
        }

        progressOut.WriteLine($"Accepted {pluginId} {version}; polling public listing until published...");
        PublicWaitOutcome publicOutcome = TrustedPublisher.WaitPublic(
            () => trusted.TryGetPublicPlugin(pluginId),
            version,
            sleep ?? Thread.Sleep,
            clock ?? TimeProvider.System,
            request.Timeout ?? PublishWait.DefaultTimeout);

        if (publicOutcome.Error is not null)
        {
            return WriteCommandFailure("push", request.Json, publicOutcome.Error, stdout, stderr);
        }
        if (publicOutcome.Published)
        {
            if (request.Json)
            {
                WriteJson(stdout, new
                {
                    ok = true,
                    command = "push",
                    market = trusted.BaseUrl,
                    pluginId,
                    version,
                    result = "published",
                    state = "published",
                    final = true,
                    findings = Array.Empty<object>()
                });
            }
            else
            {
                stdout.WriteLine($"Published {pluginId}@{version} on {trusted.BaseUrl}.");
            }
            return 0;
        }

        const string timeoutNote = "Timed out waiting for the version to appear publicly. Without an API key, rejection or review reasons cannot be viewed; check 'My Uploads' on the marketplace.";
        if (request.Json)
        {
            WriteJson(stdout, new
            {
                ok = true,
                command = "push",
                market = trusted.BaseUrl,
                pluginId,
                version,
                result = "pending",
                state = "pending",
                final = false,
                findings = Array.Empty<object>()
            });
            stderr.WriteLine($"warning: {timeoutNote}");
        }
        else
        {
            stderr.WriteLine($"warning: {timeoutNote}");
        }
        return 2;
    }

    /// <summary>执行 <c>status</c> 核心逻辑:支持无参(whoami+plugins)、&lt;id&gt;(版本表)、&lt;id&gt;@&lt;ver&gt;(单版本状态与 --wait)。</summary>
    internal static int StatusCore(
        StatusRequest request,
        MarketPublisher publisher,
        TextWriter stdout,
        TextWriter stderr,
        Action<TimeSpan>? sleep = null,
        TimeProvider? clock = null)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(request.Target))
            {
                if (request.Wait)
                {
                    return WriteError("status", request.Json, "--wait requires a specific version target (<id>@<version>).", null, null, stdout, stderr);
                }
                PublishWhoAmI key = publisher.WhoAmI();
                PublishPluginItem[] plugins = publisher.ListPlugins();
                if (request.Json)
                {
                    WriteJson(stdout, new
                    {
                        ok = true,
                        command = "status",
                        market = publisher.BaseUrl,
                        key = new
                        {
                            keyId = key.KeyId,
                            name = key.Name,
                            patterns = key.Patterns,
                            permissions = key.Permissions,
                            expiresAt = key.ExpiresAt
                        },
                        plugins = plugins.Select(p => new
                        {
                            id = p.Id,
                            displayName = p.DisplayName,
                            latestVersion = p.LatestVersion,
                            isUnlisted = p.IsUnlisted,
                            updatedAt = p.UpdatedAt
                        }).ToArray()
                    });
                }
                else
                {
                    stdout.WriteLine($"API Key     {key.KeyId} ({key.Name})");
                    stdout.WriteLine($"  patterns    {string.Join(", ", key.Patterns)}");
                    stdout.WriteLine($"  permissions {string.Join(", ", key.Permissions)}");
                    stdout.WriteLine($"  expires     {key.ExpiresAt:O}");
                    stdout.WriteLine($"  market      {publisher.BaseUrl}");
                    if (plugins.Length == 0)
                    {
                        stdout.WriteLine("Plugins     (none in scope)");
                    }
                    else
                    {
                        stdout.WriteLine($"Plugins ({plugins.Length}):");
                        foreach (PublishPluginItem p in plugins)
                        {
                            string ver = p.LatestVersion ?? "(unreleased)";
                            string unlisted = p.IsUnlisted ? " [unlisted]" : "";
                            stdout.WriteLine($"  {p.Id,-32} {ver,-14} {p.DisplayName}{unlisted}");
                        }
                    }
                }
                return 0;
            }

            (string id, string? version) = SplitIdAndVersion(request.Target);
            if (version is null)
            {
                if (request.Wait)
                {
                    return WriteError("status", request.Json, "--wait requires a specific version target (<id>@<version>).", null, null, stdout, stderr);
                }
                PublishVersionItem[] versions = publisher.ListVersions(id);
                if (request.Json)
                {
                    WriteJson(stdout, new
                    {
                        ok = true,
                        command = "status",
                        market = publisher.BaseUrl,
                        pluginId = id,
                        versions = versions.Select(v => new
                        {
                            version = v.Version,
                            status = v.Status,
                            state = v.State,
                            final = v.Final,
                            uploadedAt = v.UploadedAt,
                            publishedAt = v.PublishedAt,
                            packageSize = v.PackageSize,
                            publishedVia = v.PublishedVia
                        }).ToArray()
                    });
                }
                else
                {
                    stdout.WriteLine($"{id} ({versions.Length} version(s)) - {publisher.BaseUrl}");
                    foreach (PublishVersionItem v in versions)
                    {
                        string via = string.IsNullOrEmpty(v.PublishedVia) ? "" : $"  via {v.PublishedVia}";
                        stdout.WriteLine($"  {v.Version,-16} {v.State,-13} {v.Status,-12} {Format.Bytes(v.PackageSize),-10}{via}");
                    }
                }
                return 0;
            }

            if (request.Wait)
            {
                WaitOutcome outcome = PublishWait.Run(
                    () => publisher.GetStatus(id, version),
                    sleep ?? Thread.Sleep,
                    clock ?? TimeProvider.System,
                    request.Timeout ?? PublishWait.DefaultTimeout,
                    expectedFileSha256: null);
                return RenderWaitOutcome("status", publisher.BaseUrl, id, version, outcome, request.Json, stdout, stderr);
            }

            PublishVersionStatus single = publisher.GetStatus(id, version);
            int exitCode = ExitCodeForState(single.State);
            RenderVersionStatus("status", publisher.BaseUrl, single, single.State, exitCode, timedOut: false, request.Json, stdout, stderr);
            return exitCode;
        }
        catch (MarketRequestException ex)
        {
            return WriteCommandFailure("status", request.Json, ex, stdout, stderr);
        }
    }

    internal static int ExitCodeForState(string state) =>
        state.ToLowerInvariant() switch
        {
            "published" => 0,
            "pending" or "needs_review" => 2,
            _ => 1
        };

    private static int RenderWaitOutcome(
        string command,
        string market,
        string pluginId,
        string version,
        WaitOutcome outcome,
        bool json,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (outcome.Error is not null)
        {
            return WriteCommandFailure(command, json, outcome.Error, stdout, stderr);
        }
        if (outcome.DigestMismatchWarning is not null)
        {
            return WriteError(command, json, outcome.DigestMismatchWarning, "digest_mismatch", null, stdout, stderr);
        }
        if (outcome.TimedOut)
        {
            if (outcome.Status is { } timedOutStatus)
            {
                RenderVersionStatus(command, market, timedOutStatus, "pending", exitCode: 2, timedOut: true, json, stdout, stderr);
            }
            else
            {
                RenderTimedOutWithoutStatus(command, market, pluginId, version, json, stdout, stderr);
            }
            return 2;
        }
        if (outcome.Status is { } status)
        {
            RenderVersionStatus(command, market, status, outcome.Result, outcome.ExitCode, timedOut: false, json, stdout, stderr);
            return outcome.ExitCode;
        }
        return WriteError(command, json, $"Timed out waiting for {pluginId}@{version}.", "timeout", null, stdout, stderr);
    }

    private static void RenderTimedOutWithoutStatus(
        string command,
        string market,
        string pluginId,
        string version,
        bool json,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (json)
        {
            WriteJson(stdout, new
            {
                ok = true,
                command,
                market,
                pluginId,
                version,
                result = "pending",
                state = (string?)null,
                final = false,
                findings = Array.Empty<object>()
            });
            stderr.WriteLine($"warning: timed out waiting for {pluginId}@{version}; no status was received from the marketplace.");
            return;
        }

        stdout.WriteLine($"{pluginId}@{version}  pending");
        stderr.WriteLine($"warning: timed out waiting for {pluginId}@{version}; no status was received from the marketplace.");
    }

    private static void RenderVersionStatus(
        string command,
        string market,
        PublishVersionStatus status,
        string result,
        int exitCode,
        bool timedOut,
        bool json,
        TextWriter stdout,
        TextWriter stderr)
    {
        PublishScanFinding[] findings = status.Scan?.Findings ?? [];
        if (json)
        {
            WriteJson(stdout, new
            {
                ok = exitCode != 1,
                command,
                market,
                pluginId = status.PluginId,
                version = status.Version,
                result,
                state = status.State,
                final = status.Final,
                findings = findings.Select(f => new
                {
                    code = f.Code,
                    severity = f.Severity,
                    message = f.Message,
                    path = f.Path
                }).ToArray()
            });
            return;
        }

        stdout.WriteLine($"{status.PluginId}@{status.Version}  {status.State} ({status.Status})");
        if (!string.IsNullOrEmpty(status.Signature))
        {
            stdout.WriteLine($"  signature    {status.Signature}");
        }
        if (!string.IsNullOrEmpty(status.PublishedVia))
        {
            stdout.WriteLine($"  publishedVia {status.PublishedVia}");
        }
        if (!string.IsNullOrEmpty(status.FileSha256))
        {
            stdout.WriteLine($"  fileSha256   {status.FileSha256}");
        }
        if (findings.Length > 0)
        {
            stdout.WriteLine("  findings:");
            foreach (PublishScanFinding f in findings)
            {
                string loc = string.IsNullOrEmpty(f.Path) ? "" : $" ({f.Path})";
                stdout.WriteLine($"    [{f.Severity}] {f.Code}: {f.Message}{loc}");
            }
        }
        if (timedOut)
        {
            stderr.WriteLine("warning: timed out while the package is still pending inspection.");
        }
        else if (string.Equals(status.State, "needs_review", StringComparison.OrdinalIgnoreCase))
        {
            stdout.WriteLine("Note: this package requires manual moderator review. Do not retry pushing the same version.");
        }
        else if (string.Equals(status.State, "errored", StringComparison.OrdinalIgnoreCase))
        {
            stderr.WriteLine("error: inspection engine errored; it is safe to re-push the same package later.");
        }
    }

    internal static PluginManifest ReadPackageManifest(string packagePath)
    {
        using Stream payload = VpxContainer.OpenPayload(packagePath);
        using var archive = new ZipArchive(payload, ZipArchiveMode.Read);
        ZipArchiveEntry entry = archive.GetEntry(PluginManifestReader.FileName)
            ?? throw new CliException($"Package '{Path.GetFileName(packagePath)}' does not contain {PluginManifestReader.FileName}.");
        using StreamReader reader = new(entry.Open(), Encoding.UTF8);
        PluginManifest manifest = PluginManifestReader.Parse(reader.ReadToEnd());
        ManifestVersionRules.Require(manifest);
        return manifest;
    }

    internal static string? ReadReleaseNotesOption(PublishOptions options)
    {
        string? inline = options.Get("--release-notes");
        string? file = options.Get("--release-notes-file");
        bool hasInline = options.Has("--release-notes");
        bool hasFile = options.Has("--release-notes-file");
        if (hasInline && hasFile)
        {
            throw new CliException("Specify either --release-notes or --release-notes-file, not both.");
        }
        if (hasInline)
        {
            return inline ?? throw new CliException("Missing value for --release-notes. If your release notes start with '-', use --release-notes-file <path>.");
        }
        if (hasFile)
        {
            if (string.IsNullOrWhiteSpace(file))
            {
                throw new CliException("Missing path for --release-notes-file.");
            }
            string full = Path.GetFullPath(file);
            if (!File.Exists(full))
            {
                throw new CliException($"Release notes file not found: {full}");
            }
            return File.ReadAllText(full, Encoding.UTF8);
        }
        return null;
    }

    internal static TimeSpan? ParseTimeoutOption(PublishOptions options)
    {
        if (!options.Has("--timeout"))
        {
            return null;
        }
        string? raw = options.Get("--timeout");
        if (!int.TryParse(raw, out int seconds) || seconds < 1)
        {
            throw new CliException("--timeout must be a positive integer number of seconds.");
        }
        return TimeSpan.FromSeconds(seconds);
    }

    internal static int WriteCommandFailure(string command, bool json, Exception ex, TextWriter stdout, TextWriter stderr)
    {
        if (ex is MarketRequestException mre)
        {
            return WriteError(command, json, mre.Message, mre.Code, mre.StatusCode, stdout, stderr);
        }
        return WriteError(command, json, ex.Message, null, null, stdout, stderr);
    }

    internal static int WriteError(string command, bool json, string message, string? code, int? httpStatus, TextWriter stdout, TextWriter stderr)
    {
        if (json)
        {
            WriteJson(stdout, new
            {
                ok = false,
                command,
                error = message,
                code,
                httpStatus
            });
        }
        else
        {
            stderr.WriteLine($"error: {message}");
        }
        return 1;
    }

    internal static void WriteJson(TextWriter writer, object payload) =>
        writer.WriteLine(JsonSerializer.Serialize(payload, PublishJsonOptions));
}

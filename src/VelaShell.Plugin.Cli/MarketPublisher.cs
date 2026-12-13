using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VelaShell.Plugin.Cli;

/// <summary>商店发布接口请求失败异常,携带 HTTP 状态码、商店错误码与可选的 Retry-After 等待时长。</summary>
internal sealed class MarketRequestException(
    int? statusCode,
    string? code,
    string message,
    TimeSpan? retryAfter = null,
    bool isNetworkError = false) : Exception(message)
{
    /// <summary>HTTP 状态码;网络故障或超时时为空。</summary>
    public int? StatusCode { get; } = statusCode;

    /// <summary>商店返回体里的机器可读错误码(如 <c>out_of_scope</c>),没有时为空。</summary>
    public string? Code { get; } = code;

    /// <summary>收到 429 时的建议等待时间(取自 <c>Retry-After</c>)。</summary>
    public TimeSpan? RetryAfter { get; } = retryAfter;

    /// <summary>是否为连接失败或超时等网络层故障(供轮询重试判断)。</summary>
    public bool IsNetworkError { get; } = isNetworkError;
}

/// <summary><c>GET /api/publish/whoami</c> 的应答。</summary>
internal sealed record PublishWhoAmI
{
    public string KeyId { get; init; } = "";
    public string Name { get; init; } = "";
    public string[] Patterns { get; init; } = [];
    public string[] Permissions { get; init; } = [];
    public DateTimeOffset ExpiresAt { get; init; }
}

/// <summary><c>GET /api/publish/plugins</c> 的单条插件项。</summary>
internal sealed record PublishPluginItem
{
    public string Id { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string? LatestVersion { get; init; }
    public bool IsUnlisted { get; init; }
    public DateTimeOffset UpdatedAt { get; init; }
}

/// <summary><c>GET /api/publish/plugins/{id}/versions</c> 的单条版本项。</summary>
internal sealed record PublishVersionItem
{
    public string Version { get; init; } = "";
    public string Status { get; init; } = "";
    public string State { get; init; } = "";
    public bool Final { get; init; }
    public DateTimeOffset UploadedAt { get; init; }
    public DateTimeOffset? PublishedAt { get; init; }
    public long PackageSize { get; init; }
    public string? PublishedVia { get; init; }
}

/// <summary>单条检测发现。</summary>
internal sealed record PublishScanFinding
{
    public string Code { get; init; } = "";
    public string Severity { get; init; } = "";
    public string Message { get; init; } = "";
    public string? Path { get; init; }
}

/// <summary>版本检测报告。</summary>
internal sealed record PublishScanReport
{
    public string Verdict { get; init; } = "";
    public DateTimeOffset? StartedAt { get; init; }
    public DateTimeOffset? CompletedAt { get; init; }
    public Dictionary<string, string>? Engines { get; init; }
    public PublishScanFinding[] Findings { get; init; } = [];
}

/// <summary><c>GET /api/publish/plugins/{id}/versions/{version}</c> 的应答。</summary>
internal sealed record PublishVersionStatus
{
    public string PluginId { get; init; } = "";
    public string Version { get; init; } = "";
    public string Status { get; init; } = "";
    public string State { get; init; } = "";
    public bool Final { get; init; }
    public DateTimeOffset UploadedAt { get; init; }
    public DateTimeOffset? PublishedAt { get; init; }
    public long PackageSize { get; init; }
    public string? FileSha256 { get; init; }
    public string? PayloadSha256 { get; init; }
    public string? Signature { get; init; }
    public string? PublishedVia { get; init; }
    public PublishScanReport? Scan { get; init; }
}

/// <summary><c>POST /api/publish/uploads</c> 的结果(202 Accepted 或 409 Duplicate)。</summary>
internal sealed record PublishPushResult
{
    public bool Duplicate { get; init; }
    public string PluginId { get; init; } = "";
    public string Version { get; init; } = "";
    public string? Status { get; init; }
    public string? Message { get; init; }
}

internal sealed record PublishErrorBody
{
    public string? Error { get; init; }
    public string? Detail { get; init; }
    public string? Code { get; init; }
}

/// <summary>
/// 插件商店发布接口(<c>/api/publish/*</c>)的同步客户端。
/// 安全边界:带密钥的请求不跟随重定向,非回环明文 HTTP 默认拒绝,所有输出与异常中绝不出现密钥本身。
/// 刻意全同步(<see cref="HttpClient.Send(HttpRequestMessage, CancellationToken)" />),避免 <c>runtime-async=on</c> 下的异步复杂度。
/// </summary>
internal sealed class MarketPublisher : IDisposable
{
    /// <summary>读取 API 密钥的环境变量名。</summary>
    public const string ApiKeyEnvironmentVariable = "VELA_PLUGIN_API_KEY";

    private const string KeyPrefix = "vela_";
    private const int KeyTotalLength = 88;
    private const int KeySeparatorIndex = 17;
    private const int KeyChecksumStart = 82;

    private static readonly TimeSpan MetadataTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan UploadTimeout = TimeSpan.FromMinutes(30);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly HttpClient _http;
    private readonly string _apiKey;

    /// <summary>商店根地址(无尾斜杠)。</summary>
    public string BaseUrl { get; }

    /// <summary>创建发布客户端(使用系统网络栈且禁用自动重定向)。</summary>
    public MarketPublisher(string? baseUrl, string apiKey, bool allowInsecureHttp = false)
        : this(baseUrl, apiKey, allowInsecureHttp, handler: null)
    {
    }

    /// <summary>测试注入用构造:允许传入假的 <see cref="HttpMessageHandler" />。</summary>
    internal MarketPublisher(string? baseUrl, string apiKey, bool allowInsecureHttp, HttpMessageHandler? handler)
    {
        BaseUrl = Marketplace.ResolveBaseUrl(baseUrl);
        RequireTransportSecurity(BaseUrl, allowInsecureHttp);
        RequireWellFormed(apiKey);
        _apiKey = apiKey;

        HttpMessageHandler effectiveHandler = handler ?? new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            // 带密钥的请求绝不自动跟随重定向,免得凭据被转给第三方域名。
            AllowAutoRedirect = false
        };
        _http = new HttpClient(effectiveHandler, disposeHandler: handler is null)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("vela-plugin", Marketplace.ToolVersion));
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    /// <summary>按「命令行参数 → 环境变量」顺序读取 API 密钥;都没有则报错并提示环境变量名。</summary>
    public static string ResolveApiKey(string? option)
    {
        if (option is not null)
        {
            return option.Length > 0
                ? option
                : throw new CliException($"API key passed to --api-key is empty. Provide a valid key or set {ApiKeyEnvironmentVariable}.");
        }
        string? fromEnv = Environment.GetEnvironmentVariable(ApiKeyEnvironmentVariable);
        if (!string.IsNullOrEmpty(fromEnv))
        {
            return fromEnv;
        }
        throw new CliException(
            $"Missing API key. Set the {ApiKeyEnvironmentVariable} environment variable (recommended) or pass --api-key <key>.");
    }

    /// <summary>
    /// 在发请求前本机校验密钥前缀、长度、字符集与末尾 6 位 SHA-256 校验位。
    /// 截断或贴错的密钥直接本地拒绝,绝不外发,且报错消息绝不回显密钥内容。
    /// </summary>
    public static void RequireWellFormed(string? apiKey)
    {
        if (!IsWellFormed(apiKey))
        {
            throw new CliException(
                "API key looks malformed or truncated. Expected an 88-character lowercase key starting with 'vela_'.");
        }
    }

    /// <summary>检查密钥是否满足格式与校验位要求。</summary>
    internal static bool IsWellFormed(string? value)
    {
        if (value is null || value.Length != KeyTotalLength)
        {
            return false;
        }
        if (!value.StartsWith(KeyPrefix, StringComparison.Ordinal) || value[KeySeparatorIndex] != '_')
        {
            return false;
        }
        if (!IsLowerHex(value.AsSpan(5, 12)) || !IsLowerHex(value.AsSpan(18, 70)))
        {
            return false;
        }
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(value[..KeyChecksumStart]));
        string expectedCheck = Convert.ToHexStringLower(digest.AsSpan(0, 3));
        return string.Equals(expectedCheck, value[KeyChecksumStart..], StringComparison.Ordinal);
    }

    /// <summary>阻止把凭据经明文 HTTP 发往非回环主机(除非显式传入 <c>--allow-insecure-http</c>)。</summary>
    internal static void RequireTransportSecurity(string baseUrl, bool allowInsecureHttp)
    {
        Uri uri = new(baseUrl, UriKind.Absolute);
        if (uri.Scheme == Uri.UriSchemeHttp && !allowInsecureHttp && !IsLoopbackHost(uri.Host))
        {
            throw new CliException(
                $"Refusing to send credentials over plain HTTP to '{uri.Host}'. "
                + "Use an https:// URL, or pass --allow-insecure-http for a trusted internal marketplace.");
        }
    }

    /// <summary>查看当前密钥信息(<c>GET /api/publish/whoami</c>)。</summary>
    public PublishWhoAmI WhoAmI() =>
        SendJson<PublishWhoAmI>(HttpMethod.Get, $"{BaseUrl}/api/publish/whoami", MetadataTimeout);

    /// <summary>列出密钥范围内归自己所有的插件(<c>GET /api/publish/plugins</c>)。</summary>
    public PublishPluginItem[] ListPlugins() =>
        SendJson<PublishPluginItem[]>(HttpMethod.Get, $"{BaseUrl}/api/publish/plugins", MetadataTimeout);

    /// <summary>列出指定插件的全部版本(<c>GET /api/publish/plugins/{id}/versions</c>)。</summary>
    public PublishVersionItem[] ListVersions(string id) =>
        SendJson<PublishVersionItem[]>(HttpMethod.Get,
            $"{BaseUrl}/api/publish/plugins/{Uri.EscapeDataString(id)}/versions", MetadataTimeout);

    /// <summary>查看单个版本的检测状态与发现(<c>GET /api/publish/plugins/{id}/versions/{version}</c>)。</summary>
    public PublishVersionStatus GetStatus(string id, string version) =>
        SendJson<PublishVersionStatus>(HttpMethod.Get,
            $"{BaseUrl}/api/publish/plugins/{Uri.EscapeDataString(id)}/versions/{Uri.EscapeDataString(version)}",
            MetadataTimeout);

    /// <summary>流式上传 <c>.vpx</c> 包到 <c>POST /api/publish/uploads</c>。</summary>
    public PublishPushResult Push(string packagePath, string? releaseNotes = null)
    {
        string url = $"{BaseUrl}/api/publish/uploads";
        using var cts = new CancellationTokenSource(UploadTimeout);
        using FileStream fileStream = File.OpenRead(packagePath);
        using var form = new MultipartFormDataContent();
        using var fileContent = new StreamContent(fileStream);
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(fileContent, "file", Path.GetFileName(packagePath));
        if (!string.IsNullOrEmpty(releaseNotes))
        {
            form.Add(new StringContent(releaseNotes, Encoding.UTF8), "releaseNotes");
        }

        using var request = CreateRequest(HttpMethod.Post, url);
        request.Content = form;
        using HttpResponseMessage response = SendCore(request, cts.Token);

        if (response.StatusCode == HttpStatusCode.Accepted)
        {
            PublishPushResult? parsed = TryDeserialize<PublishPushResult>(response, cts.Token);
            return parsed ?? new PublishPushResult { Status = "Quarantined" };
        }
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            PublishErrorBody? error = TryReadErrorBody(response, cts.Token);
            return new PublishPushResult
            {
                Duplicate = true,
                Status = "Conflict",
                Message = error?.Error ?? error?.Detail ?? "This version is already published."
            };
        }

        ThrowForFailure(response, url, cts.Token);
        throw new InvalidOperationException("Unreachable.");
    }

    /// <summary>撤回指定已发布版本(<c>POST /api/publish/plugins/{id}/versions/{version}/withdraw</c>)。</summary>
    public void Withdraw(string id, string version)
    {
        string url = $"{BaseUrl}/api/publish/plugins/{Uri.EscapeDataString(id)}/versions/{Uri.EscapeDataString(version)}/withdraw";
        using var cts = new CancellationTokenSource(MetadataTimeout);
        using var request = CreateRequest(HttpMethod.Post, url);
        using HttpResponseMessage response = SendCore(request, cts.Token);
        if (response.StatusCode == HttpStatusCode.NoContent || response.IsSuccessStatusCode)
        {
            return;
        }
        ThrowForFailure(response, url, cts.Token);
    }

    private T SendJson<T>(HttpMethod method, string url, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        using var request = CreateRequest(method, url);
        using HttpResponseMessage response = SendCore(request, cts.Token);
        if (!response.IsSuccessStatusCode)
        {
            ThrowForFailure(response, url, cts.Token);
        }
        try
        {
            using Stream stream = response.Content.ReadAsStream(cts.Token);
            return JsonSerializer.Deserialize<T>(stream, JsonOptions)
                   ?? throw new MarketRequestException((int)response.StatusCode, null,
                       $"The marketplace returned an empty body for {url}.");
        }
        catch (OperationCanceledException)
        {
            throw new MarketRequestException(null, null, $"Timed out talking to {request.RequestUri?.Host}.", isNetworkError: true);
        }
        catch (JsonException ex)
        {
            throw new MarketRequestException((int)response.StatusCode, null,
                $"The marketplace returned a non-JSON response ({url}): {ex.Message}. "
                + "Check that --source points to a VelaShell marketplace.");
        }
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string url)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
        return request;
    }

    private HttpResponseMessage SendCore(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        try
        {
            // 使用 ResponseContentRead 确保读完应答体同样受本次 CancellationToken 的超时约束。
            HttpResponseMessage response = _http.Send(request, HttpCompletionOption.ResponseContentRead, cancellationToken);
            int status = (int)response.StatusCode;
            if (status is >= 300 and < 400)
            {
                string target = response.Headers.Location?.ToString() ?? "(unknown)";
                response.Dispose();
                throw new MarketRequestException(status, "redirect_not_followed",
                    $"The marketplace redirected the request to '{target}'. "
                    + "Requests carrying credentials do not follow redirects; point --source to the final URL.");
            }
            return response;
        }
        catch (MarketRequestException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw new MarketRequestException(null, null, $"Timed out talking to {request.RequestUri?.Host}.", isNetworkError: true);
        }
        catch (HttpRequestException ex)
        {
            throw new MarketRequestException(null, null, $"Cannot reach {request.RequestUri?.Host}: {ex.Message}", isNetworkError: true);
        }
    }

    private static void ThrowForFailure(HttpResponseMessage response, string url, CancellationToken cancellationToken)
    {
        int status = (int)response.StatusCode;
        PublishErrorBody? body = TryReadErrorBody(response, cancellationToken);
        string? detail = FirstNonEmpty(body?.Error, body?.Detail);
        string? code = string.IsNullOrWhiteSpace(body?.Code) ? null : body.Code;
        TimeSpan? retryAfter = response.StatusCode == HttpStatusCode.TooManyRequests ? ReadRetryAfter(response) : null;

        string message;
        if (response.StatusCode == HttpStatusCode.NotFound && detail is null && code is null)
        {
            message = $"This marketplace does not have API key publishing enabled (404 for {url}).";
        }
        else if (detail is not null)
        {
            message = detail;
        }
        else
        {
            message = $"The marketplace answered {status} {response.ReasonPhrase} for {url}.";
        }

        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            message += " Check that your API key is not expired, revoked, or mistyped.";
        }
        else if (response.StatusCode == HttpStatusCode.TooManyRequests && retryAfter is { } wait
                 && !message.Contains("Retry", StringComparison.OrdinalIgnoreCase))
        {
            int secs = Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds));
            message += $" Retry after {secs}s.";
        }

        throw new MarketRequestException(status, code, message, retryAfter);
    }

    internal static TimeSpan? ReadRetryAfter(HttpResponseMessage response)
    {
        if (response.Headers.RetryAfter is { Delta: { } delta })
        {
            return delta < TimeSpan.Zero ? TimeSpan.Zero : delta;
        }
        if (response.Headers.RetryAfter is { Date: { } date })
        {
            TimeSpan diff = date - DateTimeOffset.UtcNow;
            return diff < TimeSpan.Zero ? TimeSpan.Zero : diff;
        }
        if (response.Headers.TryGetValues("Retry-After", out IEnumerable<string>? values)
            && int.TryParse(values.FirstOrDefault(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int seconds))
        {
            return TimeSpan.FromSeconds(Math.Max(0, seconds));
        }
        return null;
    }

    private static T? TryDeserialize<T>(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            using Stream stream = response.Content.ReadAsStream(cancellationToken);
            return JsonSerializer.Deserialize<T>(stream, JsonOptions);
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException or OperationCanceledException)
        {
            return default;
        }
    }

    internal static PublishErrorBody? TryReadErrorBody(HttpResponseMessage response, CancellationToken cancellationToken = default)
    {
        try
        {
            using Stream stream = response.Content.ReadAsStream(cancellationToken);
            return JsonSerializer.Deserialize<PublishErrorBody>(stream, JsonOptions);
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException or OperationCanceledException)
        {
            return null;
        }
    }

    private static string? FirstNonEmpty(string? a, string? b) =>
        !string.IsNullOrWhiteSpace(a) ? a : !string.IsNullOrWhiteSpace(b) ? b : null;

    private static bool IsLoopbackHost(string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        string unbracketed = host.Trim('[', ']');
        return IPAddress.TryParse(unbracketed, out IPAddress? ip) && IPAddress.IsLoopback(ip);
    }

    private static bool IsLowerHex(ReadOnlySpan<char> chars)
    {
        foreach (char c in chars)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }
        return true;
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();
}

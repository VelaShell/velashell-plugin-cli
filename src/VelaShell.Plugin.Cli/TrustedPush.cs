using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace VelaShell.Plugin.Cli;

internal sealed record GitHubOidcTokenResponse
{
    public string? Value { get; init; }
}

/// <summary>无密钥公开轮询等待的结果。</summary>
internal sealed record PublicWaitOutcome(int ExitCode, bool Published, bool TimedOut, MarketRequestException? Error = null);

/// <summary>
/// GitHub Actions 可信发布(<c>vela-plugin push --trusted</c>)的同步客户端:
/// 1) 凭 <c>ACTIONS_ID_TOKEN_REQUEST_URL</c> 与 <c>ACTIONS_ID_TOKEN_REQUEST_TOKEN</c> 申请一次性 OIDC 令牌;
/// 2) 将包流式上传至 <c>POST /api/uploads/trusted</c>。
/// 全程不跟随重定向、遵循与 API 密钥相同的 HTTP 限制、绝不把任何令牌写入输出或异常消息。
/// </summary>
internal sealed class TrustedPublisher : IDisposable
{
    /// <summary>GitHub Actions 注入的 OIDC 申请端点环境变量。</summary>
    public const string TokenRequestUrlEnv = "ACTIONS_ID_TOKEN_REQUEST_URL";

    /// <summary>GitHub Actions 注入的 OIDC 申请凭据环境变量。</summary>
    public const string TokenRequestTokenEnv = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";

    /// <summary>默认受众(与市场服务端 <c>GitHubOidc:Audience</c> 默认值一致)。</summary>
    public const string DefaultAudience = "velashell-market";

    private static readonly TimeSpan MetadataTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan UploadTimeout = TimeSpan.FromMinutes(30);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly HttpClient _http;
    private readonly string _tokenRequestUrl;
    private readonly string _tokenRequestToken;

    /// <summary>商店根地址(无尾斜杠)。</summary>
    public string BaseUrl { get; }

    /// <summary>申请 OIDC 令牌时使用的受众。</summary>
    public string Audience { get; }

    public TrustedPublisher(string? baseUrl, string? audience, bool allowInsecureHttp = false)
        : this(baseUrl, audience, allowInsecureHttp,
            Environment.GetEnvironmentVariable(TokenRequestUrlEnv),
            Environment.GetEnvironmentVariable(TokenRequestTokenEnv),
            handler: null)
    {
    }

    internal TrustedPublisher(
        string? baseUrl,
        string? audience,
        bool allowInsecureHttp,
        string? tokenRequestUrl,
        string? tokenRequestToken,
        HttpMessageHandler? handler)
    {
        if (string.IsNullOrWhiteSpace(tokenRequestUrl) || string.IsNullOrWhiteSpace(tokenRequestToken))
        {
            throw new CliException(
                $"Trusted publishing (--trusted) requires {TokenRequestUrlEnv} and {TokenRequestTokenEnv}. "
                + "Run it inside a GitHub Actions job that declares 'permissions: id-token: write'.");
        }
        if (!Uri.TryCreate(tokenRequestUrl, UriKind.Absolute, out Uri? oidcUri)
            || (oidcUri.Scheme != Uri.UriSchemeHttps && oidcUri.Scheme != Uri.UriSchemeHttp))
        {
            throw new CliException($"{TokenRequestUrlEnv} is not a valid http(s) URL.");
        }

        BaseUrl = Marketplace.ResolveBaseUrl(baseUrl);
        MarketPublisher.RequireTransportSecurity(BaseUrl, allowInsecureHttp);
        MarketPublisher.RequireTransportSecurity(tokenRequestUrl, allowInsecureHttp);

        Audience = string.IsNullOrWhiteSpace(audience) ? DefaultAudience : audience.Trim();
        _tokenRequestUrl = tokenRequestUrl;
        _tokenRequestToken = tokenRequestToken;

        HttpMessageHandler effectiveHandler = handler ?? new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = false
        };
        _http = new HttpClient(effectiveHandler, disposeHandler: handler is null)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("vela-plugin", Marketplace.ToolVersion));
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    /// <summary>向 GitHub Actions OIDC 端点申请一次性令牌并流式上传到 <c>/api/uploads/trusted</c>。</summary>
    public PublishPushResult Push(string packagePath, string? releaseNotes = null)
    {
        string oidcToken = RequestOidcToken();
        string uploadUrl = $"{BaseUrl}/api/uploads/trusted";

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

        using var request = new HttpRequestMessage(HttpMethod.Post, uploadUrl);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", oidcToken);
        request.Content = form;

        using HttpResponseMessage response = SendCore(request, cts.Token);
        if (response.StatusCode == HttpStatusCode.Accepted)
        {
            try
            {
                using Stream stream = response.Content.ReadAsStream(cts.Token);
                return JsonSerializer.Deserialize<PublishPushResult>(stream, JsonOptions)
                       ?? new PublishPushResult { Status = "Quarantined" };
            }
            catch (Exception ex) when (ex is JsonException or OperationCanceledException)
            {
                return new PublishPushResult { Status = "Quarantined" };
            }
        }
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            PublishErrorBody? error = MarketPublisher.TryReadErrorBody(response, cts.Token);
            return new PublishPushResult
            {
                Duplicate = true,
                Status = "Conflict",
                Message = error?.Error ?? error?.Detail ?? "This version is already published."
            };
        }

        ThrowForFailure(response, uploadUrl, cts.Token);
        throw new InvalidOperationException("Unreachable.");
    }

    /// <summary>查询公开的 <c>GET /api/plugins/{id}</c>(供无 API 密钥时的 <c>--trusted --wait</c> 使用)。</summary>
    public MarketPlugin? TryGetPublicPlugin(string id)
    {
        string url = $"{BaseUrl}/api/plugins/{Uri.EscapeDataString(id)}";
        using var cts = new CancellationTokenSource(MetadataTimeout);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        using HttpResponseMessage response = SendCore(request, cts.Token);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
        if (!response.IsSuccessStatusCode)
        {
            ThrowForFailure(response, url, cts.Token);
        }
        try
        {
            using Stream stream = response.Content.ReadAsStream(cts.Token);
            return JsonSerializer.Deserialize<MarketPlugin>(stream, JsonOptions);
        }
        catch (OperationCanceledException)
        {
            throw new MarketRequestException(null, null, $"Timed out talking to {request.RequestUri?.Host}.", isNetworkError: true);
        }
        catch (JsonException ex)
        {
            throw new MarketRequestException((int)response.StatusCode, null,
                $"The marketplace returned invalid JSON for {url}: {ex.Message}");
        }
    }

    /// <summary>无 API 密钥时轮询公开插件详情,直到目标版本出现在已发布列表或超时。</summary>
    internal static PublicWaitOutcome WaitPublic(
        Func<MarketPlugin?> pollPlugin,
        string version,
        Action<TimeSpan> sleep,
        TimeProvider clock,
        TimeSpan timeout)
    {
        DateTimeOffset started = clock.GetUtcNow();
        TimeSpan interval = PublishWait.InitialInterval;
        int consecutiveNetworkErrors = 0;

        while (true)
        {
            try
            {
                MarketPlugin? plugin = pollPlugin();
                consecutiveNetworkErrors = 0;
                if (plugin?.Versions.Any(v => string.Equals(v.Version, version, StringComparison.Ordinal)) == true)
                {
                    return new PublicWaitOutcome(0, Published: true, TimedOut: false);
                }

                if (!PublishWait.TrySleepWithinTimeout(interval, started, timeout, clock, sleep))
                {
                    return new PublicWaitOutcome(2, Published: false, TimedOut: true);
                }
                interval = TimeSpan.FromSeconds(Math.Min(PublishWait.MaxInterval.TotalSeconds, interval.TotalSeconds + 5));
            }
            catch (MarketRequestException ex) when (ex.StatusCode == 429)
            {
                consecutiveNetworkErrors = 0;
                TimeSpan planned = ex.RetryAfter is { } ra && ra > interval ? ra : interval;
                if (!PublishWait.TrySleepWithinTimeout(planned, started, timeout, clock, sleep))
                {
                    return new PublicWaitOutcome(2, Published: false, TimedOut: true);
                }
            }
            catch (MarketRequestException ex) when (ex.IsNetworkError)
            {
                consecutiveNetworkErrors++;
                if (consecutiveNetworkErrors >= PublishWait.MaxConsecutiveNetworkErrors)
                {
                    return new PublicWaitOutcome(1, Published: false, TimedOut: false, Error: ex);
                }
                if (!PublishWait.TrySleepWithinTimeout(interval, started, timeout, clock, sleep))
                {
                    return new PublicWaitOutcome(2, Published: false, TimedOut: true);
                }
            }
            catch (MarketRequestException ex)
            {
                return new PublicWaitOutcome(1, Published: false, TimedOut: false, Error: ex);
            }
        }
    }

    private string RequestOidcToken()
    {
        string separator = _tokenRequestUrl.Contains('?', StringComparison.Ordinal) ? "&" : "?";
        string url = $"{_tokenRequestUrl}{separator}audience={Uri.EscapeDataString(Audience)}";
        using var cts = new CancellationTokenSource(MetadataTimeout);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _tokenRequestToken);

        using HttpResponseMessage response = SendCore(request, cts.Token);
        if (!response.IsSuccessStatusCode)
        {
            throw new MarketRequestException((int)response.StatusCode, "oidc_token_failed",
                $"Failed to request GitHub Actions OIDC token (HTTP {(int)response.StatusCode}). "
                + "Verify that the job has 'permissions: id-token: write'.");
        }
        GitHubOidcTokenResponse? body;
        try
        {
            using Stream stream = response.Content.ReadAsStream(cts.Token);
            body = JsonSerializer.Deserialize<GitHubOidcTokenResponse>(stream, JsonOptions);
        }
        catch (OperationCanceledException)
        {
            throw new MarketRequestException(null, null, $"Timed out talking to {request.RequestUri?.Host}.", isNetworkError: true);
        }
        catch (JsonException ex)
        {
            throw new MarketRequestException((int)response.StatusCode, "oidc_token_failed",
                $"GitHub Actions OIDC endpoint returned invalid JSON: {ex.Message}");
        }
        if (string.IsNullOrWhiteSpace(body?.Value))
        {
            throw new MarketRequestException((int)response.StatusCode, "oidc_token_failed",
                "GitHub Actions OIDC endpoint returned an empty token.");
        }
        return body.Value;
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
                    $"The server redirected the request to '{target}'. "
                    + "Requests carrying OIDC credentials do not follow redirects; point --source to the final URL.");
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
        PublishErrorBody? body = MarketPublisher.TryReadErrorBody(response, cancellationToken);
        string? detail = !string.IsNullOrWhiteSpace(body?.Error) ? body.Error
            : !string.IsNullOrWhiteSpace(body?.Detail) ? body.Detail
            : null;
        string? code = string.IsNullOrWhiteSpace(body?.Code) ? null : body.Code;
        TimeSpan? retryAfter = response.StatusCode == HttpStatusCode.TooManyRequests
            ? MarketPublisher.ReadRetryAfter(response)
            : null;

        string message = detail ?? $"The marketplace answered {status} {response.ReasonPhrase} for {url}.";
        throw new MarketRequestException(status, code, message, retryAfter);
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();
}

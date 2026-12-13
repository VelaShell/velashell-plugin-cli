using System.Net;
using System.Text;
using VelaShell.Plugin.Cli;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary>
/// <see cref="MarketPublisher" /> 的 HTTP 层契约与安全边界测试(全部离线走 <see cref="StubHandler" />)。
/// 固定测试向量与市场仓库 M1 保持一致。
/// </summary>
[TestClass]
[TestCategory("Plugins")]
public class MarketPublisherTests
{
    private const string VectorKey = "vela_0123456789ab_000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fb2f326";
    private const string VectorSecret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    private string? _savedApiKey;
    private string _work = null!;

    [TestInitialize]
    public void Setup()
    {
        _savedApiKey = Environment.GetEnvironmentVariable(MarketPublisher.ApiKeyEnvironmentVariable);
        Environment.SetEnvironmentVariable(MarketPublisher.ApiKeyEnvironmentVariable, null);
        _work = Path.Combine(Path.GetTempPath(), "velashell-pub-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_work);
    }

    [TestCleanup]
    public void Cleanup()
    {
        Environment.SetEnvironmentVariable(MarketPublisher.ApiKeyEnvironmentVariable, _savedApiKey);
        try
        {
            Directory.Delete(_work, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    [TestMethod]
    public void RequireWellFormed_AcceptsFixedVector_AndRejectsCorruptedKeysBeforeSending()
    {
        MarketPublisher.RequireWellFormed(VectorKey);

        string badCheck = VectorKey[..^1] + "7";
        string truncated = VectorKey[..^1];
        string badPrefix = "tokn_" + VectorKey[5..];
        string upper = VectorKey.ToUpperInvariant();

        foreach (string bad in (string[])[badCheck, truncated, badPrefix, upper, ""])
        {
            using StubHandler stub = new();
            CliException ex = Assert.ThrowsExactly<CliException>(() =>
                new MarketPublisher("https://market.example.com", bad, false, stub));
            Assert.IsEmpty(stub.Requests, "格式不合法的密钥绝不能发出请求");
            Assert.IsFalse(ex.Message.Contains(VectorSecret, StringComparison.Ordinal), "错误消息绝不能包含密钥 secret");
        }
    }

    [TestMethod]
    public void TransportSecurity_BlocksPlainHttpToRemote_AllowsLoopbackAndOptIn()
    {
        using (StubHandler stub = new())
        {
            Assert.ThrowsExactly<CliException>(() =>
                new MarketPublisher("http://market.example.com", VectorKey, allowInsecureHttp: false, stub));
            Assert.IsEmpty(stub.Requests);
        }

        // 回环地址放行
        foreach (string loopback in (string[])["http://127.0.0.1:5000", "http://localhost:8080", "http://[::1]:5000"])
        {
            using StubHandler stub = new();
            using MarketPublisher publisher = new(loopback, VectorKey, allowInsecureHttp: false, stub);
            Assert.AreEqual(loopback, publisher.BaseUrl);
        }

        // 显式 --allow-insecure-http 放行远端 http
        using (StubHandler stub = new())
        {
            using MarketPublisher publisher = new("http://market.example.com", VectorKey, allowInsecureHttp: true, stub);
            Assert.AreEqual("http://market.example.com", publisher.BaseUrl);
        }
    }

    [TestMethod]
    public void ReadEndpointsAndWithdraw_SendExpectedRequestsAndParseContractJson()
    {
        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.OK, """
            {
              "keyId": "0123456789ab",
              "name": "ci-bot",
              "patterns": ["acme.*"],
              "permissions": ["push", "withdraw"],
              "expiresAt": "2026-09-01T00:00:00Z"
            }
            """);
        stub.EnqueueJson(HttpStatusCode.OK, """
            [
              {
                "id": "acme.snippets",
                "displayName": "Snippets",
                "latestVersion": "1.2.0",
                "isUnlisted": false,
                "updatedAt": "2026-06-01T10:00:00Z"
              }
            ]
            """);
        stub.EnqueueJson(HttpStatusCode.OK, """
            [
              {
                "version": "1.2.0-beta+1",
                "status": "Quarantined",
                "state": "needs_review",
                "final": false,
                "uploadedAt": "2026-06-01T10:00:00Z",
                "publishedAt": null,
                "packageSize": 4096,
                "publishedVia": "apikey:0123456789ab"
              }
            ]
            """);
        stub.EnqueueJson(HttpStatusCode.OK, """
            {
              "pluginId": "acme.snippets",
              "version": "1.2.0-beta+1",
              "status": "Quarantined",
              "state": "needs_review",
              "final": false,
              "uploadedAt": "2026-06-01T10:00:00Z",
              "publishedAt": null,
              "packageSize": 4096,
              "fileSha256": "aaaa",
              "payloadSha256": "bbbb",
              "signature": "Trusted",
              "publishedVia": "apikey:0123456789ab",
              "scan": {
                "verdict": "NeedsReview",
                "startedAt": "2026-06-01T10:00:01Z",
                "completedAt": "2026-06-01T10:00:05Z",
                "engines": { "static": "1.0" },
                "findings": [
                  { "code": "CONTENT_SCRIPT", "severity": "Warning", "message": "Script file", "path": "setup.ps1" }
                ]
              }
            }
            """);
        stub.EnqueueStatus(HttpStatusCode.NoContent);

        using MarketPublisher pub = new("https://market.example.com/", VectorKey, false, stub);

        PublishWhoAmI whoami = pub.WhoAmI();
        Assert.AreEqual("0123456789ab", whoami.KeyId);
        Assert.AreEqual("ci-bot", whoami.Name);
        CollectionAssert.AreEqual((string[])["acme.*"], whoami.Patterns);
        CollectionAssert.AreEqual((string[])["push", "withdraw"], whoami.Permissions);

        PublishPluginItem[] plugins = pub.ListPlugins();
        Assert.HasCount(1, plugins);
        Assert.AreEqual("acme.snippets", plugins[0].Id);
        Assert.AreEqual("1.2.0", plugins[0].LatestVersion);

        PublishVersionItem[] versions = pub.ListVersions("acme.snippets");
        Assert.HasCount(1, versions);
        Assert.AreEqual("needs_review", versions[0].State);
        Assert.IsFalse(versions[0].Final);

        PublishVersionStatus status = pub.GetStatus("acme.snippets", "1.2.0-beta+1");
        Assert.AreEqual("acme.snippets", status.PluginId);
        Assert.AreEqual("aaaa", status.FileSha256);
        Assert.AreEqual("Trusted", status.Signature);
        Assert.IsNotNull(status.Scan);
        Assert.AreEqual("CONTENT_SCRIPT", status.Scan.Findings[0].Code);
        Assert.AreEqual("setup.ps1", status.Scan.Findings[0].Path);

        pub.Withdraw("acme.snippets", "1.2.0-beta+1");

        Assert.HasCount(5, stub.Requests);
        Assert.AreEqual("https://market.example.com/api/publish/whoami", stub.Requests[0].Uri.ToString());
        Assert.AreEqual("https://market.example.com/api/publish/plugins", stub.Requests[1].Uri.ToString());
        Assert.AreEqual("https://market.example.com/api/publish/plugins/acme.snippets/versions", stub.Requests[2].Uri.ToString());
        Assert.AreEqual("https://market.example.com/api/publish/plugins/acme.snippets/versions/1.2.0-beta%2B1", stub.Requests[3].Uri.AbsoluteUri);
        Assert.AreEqual("https://market.example.com/api/publish/plugins/acme.snippets/versions/1.2.0-beta%2B1/withdraw", stub.Requests[4].Uri.AbsoluteUri);
        Assert.AreEqual(HttpMethod.Post, stub.Requests[4].Method);

        foreach (RecordedRequest req in stub.Requests)
        {
            Assert.AreEqual($"Bearer {VectorKey}", req.Authorization);
            Assert.Contains($"vela-plugin/{Marketplace.ToolVersion}", req.UserAgent ?? "", StringComparison.Ordinal);
        }
    }

    [TestMethod]
    public void Push_StreamsMultipartFileAndReleaseNotes_Handles202And409()
    {
        byte[] packageBytes = [0x56, 0x50, 0x58, 0x1A, 1, 2, 3, 4, 5, 6];
        string path = Path.Combine(_work, "acme.snippets-1.2.0.vpx");
        File.WriteAllBytes(path, packageBytes);

        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.Accepted, """
            { "pluginId": "acme.snippets", "version": "1.2.0", "status": "Quarantined", "message": "Accepted" }
            """);
        stub.EnqueueJson(HttpStatusCode.Conflict, """
            { "error": "acme.snippets 1.2.0 is already published." }
            """);

        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);

        PublishPushResult accepted = pub.Push(path, "Fixed bug #42");
        Assert.IsFalse(accepted.Duplicate);
        Assert.AreEqual("acme.snippets", accepted.PluginId);
        Assert.AreEqual("1.2.0", accepted.Version);
        Assert.AreEqual("Quarantined", accepted.Status);

        RecordedRequest uploadReq = stub.Requests[0];
        Assert.AreEqual(HttpMethod.Post, uploadReq.Method);
        Assert.AreEqual("https://market.example.com/api/publish/uploads", uploadReq.Uri.ToString());
        Assert.Contains("multipart/form-data", uploadReq.ContentType ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Contains("name=file", uploadReq.BodyText.Replace("\"", ""), StringComparison.Ordinal);
        Assert.Contains("acme.snippets-1.2.0.vpx", uploadReq.BodyText, StringComparison.Ordinal);
        Assert.Contains("Fixed bug #42", uploadReq.BodyText, StringComparison.Ordinal);
        // 核对原始包字节逐字节出现在 multipart 体中
        Assert.IsGreaterThanOrEqualTo(0, uploadReq.BodyBytes.AsSpan().IndexOf(packageBytes));

        PublishPushResult duplicate = pub.Push(path);
        Assert.IsTrue(duplicate.Duplicate);
    }

    private sealed class CancelTokenObservingContent(string json) : HttpContent
    {
        private readonly byte[] _bytes = Encoding.UTF8.GetBytes(json);

        public bool ObservedCancelableToken { get; private set; }

        protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            ObservedCancelableToken |= cancellationToken.CanBeCanceled;
            stream.Write(_bytes, 0, _bytes.Length);
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(_bytes).AsTask();

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            ObservedCancelableToken |= cancellationToken.CanBeCanceled;
            return stream.WriteAsync(_bytes, cancellationToken).AsTask();
        }

        protected override Stream CreateContentReadStream(CancellationToken cancellationToken)
        {
            ObservedCancelableToken |= cancellationToken.CanBeCanceled;
            return new MemoryStream(_bytes, writable: false);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = _bytes.Length;
            return true;
        }
    }

    [TestMethod]
    public void Errors_Redirect_403JsonAndProblemDetails_429RetryAfter_NeverLeakSecret()
    {
        using CancelTokenObservingContent forbiddenContent = new("""{ "error": "Out of scope", "code": "out_of_scope" }""");
        using StubHandler stub = new();
        stub.EnqueueStatus(HttpStatusCode.Found, r => r.Headers.Location = new Uri("https://other.example.com/api/publish/whoami"));
        stub.Enqueue(_ => new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = forbiddenContent });
        stub.EnqueueJson(HttpStatusCode.Forbidden, """{ "title": "Forbidden", "detail": "Owner mismatch" }""");
        stub.EnqueueJson(HttpStatusCode.TooManyRequests, """{ "error": "Too fast", "code": "rate_limited" }""",
            r => r.Headers.TryAddWithoutValidation("Retry-After", "7"));
        stub.EnqueueJson(HttpStatusCode.Unauthorized, """{ "error": "Revoked", "code": "key_revoked" }""");
        stub.EnqueueStatus(HttpStatusCode.NotFound);

        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);

        MarketRequestException redirect = Assert.ThrowsExactly<MarketRequestException>(() => pub.WhoAmI());
        Assert.AreEqual(302, redirect.StatusCode);
        Assert.Contains("https://other.example.com/api/publish/whoami", redirect.Message, StringComparison.Ordinal);
        Assert.HasCount(1, stub.Requests, "收到 302 绝不能发第二个请求");

        MarketRequestException forbidden = Assert.ThrowsExactly<MarketRequestException>(() => pub.WhoAmI());
        Assert.AreEqual(403, forbidden.StatusCode);
        Assert.AreEqual("out_of_scope", forbidden.Code);
        Assert.AreEqual("Out of scope", forbidden.Message);
        Assert.IsTrue(forbiddenContent.ObservedCancelableToken, "读取错误应答体必须使用带超时的 CancellationToken");

        MarketRequestException problem = Assert.ThrowsExactly<MarketRequestException>(() => pub.WhoAmI());
        Assert.AreEqual(403, problem.StatusCode);
        Assert.AreEqual("Owner mismatch", problem.Message);

        MarketRequestException rateLimited = Assert.ThrowsExactly<MarketRequestException>(() => pub.WhoAmI());
        Assert.AreEqual(429, rateLimited.StatusCode);
        Assert.AreEqual("rate_limited", rateLimited.Code);
        Assert.AreEqual(TimeSpan.FromSeconds(7), rateLimited.RetryAfter);

        MarketRequestException unauthorized = Assert.ThrowsExactly<MarketRequestException>(() => pub.WhoAmI());
        Assert.AreEqual(401, unauthorized.StatusCode);
        Assert.AreEqual("key_revoked", unauthorized.Code);
        Assert.Contains("expired", unauthorized.Message, StringComparison.OrdinalIgnoreCase);

        MarketRequestException disabled = Assert.ThrowsExactly<MarketRequestException>(() => pub.WhoAmI());
        Assert.AreEqual(404, disabled.StatusCode);
        Assert.Contains("not have API key publishing enabled", disabled.Message, StringComparison.OrdinalIgnoreCase);

        foreach (Exception ex in (Exception[])[redirect, forbidden, problem, rateLimited, unauthorized, disabled])
        {
            Assert.IsFalse(ex.Message.Contains(VectorSecret, StringComparison.Ordinal));
            Assert.IsFalse(ex.ToString().Contains(VectorSecret, StringComparison.Ordinal));
        }
    }

    [TestMethod]
    public void ResolveApiKey_PrefersOptionOverEnv_AndMentionsEnvVarWhenMissing()
    {
        CliException missing = Assert.ThrowsExactly<CliException>(() => MarketPublisher.ResolveApiKey(null));
        Assert.Contains(MarketPublisher.ApiKeyEnvironmentVariable, missing.Message, StringComparison.Ordinal);

        Environment.SetEnvironmentVariable(MarketPublisher.ApiKeyEnvironmentVariable, "env-key");
        Assert.AreEqual("env-key", MarketPublisher.ResolveApiKey(null));
        Assert.AreEqual("arg-key", MarketPublisher.ResolveApiKey("arg-key"));
    }
}

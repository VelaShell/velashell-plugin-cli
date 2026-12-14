using System.Net;
using System.Text.Json;
using VelaShell.Plugin.Cli;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary><c>vela-plugin push --trusted</c>(GitHub Actions OIDC 可信发布)的离线测试。</summary>
[TestClass]
[TestCategory("Plugins")]
public class TrustedPushTests
{
    private const string ActionsUrl = "https://token.actions.example.com/oidc?api-version=2.0";
    private const string ActionsRequestToken = "gh-actions-request-secret-token";
    private const string OidcJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOmFjbWUvcGx1Z2lucyJ9.secret-oidc-sig";

    private string _work = null!;

    private sealed class FakeClock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [TestInitialize]
    public void Setup()
    {
        _work = Path.Combine(Path.GetTempPath(), "velashell-trusted-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_work);
    }

    [TestCleanup]
    public void Cleanup()
    {
        try
        {
            Directory.Delete(_work, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    [TestMethod]
    public void MissingGitHubActionsEnvVars_FailsBeforeSendingAnyRequest()
    {
        using StubHandler stub = new();

        CliException missingUrl = Assert.ThrowsExactly<CliException>(() =>
            new TrustedPublisher("https://market.example.com", null, false, null, ActionsRequestToken, stub));
        Assert.Contains("id-token: write", missingUrl.Message, StringComparison.Ordinal);

        CliException missingToken = Assert.ThrowsExactly<CliException>(() =>
            new TrustedPublisher("https://market.example.com", null, false, ActionsUrl, null, stub));
        Assert.Contains("id-token: write", missingToken.Message, StringComparison.Ordinal);

        Assert.IsEmpty(stub.Requests);
    }

    [TestMethod]
    public void TrustedPush_RequestsOidcTokenAndUploads_NeverLeaksTokens()
    {
        string pkg = PushCommandTests.PackMinimal(_work, "acme.snippets", "1.4.0");
        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
        stub.EnqueueJson(HttpStatusCode.Accepted, """
            { "pluginId": "acme.snippets", "version": "1.4.0", "status": "Quarantined", "message": "Accepted" }
            """);

        using TrustedPublisher trusted = new("https://market.example.com", "custom-aud", false, ActionsUrl, ActionsRequestToken, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.TrustedPushCore(new PushRequest(pkg, ReleaseNotes: "v1.4.0", Json: true), trusted, null, stdout, stderr);
        Assert.AreEqual(0, code);
        Assert.HasCount(2, stub.Requests);

        // 第 1 个请求:向 GitHub Actions 端点申请 OIDC 令牌
        RecordedRequest tokenReq = stub.Requests[0];
        Assert.AreEqual(HttpMethod.Get, tokenReq.Method);
        Assert.AreEqual($"{ActionsUrl}&audience=custom-aud", tokenReq.Uri.ToString());
        Assert.AreEqual($"Bearer {ActionsRequestToken}", tokenReq.Authorization);

        // 第 2 个请求:上传到 /api/uploads/trusted
        RecordedRequest uploadReq = stub.Requests[1];
        Assert.AreEqual(HttpMethod.Post, uploadReq.Method);
        Assert.AreEqual("https://market.example.com/api/uploads/trusted", uploadReq.Uri.ToString());
        Assert.AreEqual($"Bearer {OidcJwt}", uploadReq.Authorization);
        Assert.Contains("v1.4.0", uploadReq.BodyText, StringComparison.Ordinal);

        // 输出与错误流绝不能含任何令牌
        string combined = stdout.ToString() + stderr.ToString();
        Assert.IsFalse(combined.Contains(ActionsRequestToken, StringComparison.Ordinal));
        Assert.IsFalse(combined.Contains(OidcJwt, StringComparison.Ordinal));

        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.IsTrue(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.AreEqual("accepted", doc.RootElement.GetProperty("result").GetString());
    }

    [TestMethod]
    public void TrustedPush_Handles409_403_404_Redirect_AndPlainHttp_WithoutLeakingTokens()
    {
        string pkg = PushCommandTests.PackMinimal(_work, "acme.snippets", "1.4.0");

        // 非回环明文 HTTP 拒绝
        using (StubHandler httpStub = new())
        {
            Assert.ThrowsExactly<CliException>(() =>
                new TrustedPublisher("http://market.example.com", null, allowInsecureHttp: false, ActionsUrl, ActionsRequestToken, httpStub));
            Assert.IsEmpty(httpStub.Requests);
        }

        // 409 默认失败 / --skip-duplicate 成功
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
            stub.EnqueueJson(HttpStatusCode.Conflict, """{ "error": "already published" }""");
            stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
            stub.EnqueueJson(HttpStatusCode.Conflict, """{ "error": "already published" }""");
            using TrustedPublisher trusted = new("https://market.example.com", null, false, ActionsUrl, ActionsRequestToken, stub);

            StringWriter out1 = new(), err1 = new();
            Assert.AreEqual(1, Program.TrustedPushCore(new PushRequest(pkg), trusted, null, out1, err1));
            Assert.IsFalse((out1.ToString() + err1.ToString()).Contains(OidcJwt, StringComparison.Ordinal));

            StringWriter out2 = new(), err2 = new();
            Assert.AreEqual(0, Program.TrustedPushCore(new PushRequest(pkg, SkipDuplicate: true), trusted, null, out2, err2));
        }

        // 403 / 404 / 302 均以 1 结束且不泄露令牌
        foreach (HttpStatusCode status in (HttpStatusCode[])[HttpStatusCode.Forbidden, HttpStatusCode.NotFound, HttpStatusCode.Found])
        {
            using StubHandler stub = new();
            stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
            if (status == HttpStatusCode.Found)
            {
                stub.EnqueueStatus(status, r => r.Headers.Location = new Uri("https://evil.example.com/steal"));
            }
            else
            {
                stub.EnqueueJson(status, """{ "detail": "Not registered" }""");
            }

            using TrustedPublisher trusted = new("https://market.example.com", null, false, ActionsUrl, ActionsRequestToken, stub);
            StringWriter stdout = new(), stderr = new();
            int code = Program.TrustedPushCore(new PushRequest(pkg, Json: true), trusted, null, stdout, stderr);
            Assert.AreEqual(1, code, $"status={status}");
            string combined = stdout.ToString() + stderr.ToString();
            Assert.IsFalse(combined.Contains(OidcJwt, StringComparison.Ordinal));
            Assert.IsFalse(combined.Contains(ActionsRequestToken, StringComparison.Ordinal));
        }
    }

    [TestMethod]
    public void TrustedPushWaitWithoutApiKey_PollsPublicEndpointAndHandlesTimeout()
    {
        string pkg = PushCommandTests.PackMinimal(_work, "acme.snippets", "1.5.0");

        // 1) 公开轮询等到版本出现 -> 0
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
            stub.EnqueueJson(HttpStatusCode.Accepted, """{ "pluginId": "acme.snippets", "version": "1.5.0", "status": "Quarantined" }""");
            stub.EnqueueJson(HttpStatusCode.OK, """{ "id": "acme.snippets", "versions": [{ "version": "1.4.0" }] }""");
            stub.EnqueueJson(HttpStatusCode.OK, """{ "id": "acme.snippets", "versions": [{ "version": "1.5.0" }, { "version": "1.4.0" }] }""");

            FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
            using TrustedPublisher trusted = new("https://market.example.com", null, false, ActionsUrl, ActionsRequestToken, stub);
            StringWriter stdout = new(), stderr = new();

            int code = Program.TrustedPushCore(
                new PushRequest(pkg, Wait: true, Timeout: TimeSpan.FromMinutes(5), Json: true),
                trusted, statusPublisher: null, stdout, stderr,
                sleep: d => clock.Now += d, clock: clock);

            Assert.AreEqual(0, code);
            Assert.AreEqual("https://market.example.com/api/plugins/acme.snippets", stub.Requests[2].Uri.ToString());
            Assert.IsNull(stub.Requests[2].Authorization, "公开插件查询不应带任何凭据");
            using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
            Assert.AreEqual("published", doc.RootElement.GetProperty("result").GetString());
        }

        // 2) 超时仍未发布 -> 退出码 2 并提示去「我的上传」查看
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
            stub.EnqueueJson(HttpStatusCode.Accepted, """{ "pluginId": "acme.snippets", "version": "1.5.0", "status": "Quarantined" }""");
            stub.EnqueueJson(HttpStatusCode.OK, """{ "id": "acme.snippets", "versions": [{ "version": "1.4.0" }] }""");
            stub.EnqueueJson(HttpStatusCode.OK, """{ "id": "acme.snippets", "versions": [{ "version": "1.4.0" }] }""");
            stub.EnqueueJson(HttpStatusCode.OK, """{ "id": "acme.snippets", "versions": [{ "version": "1.4.0" }] }""");

            FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
            using TrustedPublisher trusted = new("https://market.example.com", null, false, ActionsUrl, ActionsRequestToken, stub);
            StringWriter stdout = new(), stderr = new();

            int code = Program.TrustedPushCore(
                new PushRequest(pkg, Wait: true, Timeout: TimeSpan.FromSeconds(10)),
                trusted, statusPublisher: null, stdout, stderr,
                sleep: d => clock.Now += d, clock: clock);

            Assert.AreEqual(2, code);
            Assert.Contains("My Uploads", stderr.ToString(), StringComparison.Ordinal);
        }
    }

    [TestMethod]
    public void TrustedPushWaitPublic_LargeRetryAfterAndBackoff_AreClampedToRemainingTimeout()
    {
        string pkg = PushCommandTests.PackMinimal(_work, "acme.snippets", "1.5.1");
        TimeSpan timeout = TimeSpan.FromSeconds(60);

        // 1) 公开轮询收到 429 + Retry-After: 3600, --timeout 60 -> 累计等待 <= 60s, 退出码 2
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.OK, $$"""{ "value": "{{OidcJwt}}" }""");
            stub.EnqueueJson(HttpStatusCode.Accepted, """{ "pluginId": "acme.snippets", "version": "1.5.1", "status": "Quarantined" }""");
            stub.FallbackResponse = _ =>
            {
                HttpResponseMessage resp = new(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent("""{ "error": "Too fast", "code": "rate_limited" }""", System.Text.Encoding.UTF8, "application/json")
                };
                resp.Headers.TryAddWithoutValidation("Retry-After", "3600");
                return resp;
            };

            FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
            List<TimeSpan> sleeps = [];
            using TrustedPublisher trusted = new("https://market.example.com", null, false, ActionsUrl, ActionsRequestToken, stub);
            StringWriter stdout = new(), stderr = new();

            int code = Program.TrustedPushCore(
                new PushRequest(pkg, Wait: true, Timeout: timeout, Json: true),
                trusted, statusPublisher: null, stdout, stderr,
                sleep: d => { sleeps.Add(d); clock.Now += d; },
                clock: clock);

            TimeSpan totalSlept = sleeps.Aggregate(TimeSpan.Zero, (a, b) => a + b);
            Assert.AreEqual(2, code);
            Assert.IsLessThanOrEqualTo(timeout, totalSlept, $"累计等待 {totalSlept} 超过了 --timeout {timeout}");
            Assert.IsGreaterThan(TimeSpan.Zero, totalSlept);
            using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
            Assert.AreEqual("pending", doc.RootElement.GetProperty("result").GetString());
        }

        // 2) 正常公开轮询退避: timeout=12s -> 5s + 7s = 12s(绝不越过上限)
        FakeClock backoffClock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        List<TimeSpan> backoffSleeps = [];
        PublicWaitOutcome backoffOutcome = TrustedPublisher.WaitPublic(
            () => new MarketPlugin { Id = "acme.snippets", Versions = [] },
            "1.5.1",
            d => { backoffSleeps.Add(d); backoffClock.Now += d; },
            backoffClock,
            TimeSpan.FromSeconds(12));

        Assert.AreEqual(2, backoffOutcome.ExitCode);
        Assert.IsTrue(backoffOutcome.TimedOut);
        CollectionAssert.AreEqual((TimeSpan[])[TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(7)], backoffSleeps);
    }
}

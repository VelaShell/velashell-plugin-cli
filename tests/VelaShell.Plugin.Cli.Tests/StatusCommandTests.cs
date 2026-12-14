using System.Net;
using System.Text.Json;
using VelaShell.Plugin.Cli;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary><c>vela-plugin status</c> 三种形态与 <c>push --wait</c> 端到端离线测试。</summary>
[TestClass]
[TestCategory("Plugins")]
public class StatusCommandTests
{
    private const string VectorKey = "vela_0123456789ab_000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fb2f326";
    private string _work = null!;

    private sealed class FakeClock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [TestInitialize]
    public void Setup()
    {
        _work = Path.Combine(Path.GetTempPath(), "velashell-status-tests", Guid.NewGuid().ToString("N"));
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
    public void Status_NoArgs_PrintsWhoAmIAndPluginsInJsonAndText()
    {
        const string whoamiJson = """
            { "keyId": "0123456789ab", "name": "ci", "patterns": ["acme.*"], "permissions": ["push"], "expiresAt": "2026-09-01T00:00:00Z" }
            """;
        const string pluginsJson = """
            [ { "id": "acme.snippets", "displayName": "Snippets", "latestVersion": "1.0.0", "isUnlisted": false, "updatedAt": "2026-06-01T00:00:00Z" } ]
            """;

        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.OK, whoamiJson).EnqueueJson(HttpStatusCode.OK, pluginsJson);
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.StatusCore(new StatusRequest(Json: true), pub, stdout, stderr);
        Assert.AreEqual(0, code);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        JsonElement root = doc.RootElement;
        Assert.IsTrue(root.GetProperty("ok").GetBoolean());
        Assert.AreEqual("status", root.GetProperty("command").GetString());
        Assert.AreEqual("0123456789ab", root.GetProperty("key").GetProperty("keyId").GetString());
        Assert.AreEqual("acme.snippets", root.GetProperty("plugins")[0].GetProperty("id").GetString());
    }

    [TestMethod]
    public void Status_PluginIdOnly_ListsVersions()
    {
        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.OK, """
            [
              { "version": "1.1.0", "status": "Quarantined", "state": "pending", "final": false, "uploadedAt": "2026-06-02T00:00:00Z", "publishedAt": null, "packageSize": 1000, "publishedVia": "apikey:0123456789ab" },
              { "version": "1.0.0", "status": "Published", "state": "published", "final": true, "uploadedAt": "2026-06-01T00:00:00Z", "publishedAt": "2026-06-01T00:01:00Z", "packageSize": 900, "publishedVia": null }
            ]
            """);
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.StatusCore(new StatusRequest(Target: "acme.snippets", Json: true), pub, stdout, stderr);
        Assert.AreEqual(0, code);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.AreEqual("acme.snippets", doc.RootElement.GetProperty("pluginId").GetString());
        Assert.AreEqual(2, doc.RootElement.GetProperty("versions").GetArrayLength());
    }

    [TestMethod]
    [DataRow("published", true, 0)]
    [DataRow("pending", false, 2)]
    [DataRow("needs_review", false, 2)]
    [DataRow("rejected", true, 1)]
    [DataRow("errored", true, 1)]
    [DataRow("withdrawn", true, 1)]
    public void Status_SingleVersion_MapsExitCodesAndIncludesFindings(string state, bool final, int expectedExit)
    {
        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.OK, $$"""
            {
              "pluginId": "acme.snippets",
              "version": "1.0.0",
              "status": "Quarantined",
              "state": "{{state}}",
              "final": {{(final ? "true" : "false")}},
              "uploadedAt": "2026-06-01T00:00:00Z",
              "publishedAt": null,
              "packageSize": 1024,
              "fileSha256": "aaaa",
              "payloadSha256": "bbbb",
              "signature": "Unsigned",
              "publishedVia": "apikey:0123456789ab",
              "scan": {
                "verdict": "Failed",
                "findings": [
                  { "code": "CONTENT_SCRIPT", "severity": "Warning", "message": "Script detected", "path": "run.ps1" }
                ]
              }
            }
            """);
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.StatusCore(new StatusRequest(Target: "acme.snippets@1.0.0", Json: true), pub, stdout, stderr);
        Assert.AreEqual(expectedExit, code);

        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        JsonElement root = doc.RootElement;
        Assert.AreEqual("status", root.GetProperty("command").GetString());
        Assert.AreEqual(state, root.GetProperty("state").GetString());
        Assert.AreEqual("CONTENT_SCRIPT", root.GetProperty("findings")[0].GetProperty("code").GetString());
    }

    [TestMethod]
    public void PushWithWait_PollsUntilPublished_Returns0()
    {
        string pkg = PushCommandTests.PackMinimal(_work, "acme.snippets", "1.3.0");
        string localSha = PluginInstaller.FileDigest(pkg);
        FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        List<TimeSpan> sleeps = [];

        using StubHandler stub = new();
        stub.EnqueueJson(HttpStatusCode.Accepted, """
            { "pluginId": "acme.snippets", "version": "1.3.0", "status": "Quarantined", "message": "Accepted" }
            """);
        stub.EnqueueJson(HttpStatusCode.OK, $$"""
            { "pluginId": "acme.snippets", "version": "1.3.0", "status": "Scanning", "state": "pending", "final": false, "uploadedAt": "2026-06-01T00:00:00Z", "packageSize": 512, "fileSha256": "{{localSha}}" }
            """);
        stub.EnqueueJson(HttpStatusCode.OK, $$"""
            { "pluginId": "acme.snippets", "version": "1.3.0", "status": "Published", "state": "published", "final": true, "uploadedAt": "2026-06-01T00:00:00Z", "publishedAt": "2026-06-01T00:00:10Z", "packageSize": 512, "fileSha256": "{{localSha}}" }
            """);

        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.PushCore(
            new PushRequest(pkg, Wait: true, Json: true, Timeout: TimeSpan.FromMinutes(5)),
            pub, stdout, stderr,
            sleep: d => { sleeps.Add(d); clock.Now += d; },
            clock: clock);

        Assert.AreEqual(0, code);
        Assert.HasCount(1, sleeps);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.IsTrue(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.AreEqual("published", doc.RootElement.GetProperty("result").GetString());
        Assert.IsTrue(doc.RootElement.GetProperty("final").GetBoolean());
    }

    [TestMethod]
    public void Wait_All429UntilTimeoutWithoutAnyStatus_Returns2AndPendingInJsonAndText()
    {
        string pkg = PushCommandTests.PackMinimal(_work, "acme.snippets", "1.3.1");

        // 1) push --wait --json: 上传 202 后轮询一直收到 429 直至超时(从未拿到过任何状态)
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.Accepted, """
                { "pluginId": "acme.snippets", "version": "1.3.1", "status": "Quarantined", "message": "Accepted" }
                """);
            stub.FallbackResponse = _ =>
            {
                HttpResponseMessage resp = new(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent("""{ "error": "Too fast", "code": "rate_limited" }""", System.Text.Encoding.UTF8, "application/json")
                };
                resp.Headers.TryAddWithoutValidation("Retry-After", "1");
                return resp;
            };

            FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
            List<TimeSpan> sleeps = [];
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.PushCore(
                new PushRequest(pkg, Wait: true, Json: true, Timeout: TimeSpan.FromSeconds(10)),
                pub, stdout, stderr,
                sleep: d => { sleeps.Add(d); clock.Now += d; },
                clock: clock);

            Assert.AreEqual(2, code);
            Assert.IsNotEmpty(sleeps);
            Assert.IsLessThanOrEqualTo(TimeSpan.FromSeconds(10), sleeps.Aggregate(TimeSpan.Zero, (a, b) => a + b));

            using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
            JsonElement root = doc.RootElement;
            Assert.IsTrue(root.GetProperty("ok").GetBoolean());
            Assert.AreEqual("push", root.GetProperty("command").GetString());
            Assert.AreEqual("https://market.example.com", root.GetProperty("market").GetString());
            Assert.AreEqual("acme.snippets", root.GetProperty("pluginId").GetString());
            Assert.AreEqual("1.3.1", root.GetProperty("version").GetString());
            Assert.AreEqual("pending", root.GetProperty("result").GetString());
            Assert.AreEqual(JsonValueKind.Null, root.GetProperty("state").ValueKind);
            Assert.IsFalse(root.GetProperty("final").GetBoolean());
            Assert.AreEqual(0, root.GetProperty("findings").GetArrayLength());
        }

        // 2) status --wait 文本模式: 一直 429 直至超时 -> 退出码 2 且输出 pending
        using (StubHandler stub = new())
        {
            stub.FallbackResponse = _ =>
            {
                HttpResponseMessage resp = new(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent("""{ "error": "Too fast", "code": "rate_limited" }""", System.Text.Encoding.UTF8, "application/json")
                };
                resp.Headers.TryAddWithoutValidation("Retry-After", "1");
                return resp;
            };

            FakeClock clock = new(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.StatusCore(
                new StatusRequest(Target: "acme.snippets@1.3.1", Wait: true, Timeout: TimeSpan.FromSeconds(8), Json: false),
                pub, stdout, stderr,
                sleep: d => clock.Now += d,
                clock: clock);

            Assert.AreEqual(2, code);
            Assert.Contains("pending", stdout.ToString(), StringComparison.Ordinal);
            Assert.Contains("timed out", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
        }
    }
}

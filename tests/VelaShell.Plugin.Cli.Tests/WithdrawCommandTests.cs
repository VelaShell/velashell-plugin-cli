using System.Net;
using System.Text.Json;
using VelaShell.Plugin.Cli;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary><c>vela-plugin withdraw</c> 命令的离线测试。</summary>
[TestClass]
[TestCategory("Plugins")]
public class WithdrawCommandTests
{
    private const string VectorKey = "vela_0123456789ab_000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fb2f326";

    [TestMethod]
    public void Withdraw_WithoutYes_Returns1ExplainsConsequenceAndSendsZeroRequests()
    {
        using StubHandler stub = new();
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.WithdrawCore(new WithdrawRequest("acme.snippets@1.0.0", Yes: false), pub, stdout, stderr);
        Assert.AreEqual(1, code);
        Assert.IsEmpty(stub.Requests);
        Assert.Contains("acme.snippets@1.0.0", stderr.ToString(), StringComparison.Ordinal);
        Assert.Contains("physically delete", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("--yes", stderr.ToString(), StringComparison.Ordinal);
    }

    [TestMethod]
    public void Withdraw_WithYes_204Returns0_TextAndJson()
    {
        using (StubHandler stub = new())
        {
            stub.EnqueueStatus(HttpStatusCode.NoContent);
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.WithdrawCore(new WithdrawRequest("acme.snippets@1.0.0", Yes: true), pub, stdout, stderr);
            Assert.AreEqual(0, code);
            Assert.Contains("acme.snippets@1.0.0", stdout.ToString(), StringComparison.Ordinal);
            Assert.HasCount(1, stub.Requests);
        }

        using (StubHandler stub = new())
        {
            stub.EnqueueStatus(HttpStatusCode.NoContent);
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.WithdrawCore(new WithdrawRequest("acme.snippets@1.0.0", Yes: true, Json: true), pub, stdout, stderr);
            Assert.AreEqual(0, code);
            using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
            JsonElement root = doc.RootElement;
            Assert.IsTrue(root.GetProperty("ok").GetBoolean());
            Assert.AreEqual("withdraw", root.GetProperty("command").GetString());
            Assert.AreEqual("acme.snippets", root.GetProperty("pluginId").GetString());
            Assert.AreEqual("1.0.0", root.GetProperty("version").GetString());
            Assert.AreEqual("withdrawn", root.GetProperty("result").GetString());
            Assert.AreEqual("withdrawn", root.GetProperty("state").GetString());
            Assert.IsTrue(root.GetProperty("final").GetBoolean());
        }
    }

    [TestMethod]
    [DataRow(HttpStatusCode.Forbidden, "missing_permission")]
    [DataRow(HttpStatusCode.NotFound, "plugin_not_found")]
    public void Withdraw_Errors_Return1AndStructuredJson(HttpStatusCode status, string expectedCode)
    {
        using StubHandler stub = new();
        stub.EnqueueJson(status, $$"""{ "error": "refused", "code": "{{expectedCode}}" }""");
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.WithdrawCore(new WithdrawRequest("acme.snippets@1.0.0", Yes: true, Json: true), pub, stdout, stderr);
        Assert.AreEqual(1, code);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.IsFalse(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.AreEqual("withdraw", doc.RootElement.GetProperty("command").GetString());
        Assert.AreEqual(expectedCode, doc.RootElement.GetProperty("code").GetString());
        Assert.AreEqual((int)status, doc.RootElement.GetProperty("httpStatus").GetInt32());
    }

    [TestMethod]
    [DataRow("acme.snippets")]
    [DataRow("acme.snippets@")]
    [DataRow("@1.0.0")]
    [DataRow("")]
    [DataRow("a@b@c")]
    public void Withdraw_InvalidTargetFormat_Returns1WithoutSendingRequests(string badTarget)
    {
        using StubHandler stub = new();
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int code = Program.WithdrawCore(new WithdrawRequest(badTarget, Yes: true), pub, stdout, stderr);
        Assert.AreEqual(1, code);
        Assert.IsEmpty(stub.Requests);
    }
}

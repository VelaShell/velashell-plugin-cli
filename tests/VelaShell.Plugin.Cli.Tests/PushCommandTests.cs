using System.Net;
using System.Text.Json;
using VelaShell.Plugin.Cli;
using VelaShell.PluginSdk.Packaging;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary><c>vela-plugin push</c> 命令的离线测试。</summary>
[TestClass]
[TestCategory("Plugins")]
public class PushCommandTests
{
    private const string VectorKey = "vela_0123456789ab_000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fb2f326";
    private string _work = null!;

    [TestInitialize]
    public void Setup()
    {
        _work = Path.Combine(Path.GetTempPath(), "velashell-push-tests", Guid.NewGuid().ToString("N"));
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

    internal static string PackMinimal(string workDir, string id = "acme.snippets", string version = "1.0.0")
    {
        string stage = Path.Combine(workDir, "src-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(stage);
        File.WriteAllText(Path.Combine(stage, "plugin.json"), $$"""
            { "id": "{{id}}", "version": "{{version}}", "displayName": "Snippets", "entry": "Snippets.dll" }
            """);
        File.WriteAllBytes(Path.Combine(stage, "Snippets.dll"), [.. Enumerable.Range(0, 512).Select(i => (byte)i)]);
        string package = Path.Combine(workDir, $"{id}-{version}.vpx");
        VpxContainer.Pack(stage, package);
        return package;
    }

    [TestMethod]
    public void Push_202Accepted_Returns0_TextAndJson()
    {
        string pkg = PackMinimal(_work, "acme.snippets", "1.2.0");

        // 文本模式
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.Accepted, """
                { "pluginId": "acme.snippets", "version": "1.2.0", "status": "Quarantined", "message": "Accepted" }
                """);
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.PushCore(new PushRequest(pkg), pub, stdout, stderr);
            Assert.AreEqual(0, code);
            Assert.Contains("acme.snippets", stdout.ToString(), StringComparison.Ordinal);
            Assert.Contains("1.2.0", stdout.ToString(), StringComparison.Ordinal);
            Assert.AreEqual("", stderr.ToString());
        }

        // --json 模式
        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.Accepted, """
                { "pluginId": "acme.snippets", "version": "1.2.0", "status": "Quarantined", "message": "Accepted" }
                """);
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.PushCore(new PushRequest(pkg, Json: true), pub, stdout, stderr);
            Assert.AreEqual(0, code);
            Assert.Contains("pushing acme.snippets 1.2.0", stderr.ToString(), StringComparison.Ordinal);

            using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
            JsonElement root = doc.RootElement;
            Assert.IsTrue(root.GetProperty("ok").GetBoolean());
            Assert.AreEqual("push", root.GetProperty("command").GetString());
            Assert.AreEqual("https://market.example.com", root.GetProperty("market").GetString());
            Assert.AreEqual("acme.snippets", root.GetProperty("pluginId").GetString());
            Assert.AreEqual("1.2.0", root.GetProperty("version").GetString());
            Assert.AreEqual("accepted", root.GetProperty("result").GetString());
            Assert.AreEqual("pending", root.GetProperty("state").GetString());
            Assert.IsFalse(root.GetProperty("final").GetBoolean());
            Assert.AreEqual(JsonValueKind.Array, root.GetProperty("findings").ValueKind);
        }
    }

    [TestMethod]
    public void Push_409Conflict_FailsByDefault_AndSucceedsWithSkipDuplicate()
    {
        string pkg = PackMinimal(_work, "acme.snippets", "1.2.0");

        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.Conflict, """{ "error": "already published" }""");
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.PushCore(new PushRequest(pkg), pub, stdout, stderr);
            Assert.AreEqual(1, code);
            Assert.Contains("--skip-duplicate", stderr.ToString(), StringComparison.Ordinal);
        }

        using (StubHandler stub = new())
        {
            stub.EnqueueJson(HttpStatusCode.Conflict, """{ "error": "already published" }""");
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.PushCore(new PushRequest(pkg, SkipDuplicate: true, Json: true), pub, stdout, stderr);
            Assert.AreEqual(0, code);
            using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
            Assert.IsTrue(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.AreEqual("duplicate", doc.RootElement.GetProperty("result").GetString());
        }
    }

    [TestMethod]
    [DataRow(HttpStatusCode.Unauthorized, "key_revoked")]
    [DataRow(HttpStatusCode.Forbidden, "out_of_scope")]
    [DataRow(HttpStatusCode.NotFound, "plugin_not_found")]
    public void Push_HttpErrors_Return1AndStructuredJson(HttpStatusCode status, string expectedCode)
    {
        string pkg = PackMinimal(_work, "acme.snippets", "1.2.0");
        using StubHandler stub = new();
        stub.EnqueueJson(status, $$"""{ "error": "denied", "code": "{{expectedCode}}" }""");
        using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
        StringWriter stdout = new();
        StringWriter stderr = new();

        int exitCode = Program.PushCore(new PushRequest(pkg, Json: true), pub, stdout, stderr);
        Assert.AreEqual(1, exitCode);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.IsFalse(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.AreEqual("push", doc.RootElement.GetProperty("command").GetString());
        Assert.AreEqual(expectedCode, doc.RootElement.GetProperty("code").GetString());
        Assert.AreEqual((int)status, doc.RootElement.GetProperty("httpStatus").GetInt32());
    }

    [TestMethod]
    public void Push_MissingOrInvalidPackage_Returns1WithoutSendingRequest()
    {
        string missing = Path.Combine(_work, "missing.vpx");
        string bad = Path.Combine(_work, "not-a-vpx.vpx");
        File.WriteAllText(bad, "plain text");

        foreach (string path in (string[])[missing, bad])
        {
            using StubHandler stub = new();
            using MarketPublisher pub = new("https://market.example.com", VectorKey, false, stub);
            StringWriter stdout = new();
            StringWriter stderr = new();

            int code = Program.PushCore(new PushRequest(path), pub, stdout, stderr);
            Assert.AreEqual(1, code);
            Assert.IsEmpty(stub.Requests);
            Assert.IsFalse(string.IsNullOrWhiteSpace(stderr.ToString()));
        }
    }

    [TestMethod]
    public void PublishOptions_BooleanFlagsDoNotSwallowPositionalArguments()
    {
        Program.PublishOptions before = Program.PublishOptions.Parse(["--json", "--wait", "--skip-duplicate", "pkg.vpx"]);
        Program.PublishOptions after = Program.PublishOptions.Parse(["pkg.vpx", "--json", "--wait", "--skip-duplicate"]);

        Assert.AreEqual("pkg.vpx", before.Positional.Single());
        Assert.AreEqual("pkg.vpx", after.Positional.Single());
        Assert.IsTrue(before.Has("--json") && before.Has("--wait") && before.Has("--skip-duplicate"));
        Assert.IsTrue(after.Has("--json") && after.Has("--wait") && after.Has("--skip-duplicate"));

        // --release-notes 与 --release-notes-file 互斥;文件按 UTF-8 读取
        string notesFile = Path.Combine(_work, "notes.md");
        File.WriteAllText(notesFile, "- Bullet starting with dash");
        Assert.AreEqual("- Bullet starting with dash",
            Program.ReadReleaseNotesOption(Program.PublishOptions.Parse(["--release-notes-file", notesFile])));
        Assert.ThrowsExactly<CliException>(() =>
            Program.ReadReleaseNotesOption(Program.PublishOptions.Parse(["--release-notes", "hi", "--release-notes-file", notesFile])));
    }

    [TestMethod]
    public void Help_IncludesPublishingCommands()
    {
        TextWriter original = Console.Out;
        StringWriter captured = new();
        try
        {
            Console.SetOut(captured);
            int code = Program.Run(["help"]);
            Assert.AreEqual(0, code);
        }
        finally
        {
            Console.SetOut(original);
        }

        string text = captured.ToString();
        Assert.Contains("PUBLISHING", text, StringComparison.Ordinal);
        Assert.Contains("push", text, StringComparison.Ordinal);
        Assert.Contains("status", text, StringComparison.Ordinal);
        Assert.Contains("withdraw", text, StringComparison.Ordinal);
    }
}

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

    /// <summary>执行 <c>push</c> 核心逻辑:校验本地包 → 读清单 → 流式上传 → 输出文本或 JSON 并返回退出码。</summary>
    internal static int PushCore(PushRequest request, MarketPublisher publisher, TextWriter stdout, TextWriter stderr)
    {
        string fullPath = Path.GetFullPath(request.PackagePath);
        if (!File.Exists(fullPath))
        {
            return WriteError("push", request.Json, $"Package not found: {fullPath}", null, null, stdout, stderr);
        }

        PluginManifest manifest;
        long packageSize;
        try
        {
            packageSize = new FileInfo(fullPath).Length;
            manifest = ReadPackageManifest(fullPath);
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

using System.Net;
using System.Text;

namespace VelaShell.Plugin.Cli.Tests;

/// <summary>记录每一条发出的请求。因为请求对象在发送后会被释放,这里当场把头与体都拷贝留存。</summary>
internal sealed record RecordedRequest(
    HttpMethod Method,
    Uri Uri,
    string? Authorization,
    string? UserAgent,
    string? ContentType,
    byte[] BodyBytes)
{
    public string BodyText => Encoding.UTF8.GetString(BodyBytes);
}

/// <summary>
/// 离线测试用假 HTTP 处理器:按队列返回预设应答,同时重写同步 <see cref="Send" /> 与异步 <see cref="SendAsync" />
/// (因为基类的同步 Send 默认抛 NotSupportedException)。
/// </summary>
internal sealed class StubHandler : HttpMessageHandler
{
    private readonly Queue<Func<RecordedRequest, HttpResponseMessage>> _responses = new();

    /// <summary>队列耗尽后的兜底应答工厂(例如模拟市场一直返回 429)。</summary>
    public Func<RecordedRequest, HttpResponseMessage>? FallbackResponse { get; set; }

    /// <summary>收到的全部请求。</summary>
    public List<RecordedRequest> Requests { get; } = [];

    /// <summary>入队一个固定 JSON 应答。</summary>
    public StubHandler EnqueueJson(HttpStatusCode status, string json, Action<HttpResponseMessage>? configure = null)
    {
        _responses.Enqueue(_ =>
        {
            var resp = new HttpResponseMessage(status)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
            configure?.Invoke(resp);
            return resp;
        });
        return this;
    }

    /// <summary>入队一个空体应答(如 204 / 302 / 404)。</summary>
    public StubHandler EnqueueStatus(HttpStatusCode status, Action<HttpResponseMessage>? configure = null)
    {
        _responses.Enqueue(_ =>
        {
            var resp = new HttpResponseMessage(status);
            configure?.Invoke(resp);
            return resp;
        });
        return this;
    }

    /// <summary>入队一个自定义响应工厂(也可用于抛 HttpRequestException 模拟断网)。</summary>
    public StubHandler Enqueue(Func<RecordedRequest, HttpResponseMessage> factory)
    {
        _responses.Enqueue(factory);
        return this;
    }

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        byte[] bodyBytes = [];
        if (request.Content is not null)
        {
            using MemoryStream ms = new();
            request.Content.CopyTo(ms, context: null, cancellationToken);
            bodyBytes = ms.ToArray();
        }
        RecordedRequest recorded = new(
            request.Method,
            request.RequestUri!,
            request.Headers.Authorization?.ToString(),
            request.Headers.UserAgent.ToString(),
            request.Content?.Headers.ContentType?.ToString(),
            bodyBytes);
        Requests.Add(recorded);

        if (_responses.Count == 0)
        {
            if (FallbackResponse is not null)
            {
                return FallbackResponse(recorded);
            }
            throw new InvalidOperationException($"StubHandler has no queued response for {recorded.Method} {recorded.Uri}.");
        }
        return _responses.Dequeue()(recorded);
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(Send(request, cancellationToken));
}

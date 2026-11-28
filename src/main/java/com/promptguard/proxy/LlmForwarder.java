package com.promptguard.proxy;

import com.promptguard.model.AuditResult;
import com.promptguard.model.CapturedPacket;
import com.promptguard.security.SecurityEngine;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

/**
 * LLM 安全网关转发器：
 * 接收本地明文请求 -> 执行安全安检与脱敏 -> 通过 HTTPS 转发给真实云端大模型 -> 回写响应。
 */
public class LlmForwarder {

    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(15))
            .build();

    private final SecurityEngine securityEngine;
    private volatile String upstreamBaseUrl;

    public LlmForwarder(String upstreamBaseUrl, SecurityEngine securityEngine) {
        this.upstreamBaseUrl = normalizeBaseUrl(upstreamBaseUrl);
        this.securityEngine = securityEngine;
    }

    public void setUpstreamBaseUrl(String upstreamBaseUrl) {
        this.upstreamBaseUrl = normalizeBaseUrl(upstreamBaseUrl);
    }

    public CapturedPacket forward(String method, String path, Map<String, String> headers,
                                  byte[] rawRequest, String originalBody,
                                  OutputStream clientOut) throws IOException, InterruptedException {
        // 1. 入站安检：提示词注入检测 + 敏感信息脱敏
        AuditResult audit = securityEngine.inspect(originalBody);

        // 2. 若命中高危规则且开启拦截，直接返回 403，阻止数据外发
        if (audit.blocked()) {
            byte[] blockJson = "{\"error\":\"Blocked by PromptGuard-Proxy: Prompt Injection detected\"}"
                    .getBytes(StandardCharsets.UTF_8);
            writeHttpResponse(clientOut, 403, "Forbidden", "application/json; charset=utf-8", blockJson);
            return CapturedPacket.blocked(method, upstreamBaseUrl + path, rawRequest, originalBody, audit);
        }

        // 3. 构造转发至云端大模型的 HTTPS 请求（只发送脱敏后的请求体）
        String fullUrl = upstreamBaseUrl + path;
        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                .uri(URI.create(fullUrl))
                .timeout(Duration.ofSeconds(30))
                .header("Content-Type", headers.getOrDefault("content-type", "application/json"));

        if (headers.containsKey("authorization")) {
            reqBuilder.header("Authorization", headers.get("authorization"));
        }

        HttpRequest.BodyPublisher publisher = audit.sanitizedBody().isEmpty()
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(audit.sanitizedBody(), StandardCharsets.UTF_8);
        reqBuilder.method(method, publisher);

        // 4. 发送请求并获取云端响应
        HttpResponse<byte[]> resp = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofByteArray());
        String contentType = resp.headers().firstValue("Content-Type").orElse("application/json; charset=utf-8");

        // 5. 将响应写回给本地客户端
        writeHttpResponse(clientOut, resp.statusCode(), "OK", contentType, resp.body());

        // 6. 返回完整抓包与审计记录
        return CapturedPacket.llmRecord(
                method, fullUrl, rawRequest,
                originalBody, audit.sanitizedBody(),
                resp.statusCode(), resp.body(), audit.alerts()
        );
    }

    public static void writeHttpResponse(OutputStream out, int status, String reason,
                                         String contentType, byte[] body) throws IOException {
        String header = "HTTP/1.1 " + status + " " + reason + "\r\n"
                + "Content-Type: " + contentType + "\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Connection: close\r\n\r\n";
        out.write(header.getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();
    }

    private String normalizeBaseUrl(String url) {
        if (url == null || url.isBlank()) {
            return "https://api.deepseek.com";
        }
        String trimmed = url.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }
}

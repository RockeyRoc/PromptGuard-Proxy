package com.promptguard.proxy;

import com.promptguard.model.CapturedPacket;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;

/**
 * 单连接调度器：按字节读取 HTTP 请求，按请求首行进行三路分流。
 * 1. CONNECT -> HTTPS 加密隧道（提示加密并透明转发）
 * 2. http:// -> 普通 HTTP 正向代理抓包
 * 3. /...    -> LLM 安全网关模式（脱敏 + 注入检测 + 云端转发）
 */
public class ConnectionHandler implements Runnable {

    private static final HttpClient PLAIN_HTTP_CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(15))
            .build();

    private final Socket clientSocket;
    private final LlmForwarder llmForwarder;
    private final Consumer<CapturedPacket> onPacket;

    public ConnectionHandler(Socket clientSocket, LlmForwarder llmForwarder,
                             Consumer<CapturedPacket> onPacket) {
        this.clientSocket = clientSocket;
        this.llmForwarder = llmForwarder;
        this.onPacket = onPacket;
    }

    @Override
    public void run() {
        try (Socket socket = clientSocket) {
            socket.setSoTimeout(30_000);
            BufferedInputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = socket.getOutputStream();

            // 1. 按字节读到 \\r\\n\\r\\n，避免 BufferedReader 吞掉请求体字节
            byte[] headerBytes = readUntilHeaderEnd(in);
            if (headerBytes.length == 0) {
                return;
            }

            String headerText = new String(headerBytes, StandardCharsets.ISO_8859_1);
            String[] lines = headerText.split("\r\n");
            if (lines.length == 0) {
                return;
            }

            String[] reqLine = lines[0].split(" ");
            if (reqLine.length < 2) {
                return;
            }
            String method = reqLine[0];
            String uri = reqLine[1];

            Map<String, String> headers = new LinkedHashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    headers.put(lines[i].substring(0, colon).trim().toLowerCase(),
                            lines[i].substring(colon + 1).trim());
                }
            }

            // 2. 分支一：HTTPS CONNECT 加密隧道
            if ("CONNECT".equalsIgnoreCase(method)) {
                handleHttpsTunnel(uri, headerBytes, in, out);
                return;
            }

            // 3. 若带 Content-Length，继续按精确字节数读取请求体
            int contentLength = parseContentLength(headers.get("content-length"));
            byte[] bodyBytes = contentLength > 0 ? readExactBytes(in, contentLength) : new byte[0];
            byte[] rawRequest = concat(headerBytes, bodyBytes);
            String bodyText = new String(bodyBytes, StandardCharsets.UTF_8);

            // 4. 分支二：普通 HTTP 正向代理
            if (uri.startsWith("http://")) {
                CapturedPacket packet = handlePlainHttp(method, uri, headers, rawRequest, bodyBytes, bodyText, out);
                onPacket.accept(packet);
                return;
            }

            // 5. 分支三：LLM 安全网关（相对路径 /v1/...）
            if (uri.startsWith("/")) {
                CapturedPacket packet = llmForwarder.forward(method, uri, headers, rawRequest, bodyText, out);
                onPacket.accept(packet);
            }
        } catch (Exception e) {
            try {
                byte[] err = ("{\"error\":\"Proxy error: " + e.getMessage() + "\"}")
                        .getBytes(StandardCharsets.UTF_8);
                LlmForwarder.writeHttpResponse(clientSocket.getOutputStream(),
                        502, "Bad Gateway", "application/json; charset=utf-8", err);
            } catch (IOException ignored) {
                // 客户端已断开
            }
        }
    }

    private void handleHttpsTunnel(String hostPort, byte[] rawConnectReq,
                                   InputStream clientIn, OutputStream clientOut) throws IOException {
        String[] parts = hostPort.split(":");
        String host = parts[0];
        int port = parts.length > 1 ? Integer.parseInt(parts[1]) : 443;

        // 通知 GUI：检测到加密传输
        onPacket.accept(CapturedPacket.httpsTunnel(hostPort, rawConnectReq));

        try (Socket remoteSocket = new Socket(host, port)) {
            remoteSocket.setSoTimeout(30_000);
            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            clientOut.flush();

            Thread upstream = new Thread(() -> relay(clientIn, remoteSocket));
            upstream.setDaemon(true);
            upstream.start();
            relay(remoteSocket.getInputStream(), clientOut);
            upstream.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private CapturedPacket handlePlainHttp(String method, String uri, Map<String, String> headers,
                                           byte[] rawReq, byte[] bodyBytes, String bodyText,
                                           OutputStream clientOut) throws IOException, InterruptedException {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(uri))
                .timeout(Duration.ofSeconds(20));

        if (headers.containsKey("content-type")) {
            builder.header("Content-Type", headers.get("content-type"));
        }
        if (headers.containsKey("user-agent")) {
            builder.header("User-Agent", headers.get("user-agent"));
        }

        HttpRequest.BodyPublisher publisher = bodyBytes.length == 0
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(bodyBytes);
        builder.method(method, publisher);

        HttpResponse<byte[]> resp = PLAIN_HTTP_CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
        String contentType = resp.headers().firstValue("Content-Type").orElse("text/plain; charset=utf-8");
        LlmForwarder.writeHttpResponse(clientOut, resp.statusCode(), "OK", contentType, resp.body());

        return CapturedPacket.httpRecord(method, uri, rawReq, bodyText, resp.statusCode(), resp.body());
    }

    private void relay(InputStream in, Socket target) {
        try {
            relay(in, target.getOutputStream());
        } catch (IOException ignored) {
        }
    }

    private void relay(InputStream in, OutputStream out) {
        byte[] buf = new byte[8192];
        try {
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
                out.flush();
            }
        } catch (IOException ignored) {
            // 任意一端关闭即结束透传
        }
    }

    private byte[] readUntilHeaderEnd(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int state = 0; // 匹配 \\r\\n\\r\\n 状态机
        int b;
        while ((b = in.read()) != -1) {
            out.write(b);
            if (state == 0 && b == '\r') state = 1;
            else if (state == 1 && b == '\n') state = 2;
            else if (state == 2 && b == '\r') state = 3;
            else if (state == 3 && b == '\n') break;
            else state = (b == '\r') ? 1 : 0;

            if (out.size() > 64 * 1024) {
                throw new IOException("HTTP Header 超过 64KB 限制");
            }
        }
        return out.toByteArray();
    }

    private byte[] readExactBytes(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = in.read(data, offset, length - offset);
            if (read == -1) {
                break;
            }
            offset += read;
        }
        return data;
    }

    private int parseContentLength(String val) {
        if (val == null) return 0;
        try {
            return Math.max(0, Integer.parseInt(val.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private byte[] concat(byte[] a, byte[] b) {
        byte[] res = new byte[a.length + b.length];
        System.arraycopy(a, 0, res, 0, a.length);
        System.arraycopy(b, 0, res, a.length, b.length);
        return res;
    }
}

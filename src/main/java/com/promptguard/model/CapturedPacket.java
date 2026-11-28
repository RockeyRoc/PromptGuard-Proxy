package com.promptguard.model;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * 单条抓包与安全审计记录（不可变数据模型）。
 */
public record CapturedPacket(
        String timestamp,
        String trafficType,
        String method,
        String targetUrl,
        int statusCode,
        boolean encrypted,
        boolean blocked,
        byte[] rawRequest,
        String originalBody,
        String sanitizedBody,
        byte[] rawResponse,
        List<SecurityAlert> alerts
) {
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    public static CapturedPacket httpsTunnel(String hostPort, byte[] rawConnectReq) {
        SecurityAlert notice = new SecurityAlert(
                "TLS 加密检测",
                "INFO",
                "检测到 HTTPS/TLS 加密隧道传输，代理仅透明转发，无法查看明文负载。",
                hostPort
        );
        return new CapturedPacket(
                now(), "HTTPS-隧道", "CONNECT", hostPort, 200,
                true, false, rawConnectReq, "", "", new byte[0], List.of(notice)
        );
    }

    public static CapturedPacket httpRecord(String method, String url, byte[] rawReq,
                                            String body, int status, byte[] rawResp) {
        return new CapturedPacket(
                now(), "HTTP-代理", method, url, status,
                false, false, rawReq, body, body, rawResp, List.of()
        );
    }

    public static CapturedPacket llmRecord(String method, String url, byte[] rawReq,
                                           String originalBody, String sanitizedBody,
                                           int status, byte[] rawResp, List<SecurityAlert> alerts) {
        return new CapturedPacket(
                now(), "LLM-网关", method, url, status,
                false, false, rawReq, originalBody, sanitizedBody, rawResp, List.copyOf(alerts)
        );
    }

    public static CapturedPacket blocked(String method, String url, byte[] rawReq,
                                         String originalBody, AuditResult audit) {
        return new CapturedPacket(
                now(), "LLM-拦截", method, url, 403,
                false, true, rawReq, originalBody, audit.sanitizedBody(),
                new byte[0], List.copyOf(audit.alerts())
        );
    }

    public String riskSummary() {
        if (blocked) {
            return "已拦截 (" + alerts.size() + " 项风险)";
        }
        if (encrypted) {
            return "加密传输 (TLS)";
        }
        if (!alerts.isEmpty()) {
            return "已告警/脱敏 (" + alerts.size() + ")";
        }
        return "正常";
    }

    private static String now() {
        return LocalTime.now().format(TIME_FMT);
    }
}

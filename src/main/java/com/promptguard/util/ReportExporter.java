package com.promptguard.util;

import com.promptguard.model.CapturedPacket;
import com.promptguard.model.SecurityAlert;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * 安全审计辅助报告导出器（生成结构化 Markdown 报告）。
 */
public final class ReportExporter {

    private ReportExporter() {
    }

    public static void exportMarkdown(List<CapturedPacket> packets, File targetFile) throws IOException {
        long encryptedCount = packets.stream().filter(CapturedPacket::encrypted).count();
        long llmCount = packets.stream().filter(p -> p.trafficType().startsWith("LLM")).count();
        long blockedCount = packets.stream().filter(CapturedPacket::blocked).count();
        long alertTotal = packets.stream().mapToLong(p -> p.alerts().size()).sum();

        StringBuilder md = new StringBuilder();
        md.append("# PromptGuard-Proxy 流量安全审计报告\n\n");
        md.append("- **生成时间**：")
                .append(LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")))
                .append("\n");
        md.append("- **捕获总请求数**：").append(packets.size()).append("\n");
        md.append("- **LLM 网关请求数**：").append(llmCount).append("（拦截 ").append(blockedCount).append(" 次）\n");
        md.append("- **HTTPS 加密隧道数**：").append(encryptedCount).append("\n");
        md.append("- **累计触发告警/脱敏数**：").append(alertTotal).append("\n\n");

        md.append("## 风险与流量明细\n\n");
        md.append("| 时间 | 类型 | 方法 | 目标地址 | 状态码 | 安全态势 |\n");
        md.append("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for (CapturedPacket p : packets) {
            md.append(String.format("| %s | %s | %s | `%s` | %d | %s |\n",
                    p.timestamp(), p.trafficType(), p.method(),
                    p.targetUrl().replace("|", "\\|"), p.statusCode(), p.riskSummary()));
        }

        md.append("\n## 触发的安全告警详情\n\n");
        boolean hasAlerts = false;
        for (CapturedPacket p : packets) {
            for (SecurityAlert alert : p.alerts()) {
                hasAlerts = true;
                md.append(String.format("- **[%s] %s** (`%s` @ %s)：%s（片段：`%s`）\n",
                        alert.severity(), alert.ruleName(), p.targetUrl(),
                        p.timestamp(), alert.description(), alert.matchedSnippet()));
            }
        }
        if (!hasAlerts) {
            md.append("本次抓包周期内未触发任何安全告警。\n");
        }

        Files.writeString(targetFile.toPath(), md.toString(), StandardCharsets.UTF_8);
    }
}

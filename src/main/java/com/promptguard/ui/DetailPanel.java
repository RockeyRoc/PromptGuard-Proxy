package com.promptguard.ui;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import com.promptguard.model.CapturedPacket;
import com.promptguard.model.SecurityAlert;
import com.promptguard.util.HexFormatter;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;

/**
 * 底部报文详情面板：提供“明文与脱敏对比 / 16 进制视图 / 安全审计详情”三个标签页。
 */
public class DetailPanel extends JPanel {

    private static final Gson PRETTY_GSON = new GsonBuilder().setPrettyPrinting().create();

    private final JTextArea originalReqArea = createReadOnlyArea();
    private final JTextArea sanitizedAndRespArea = createReadOnlyArea();
    private final JTextArea hexArea = createReadOnlyArea();
    private final JTextArea auditArea = createReadOnlyArea();

    public DetailPanel() {
        super(new BorderLayout());
        JTabbedPane tabs = new JTabbedPane();

        // Tab 1: 左右对照（左侧原始报文，右侧脱敏后报文与云端响应）
        JSplitPane textSplit = new JSplitPane(
                JSplitPane.HORIZONTAL_SPLIT,
                wrapWithTitle("原始请求报文（客户端发出）", originalReqArea),
                wrapWithTitle("脱敏后外发请求 & 响应内容", sanitizedAndRespArea)
        );
        textSplit.setResizeWeight(0.5);

        tabs.addTab("明文与脱敏对比", textSplit);
        tabs.addTab("16 进制视图 (Hex)", new JScrollPane(hexArea));
        tabs.addTab("安全审计详情", new JScrollPane(auditArea));

        add(tabs, BorderLayout.CENTER);
    }

    public void showPacket(CapturedPacket packet) {
        if (packet == null) {
            clear();
            return;
        }

        String rawReqStr = new String(packet.rawRequest(), StandardCharsets.UTF_8);
        originalReqArea.setText(rawReqStr);
        originalReqArea.setCaretPosition(0);

        StringBuilder rightText = new StringBuilder();
        if (packet.encrypted()) {
            rightText.append("[提示] 当前连接为 HTTPS/TLS 加密隧道，无法解密查看传输负载。\n");
        } else {
            if (!packet.sanitizedBody().isEmpty()) {
                rightText.append("=== 实际外发（脱敏后）请求体 ===\n")
                        .append(prettyJson(packet.sanitizedBody()))
                        .append("\n\n");
            }
            if (packet.rawResponse().length > 0) {
                String respStr = new String(packet.rawResponse(), StandardCharsets.UTF_8);
                rightText.append("=== 服务端响应 (HTTP ").append(packet.statusCode()).append(") ===\n")
                        .append(prettyJson(respStr));
            }
        }
        sanitizedAndRespArea.setText(rightText.toString());
        sanitizedAndRespArea.setCaretPosition(0);

        // 16 进制视图
        StringBuilder hexBuilder = new StringBuilder();
        hexBuilder.append("=== REQUEST HEX ===\n").append(HexFormatter.format(packet.rawRequest()));
        if (packet.rawResponse().length > 0) {
            hexBuilder.append("\n=== RESPONSE HEX ===\n").append(HexFormatter.format(packet.rawResponse()));
        }
        hexArea.setText(hexBuilder.toString());
        hexArea.setCaretPosition(0);

        // 安全审计详情
        StringBuilder auditBuilder = new StringBuilder();
        auditBuilder.append("目标地址：").append(packet.targetUrl()).append("\n");
        auditBuilder.append("安全态势：").append(packet.riskSummary()).append("\n\n");
        if (packet.alerts().isEmpty()) {
            auditBuilder.append("未检测到敏感信息泄露或提示词注入特征。");
        } else {
            for (int i = 0; i < packet.alerts().size(); i++) {
                SecurityAlert a = packet.alerts().get(i);
                auditBuilder.append(String.format("%d. [%s] %s\n   说明：%s\n   片段：%s\n\n",
                        i + 1, a.severity(), a.ruleName(), a.description(), a.matchedSnippet()));
            }
        }
        auditArea.setText(auditBuilder.toString());
        auditArea.setCaretPosition(0);
    }

    public void clear() {
        originalReqArea.setText("");
        sanitizedAndRespArea.setText("");
        hexArea.setText("");
        auditArea.setText("");
    }

    private String prettyJson(String text) {
        try {
            JsonElement el = JsonParser.parseString(text);
            return PRETTY_GSON.toJson(el);
        } catch (Exception e) {
            return text;
        }
    }

    private JPanel wrapWithTitle(String title, JTextArea area) {
        JPanel panel = new JPanel(new BorderLayout());
        JLabel label = new JLabel(" " + title);
        label.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        panel.add(label, BorderLayout.NORTH);
        panel.add(new JScrollPane(area), BorderLayout.CENTER);
        return panel;
    }

    private static JTextArea createReadOnlyArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        return area;
    }
}

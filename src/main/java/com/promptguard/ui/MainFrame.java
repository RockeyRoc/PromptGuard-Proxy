package com.promptguard.ui;

import com.promptguard.model.CapturedPacket;
import com.promptguard.proxy.LlmForwarder;
import com.promptguard.proxy.ProxyServer;
import com.promptguard.security.SecurityEngine;
import com.promptguard.util.ReportExporter;

import javax.swing.*;
import java.awt.*;
import java.io.File;

/**
 * 主窗口：仿 Burp Suite 上下分栏布局（工具栏 + 抓包列表 + 报文详情 + 状态栏）。
 */
public class MainFrame extends JFrame {

    private final SecurityEngine securityEngine = new SecurityEngine();
    private final LlmForwarder llmForwarder = new LlmForwarder("https://api.deepseek.com", securityEngine);
    private final ProxyServer proxyServer;

    private final PacketTableModel tableModel = new PacketTableModel();
    private final JTable packetTable = new JTable(tableModel);
    private final DetailPanel detailPanel = new DetailPanel();

    private final JTextField portField = new JTextField("8080", 5);
    private final JTextField upstreamField = new JTextField("https://api.deepseek.com", 22);
    private final JButton toggleProxyBtn = new JButton("启动代理");
    private final JCheckBox redactCheck = new JCheckBox("启用 PII 脱敏", true);
    private final JCheckBox blockInjectCheck = new JCheckBox("拦截提示词注入", false);
    private final JLabel statusLabel = new JLabel("就绪：请点击“启动代理”开始抓包与安全审计");

    public MainFrame() {
        super("PromptGuard-Proxy — LLM 流量审计与敏感信息脱敏代理");
        this.proxyServer = new ProxyServer(llmForwarder, this::onPacketCaptured, this::updateStatus);

        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1120, 720);
        setLocationRelativeTo(null);
        setLayout(new BorderLayout());

        add(buildToolbar(), BorderLayout.NORTH);
        add(buildCenterSplit(), BorderLayout.CENTER);
        add(buildStatusBar(), BorderLayout.SOUTH);
    }

    private JToolBar buildToolbar() {
        JToolBar bar = new JToolBar();
        bar.setFloatable(false);
        bar.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        bar.add(new JLabel("端口: "));
        bar.add(portField);
        bar.addSeparator(new Dimension(10, 0));

        bar.add(new JLabel("上游 LLM API: "));
        bar.add(upstreamField);
        bar.addSeparator(new Dimension(10, 0));

        toggleProxyBtn.addActionListener(e -> toggleProxy());
        bar.add(toggleProxyBtn);
        bar.addSeparator(new Dimension(10, 0));

        redactCheck.addActionListener(e -> securityEngine.setRedactionEnabled(redactCheck.isSelected()));
        blockInjectCheck.addActionListener(e -> securityEngine.setBlockInjectionEnabled(blockInjectCheck.isSelected()));
        bar.add(redactCheck);
        bar.add(blockInjectCheck);
        bar.addSeparator(new Dimension(10, 0));

        JButton testBtn = new JButton("快速测试");
        testBtn.addActionListener(e -> openQuickTest());
        bar.add(testBtn);

        JButton exportBtn = new JButton("导出报告");
        exportBtn.addActionListener(e -> exportReport());
        bar.add(exportBtn);

        JButton clearBtn = new JButton("清空");
        clearBtn.addActionListener(e -> {
            tableModel.clear();
            detailPanel.clear();
        });
        bar.add(clearBtn);

        return bar;
    }

    private JSplitPane buildCenterSplit() {
        packetTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packetTable.setRowHeight(24);
        packetTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int row = packetTable.getSelectedRow();
                detailPanel.showPacket(tableModel.getPacketAt(row));
            }
        });

        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(packetTable),
                detailPanel
        );
        split.setDividerLocation(260);
        return split;
    }

    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 10));
        bar.add(statusLabel, BorderLayout.WEST);
        return bar;
    }

    private void toggleProxy() {
        if (proxyServer.isRunning()) {
            proxyServer.stop();
            toggleProxyBtn.setText("启动代理");
            portField.setEnabled(true);
            return;
        }

        try {
            int port = Integer.parseInt(portField.getText().trim());
            if (port < 1024 || port > 65535) {
                throw new IllegalArgumentException("端口需在 1024 ~ 65535 之间");
            }
            llmForwarder.setUpstreamBaseUrl(upstreamField.getText());
            proxyServer.start(port);
            toggleProxyBtn.setText("停止代理");
            portField.setEnabled(false);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "启动代理失败：" + ex.getMessage(),
                    "配置错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void openQuickTest() {
        if (!proxyServer.isRunning()) {
            JOptionPane.showMessageDialog(this, "请先点击“启动代理”后再进行测试。", "提示", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        llmForwarder.setUpstreamBaseUrl(upstreamField.getText());
        int port = Integer.parseInt(portField.getText().trim());
        new QuickTestDialog(this, port).setVisible(true);
    }

    private void exportReport() {
        if (tableModel.getRowCount() == 0) {
            JOptionPane.showMessageDialog(this, "当前没有可导出的抓包记录。", "提示", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("promptguard-audit-report.md"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                ReportExporter.exportMarkdown(tableModel.getAllPackets(), chooser.getSelectedFile());
                JOptionPane.showMessageDialog(this, "安全审计报告导出成功！", "完成", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "导出失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void onPacketCaptured(CapturedPacket packet) {
        // 严格切回 Swing 事件派发线程更新表格，保证线程安全
        SwingUtilities.invokeLater(() -> tableModel.addPacket(packet));
    }

    private void updateStatus(String msg) {
        SwingUtilities.invokeLater(() -> statusLabel.setText(msg));
    }
}

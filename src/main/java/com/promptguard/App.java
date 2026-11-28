package com.promptguard;

import com.formdev.flatlaf.FlatLightLaf;
import com.promptguard.ui.MainFrame;

import javax.swing.*;

/**
 * 程序启动入口。
 * 配置现代 FlatLaf 外观并在 Swing 事件派发线程（EDT）中启动主窗口。
 */
public class App {
    public static void main(String[] args) {
        try {
            FlatLightLaf.setup();
        } catch (Exception ignored) {
            // 若外观加载失败，静默回退到系统默认外观
        }

        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame();
            frame.setVisible(true);
        });
    }
}

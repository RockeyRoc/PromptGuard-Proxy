package com.promptguard.util;

/**
 * 将原始字节数组格式化为 Wireshark 风格的 16 进制 + ASCII 对照视图。
 */
public final class HexFormatter {

    private static final int DEFAULT_MAX_BYTES = 32 * 1024; // 防止超大报文拖慢界面渲染

    private HexFormatter() {
    }

    public static String format(byte[] data) {
        return format(data, DEFAULT_MAX_BYTES);
    }

    public static String format(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) {
            return "(空报文)";
        }

        int len = Math.min(data.length, maxBytes);
        StringBuilder sb = new StringBuilder(len * 4);

        for (int offset = 0; offset < len; offset += 16) {
            sb.append(String.format("%08X  ", offset));

            // 左侧 16 进制字节区
            for (int i = 0; i < 16; i++) {
                if (offset + i < len) {
                    sb.append(String.format("%02X ", data[offset + i] & 0xFF));
                } else {
                    sb.append("   ");
                }
                if (i == 7) {
                    sb.append(' ');
                }
            }

            // 右侧可打印 ASCII 字符区
            sb.append(" |");
            for (int i = 0; i < 16 && offset + i < len; i++) {
                int b = data[offset + i] & 0xFF;
                sb.append((b >= 32 && b <= 126) ? (char) b : '.');
            }
            sb.append("|\n");
        }

        if (data.length > maxBytes) {
            sb.append(String.format("\n... 报文总计 %d 字节，已截断显示前 %d 字节 ...", data.length, maxBytes));
        }
        return sb.toString();
    }
}

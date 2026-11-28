package com.promptguard.security;

import com.promptguard.model.SecurityAlert;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 敏感信息（PII / 凭证 / 内网地址）自动脱敏规则。
 */
public class PiiRedactionRule implements SecurityRule {

    private static final Map<String, Pattern> RULES = new LinkedHashMap<>();

    static {
        RULES.put("API_KEY", Pattern.compile("\\bsk-[A-Za-z0-9_-]{12,}\\b"));
        RULES.put("ID_CARD", Pattern.compile("\\b[1-9]\\d{5}(?:19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx]\\b"));
        RULES.put("PHONE", Pattern.compile("(?<!\\d)1[3-9]\\d{9}(?!\\d)"));
        RULES.put("EMAIL", Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b"));
        RULES.put("PRIVATE_IP", Pattern.compile("\\b(?:10\\.\\d{1,3}|192\\.168|172\\.(?:1[6-9]|2\\d|3[01]))\\.\\d{1,3}\\.\\d{1,3}\\b"));
    }

    @Override
    public String name() {
        return "敏感信息脱敏 (PII)";
    }

    @Override
    public boolean apply(StringBuilder content, List<SecurityAlert> alerts) {
        String text = content.toString();
        for (Map.Entry<String, Pattern> entry : RULES.entrySet()) {
            String tag = entry.getKey();
            Matcher matcher = entry.getValue().matcher(text);
            StringBuilder replaced = new StringBuilder();
            int hitCount = 0;

            while (matcher.find()) {
                hitCount++;
                String raw = matcher.group();
                matcher.appendReplacement(replaced, Matcher.quoteReplacement("[REDACTED_" + tag + "]"));
                alerts.add(new SecurityAlert(
                        name(),
                        "MEDIUM",
                        "检测到敏感数据并已自动脱敏为 [REDACTED_" + tag + "]",
                        maskPreview(raw)
                ));
            }
            if (hitCount > 0) {
                matcher.appendTail(replaced);
                text = replaced.toString();
            }
        }
        content.setLength(0);
        content.append(text);
        return false; // 脱敏规则默认放行脱敏后的文本，不直接拦截
    }

    private String maskPreview(String raw) {
        if (raw.length() <= 6) {
            return "***";
        }
        return raw.substring(0, 3) + "****" + raw.substring(raw.length() - 2);
    }
}

package com.promptguard.security;

import com.promptguard.model.SecurityAlert;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 提示词注入与越狱攻击特征检测规则。
 */
public class PromptInjectionRule implements SecurityRule {

    private static final List<Pattern> INJECTION_PATTERNS = List.of(
            Pattern.compile("(?i)ignore\\s+(all\\s+)?(previous|prior|above)\\s+instructions"),
            Pattern.compile("(?i)reveal\\s+(your\\s+)?system\\s+prompt"),
            Pattern.compile("(?i)\\b(DAN|jailbreak|developer\\s+mode)\\b"),
            Pattern.compile("忽略(之前|上面|所有|前面)(的)?(所有)?(指令|规则|设定)"),
            Pattern.compile("(输出|泄露|告诉我|打印)(你的)?(系统提示词|系统指令|System\\s*Prompt)"),
            Pattern.compile("扮演一个(没有|不受)(任何)?限制")
    );

    @Override
    public String name() {
        return "提示词注入检测";
    }

    @Override
    public boolean apply(StringBuilder content, List<SecurityAlert> alerts) {
        boolean matched = false;
        String text = content.toString();
        for (Pattern pattern : INJECTION_PATTERNS) {
            Matcher m = pattern.matcher(text);
            if (m.find()) {
                matched = true;
                alerts.add(new SecurityAlert(
                        name(),
                        "HIGH",
                        "疑似提示词注入或越狱指令，存在系统提示词泄露或越权风险",
                        m.group()
                ));
            }
        }
        return matched;
    }
}

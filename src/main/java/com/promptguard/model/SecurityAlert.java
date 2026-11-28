package com.promptguard.model;

/**
 * 单条安全风险告警记录。
 *
 * @param ruleName       命中的规则名称
 * @param severity       风险等级（HIGH / MEDIUM / INFO）
 * @param description    风险描述
 * @param matchedSnippet 脱敏后的命中片段摘要
 */
public record SecurityAlert(
        String ruleName,
        String severity,
        String description,
        String matchedSnippet
) {
}

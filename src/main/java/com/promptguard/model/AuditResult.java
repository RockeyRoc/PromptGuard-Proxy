package com.promptguard.model;

import java.util.List;

/**
 * 安全引擎对单次请求体的审计结果。
 *
 * @param blocked       是否触发拦截
 * @param sanitizedBody 脱敏处理后的安全请求体
 * @param alerts        命中的所有安全告警
 */
public record AuditResult(
        boolean blocked,
        String sanitizedBody,
        List<SecurityAlert> alerts
) {
}

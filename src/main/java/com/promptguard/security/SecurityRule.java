package com.promptguard.security;

import com.promptguard.model.SecurityAlert;

import java.util.List;

/**
 * 安全审计规则接口（策略模式核心契约）。
 * 后续若需接入本地小模型语义审核，只需新增实现类即可零侵入扩展。
 */
public interface SecurityRule {

    /**
     * 规则名称。
     */
    String name();

    /**
     * 对输入文本执行扫描或就地脱敏，并将命中告警写入 alerts。
     *
     * @param content 待检文本（可就地替换实现脱敏）
     * @param alerts  告警收集列表
     * @return 是否命中高危拦截条件
     */
    boolean apply(StringBuilder content, List<SecurityAlert> alerts);
}

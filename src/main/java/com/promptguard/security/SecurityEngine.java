package com.promptguard.security;

import com.promptguard.model.AuditResult;
import com.promptguard.model.SecurityAlert;

import java.util.ArrayList;
import java.util.List;

/**
 * 安全审计引擎：按管道依次执行已启用的安全规则。
 */
public class SecurityEngine {

    private final PiiRedactionRule piiRule = new PiiRedactionRule();
    private final PromptInjectionRule injectionRule = new PromptInjectionRule();

    private volatile boolean redactionEnabled = true;
    private volatile boolean blockInjectionEnabled = false;

    public AuditResult inspect(String body) {
        if (body == null || body.isEmpty()) {
            return new AuditResult(false, "", List.of());
        }

        StringBuilder buffer = new StringBuilder(body);
        List<SecurityAlert> alerts = new ArrayList<>();

        // 1. 提示词注入检测（始终告警；若开启拦截模式则阻断请求）
        boolean injectionHit = injectionRule.apply(buffer, alerts);
        boolean shouldBlock = injectionHit && blockInjectionEnabled;

        // 2. 敏感信息脱敏（可实时开关）
        if (redactionEnabled) {
            piiRule.apply(buffer, alerts);
        }

        return new AuditResult(shouldBlock, buffer.toString(), alerts);
    }

    public boolean isRedactionEnabled() {
        return redactionEnabled;
    }

    public void setRedactionEnabled(boolean redactionEnabled) {
        this.redactionEnabled = redactionEnabled;
    }

    public boolean isBlockInjectionEnabled() {
        return blockInjectionEnabled;
    }

    public void setBlockInjectionEnabled(boolean blockInjectionEnabled) {
        this.blockInjectionEnabled = blockInjectionEnabled;
    }
}

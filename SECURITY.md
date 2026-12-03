# Security Policy

## 报告问题

请使用 GitHub 的 **Private vulnerability reporting / Security Advisory**
私下报告，不要在公开 Issue 里贴 exploit、设备日志、序列号、token 或
未修复的漏洞细节。

报告时请说明：

- 受影响的 KLDA App 版本/commit；
- 设备型号、Android/内核版本；
- 复现步骤和影响；
- 是否涉及真实设备数据（请先脱敏）。

## 范围

本仓库只覆盖 App 层源码（UI、设备检测、Shizuku 调用、管理器选择、日志与清理）。
服务器客户端、匹配/manifest 验签、邀请码/绑定逻辑、内核 exploit、payload、
内核模块和厂商固件都不在本仓库范围内；相关问题请按负责任披露流程联系对应
厂商/上游项目。

## 使用边界

KLDA 只面向自有或明确授权的设备测试。我们不支持、也不会协助未授权
访问他人设备。请遵守当地法律和厂商条款。

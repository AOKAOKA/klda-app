# Third-party notices

App 层源码使用/依赖的第三方项目：

| 项目 | 用途 | 许可证 |
|---|---|---|
| AndroidX Activity / Compose / Foundation | UI | Apache-2.0 |
| Kotlin / kotlinx-coroutines | 语言与协程 | Apache-2.0 |
| top.yukonga.miuix.kmp (Miuix) | UI 组件 | Apache-2.0 |
| dev.rikka.shizuku:api/provider | Shizuku 集成 | Apache-2.0 |
| net.i2p.crypto:eddsa | Ed25519 验签兜底 | CC0 1.0 |
| Android Gradle Plugin / Gradle | 构建 | Apache-2.0 |

## 未包含的敏感资产

本仓库不包含 exploit 引擎、payload、`ko_patch`、后置脚本、`kernelsu.ko`
或 `ksud`。如果后续把相关资产加入发行包，需要同时满足上游许可证：

- KernelSU / SukiSU Nova：GPL-3.0（提供对应源码和构建脚本）
- CVE-2026-99233 上游：MPL-2.0（保留许可证和修改说明）
- CVE-2026-98260：MIT（woshigenm 上游）；发行包包含重建后的
  `magicroot` / `libmagicroot.so`，需保留 MIT 声明与上游地址
- 其它上游仓库：先确认 LICENSE；没有许可证的代码不要默认再分发

## 美术素材

公开源码使用中性占位图（`avatar_*.xml`、`ic_launcher_foreground.xml`）。
原 App 的启动图标和作者头像未包含在此仓库；官方发行包如使用这些素材，
需由维护者确认授权。第三方构建请使用自己的图标/头像。

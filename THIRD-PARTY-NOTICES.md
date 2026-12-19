# Third-party notices

App 层源码使用/依赖的第三方项目：

| 项目 | 版本 | 用途 | 许可证 |
|---|---|---|---|
| AndroidX Activity / Compose / Foundation | 1.13.0 / 1.12.1 | UI | Apache-2.0 |
| Kotlin / kotlinx-coroutines | 2.4.20 / 1.10.2 | 语言与协程 | Apache-2.0 |
| top.yukonga.miuix.kmp (Miuix) | 0.9.4 | UI 组件 | Apache-2.0 |
| dev.rikka.shizuku:api/provider | 13.1.5 | Shizuku 集成 | Apache-2.0 |
| net.i2p.crypto:eddsa | 0.3.0 | Ed25519 验签兜底 | CC0 1.0 |
| Android Gradle Plugin / Gradle | 9.1.0 / 9.9.2 | 构建 | Apache-2.0 |

运行时许可证文本随 APK 放在 `app/src/main/assets/licenses/`。

## 上游版权

- AndroidX / Compose：Copyright The Android Open Source Project（Apache-2.0）
- Kotlin / kotlinx-coroutines：Copyright JetBrains s.r.o. and contributors（Apache-2.0）
- top.yukonga.miuix.kmp (Miuix)：Copyright compose-miuix-ui contributors（Apache-2.0）
- dev.rikka.shizuku:api/provider：Copyright RikkaApps（Apache-2.0）
- net.i2p.crypto:eddsa：CC0-1.0，无署名要求
- Android Gradle Plugin / Gradle：构建工具，不随 APK 分发

## 依赖范围

上表是直接依赖；AndroidX / Compose / Kotlin 的传递依赖同样为 Apache-2.0。
完整依赖树可用 `gradle :app:dependencies` 查看；运行 APK 的许可证文本以
`app/src/main/assets/licenses/` 为准。

## 未包含的敏感资产

本仓库不包含 exploit 引擎、payload、`ko_patch`、后置脚本、`kernelsu.ko`
或 `ksud`。如果后续把相关资产加入发行包，需要同时满足上游许可证：

- KernelSU / SukiSU Nova：GPL-3.0（提供对应源码和构建脚本）
- CVE-2026-143204：GPL-2.0（AwesomeHyper 上游）；发行包包含适配后的
  `exp99491` / `cve143204_helper`，需保留 GPL-2.0 许可证、上游地址与修改说明
- CVE-2026-99233 上游：MPL-2.0（保留许可证和修改说明）
- CVE-2026-98260：MIT（woshigenm 上游）；发行包包含重建后的
  `magicroot` / `libmagicroot.so`，需保留 MIT 声明与上游地址
- 其它上游仓库：先确认 LICENSE；没有许可证的代码不要默认再分发

## 美术素材

当前公开仓库中，`avatar_*.xml` 使用中性占位图；`main` 分支保留 KLDA 文字图标
（`ic_launcher_foreground.png`），`open-source-app-layer` 分支使用矢量占位图。
原 App 的白发少女头像/图标未包含在此仓库；官方发行包如使用这些素材，
需由维护者确认授权。第三方构建请使用自己的图标/头像。

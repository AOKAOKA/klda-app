# KLDA App（开源 App 层）

KLDA 是一个面向**自有设备/授权测试**的 Android 提权工具。本仓库只包含
**App 层源码**：Compose UI、设备/内核检测、Shizuku 调用、服务器匹配与
资产下载流程。

> 这不是完整可提权的发行包。exploit 引擎、payload、`ko_patch`、后置脚本
> 和内核模块（`kernelsu.ko`/`ksud` 等）属于私有敏感层，不在此仓库中。
> 详见 `app/src/main/assets/README.md`。

## 构建

要求：

- JDK 21
- Android SDK 37（compileSdk 37）
- Gradle 9.9.2（或兼容版本）
- 目标 ABI：arm64-v8a

```sh
gradle :app:assembleDebug \
  -PkldaServerBaseUrl=https://your-server.example \
  -PkldaOfficialSha256=<你的签名证书 SHA-256>
```

- `kldaServerBaseUrl`：服务器根地址，默认是官方 `https://klda.aokaoka.top`。
- `kldaOfficialSha256`：允许执行的 APK 签名证书 SHA-256。默认是官方证书；
  自行构建时传自己的证书哈希。传空字符串会关闭签名校验（不建议）。
- 本机 Android SDK 的 aapt2 不可用时，可在 `~/.gradle/gradle.properties`
  设置 `android.aapt2FromMavenOverride=/path/to/aapt2`，不要提交到仓库。

仓库不包含签名密钥。`assembleRelease` 产物默认未签名；官方发行包在私有
环境用 `keystore.properties` 或 CI secret 签名。自行签名的包不能覆盖安装
官方包。

## 服务器协议

App 通过 `/v1/match` 获取内核路线，并用 Ed25519 校验服务器下发的
manifest。`ServerClient.kt` 里的 `SERVER_KEY_ID` / `SERVER_PUBLIC_KEY_B64`
是官方服务器的公钥；自建服务器需要替换成你自己的公钥，或使用兼容的服务端。

匹配失败的原因会在 UI 和日志里分类显示：服务维护（每日 00:00–08:00
北京时间）、APK 哈希未授权、版本过旧、内核指纹不匹配、内核未适配、
限流、绑定失效、502/超时/连接失败等。

## 安全与使用边界

- 仅用于你拥有或明确获授权的设备。
- 不提供未授权访问、绕过他人设备安全的能力或支持。
- 不写分区、不改 boot；具体路线以对应发行包/服务器说明为准。
- 本项目与荣耀、KernelSU、SukiSU 等厂商/项目无官方关联。
- 不提供任何担保；使用风险自负。

## 当前对应版本

- KLDA `1.1.65`（versionCode `10165`）
- APK sha256 `96fd950d01ecdf1f7be18098b8697fcb89d93e297955cd57be2d332e24f32693`
- 1.1.65：官方 KernelSU 管理器版本兼容——按已安装管理器 versionCode 选择资产，
  3.3.1 管理器（<32767）使用 3.3.1 兼容 KO/syms，3.3.2 管理器（>=32767）使用现有
  KO/syms，覆盖 543 条通用官方路线；其余同 1.1.64。
- KLDA `1.1.64`（versionCode `10164`）
- APK sha256 `bceef859b5c3943d6db5f9871452c5d4a5b1962240587b33125776ed6d5e1380`
- 1.1.64：新增 CVE-2026-143204（TCP OOO-queue UAF / Use-After-Rebirth）实验路线
  入口与 6.1/6.6/6.12/6.18 适配（94 颗内核）；设置中「跟随系统主题」默认开启；
  关于页补充 GPL-2.0 声明；跑后恢复 Enforcing 覆盖新路线。
- KLDA `1.1.63`（versionCode `10163`）
- APK sha256 `776e883bf8f7cc50467a5104d8a10de874555aaf4a09be5d8889948dc6444b09`
- 1.1.63：自动选路改为状态优先（已验证可用 > 适配完成 > 测试中，同档 99491 优先）；
  提权失败提示可切换其他路线；修复 99490 跑后恢复 Enforcing 找不到临时 ksud；
  Shizuku 断开/异常时给出明确提示；上传日志 `[credleak] cand` 采样与 `selinux_hide` 完整路径回退。
- KLDA `1.1.62`（versionCode `10162`）
- APK sha256 `a5d7eebde24a2e78400a8395eb994f6e979a8726c3a86764ae8db8f1f9d55465`
- 1.1.62：修复 99491 预检 `exit=9` 与 Shizuku 断线时的 `selinux_hide` 兜底
  （su 回退按完整路径查找 ksud）；上传日志对 `[credleak] cand` 行按 50:1 采样；
  服务端同步归一化同 boot 预检与 Shizuku 断线结果；其余同 1.1.61。
- KLDA `1.1.61`（versionCode `10161`）
- APK sha256 `8f4c0a1b75684602991f236a8d003e35d24565be985aff758bf5ed7d97786af8`
- 1.1.61：修复 1.1.60 在 99491 路线跑完后仍保留 `selinux_hide` 的问题：
  关闭流程改为从临时目录定位 ksud 并回读状态；其余同 1.1.60。
- KLDA `1.1.60`（versionCode `10160`）
- APK sha256 `18a573e4fdd09404cc15156596a02a3d81475869e330daef5a1383137949bec8`
- 1.1.60：移除 App 内「隐藏 SELinux 状态」开关、偏好与设置项；路线脚本
  参数固定为 0，并在提权成功后兜底将 `selinux_hide` 置 0；其余同 1.1.59。
- KLDA `1.1.59`（versionCode `10159`）
- APK sha256 `ef704a09d64fb15c0e57178992515f48a07a40bf24711cfba5abe10427f543fb`
- 1.1.59：绑定码与轮询状态持久化，切后台/被回收后自动恢复并继续绑定；
  防连点、`claim/start` 幂等与弱网连接重置重试；未绑定时清除残留错误，
  取消夜间误报维护；荣耀 GT（g08de）的 99233 在 SukiSU Nova 下直接拦截并
  提示改用官方 KernelSU，自动选路避开当前管理器不支持的路线。
- KLDA `1.1.55`（versionCode `10155`）
- APK sha256 `07864d9bdb1941f3ce6a513a604be5350696288e2ff27df1b54d8f8216338585`
- 1.1.55：运行满 3 分钟自动上传当前日志快照；日志卡片新增“上传当前日志”
  按钮，测试者不必等引擎结束；快照带 `[snapshot]` 标记，不参与路线状态与成功率统计。
- KLDA `1.1.54`（versionCode `10154`）
- APK sha256 `65b27373b91cd82173d16aa7c725fa5b2e21b98d52afba617bef88477dceb77b`
- 1.1.54：运行开始时快照所选提权路线，避免运行中切换路线导致资产与脚本混用
  （例如下载 99491 资产却进入 99233 分支）；root 检查优先使用
  `/system/bin/sh`，规避模块加载后 Shizuku 的 `sh` ENOSYS。
- KLDA `1.1.53`（versionCode `10153`）
- APK sha256 `861c3ec2f69cae4550dbfbbf0f7dc1e0c116946cc3e7b9ffe5b68b20ced2ec0e`
- 1.1.53：修复 99491 在某些设备上因 `/data/local/tmp` 残留旧 root 文件
  导致启动清理失败、引擎未启动的问题；改用独立临时目录，并通过
  `CVE99491_KO` / `CVE99491_KSUD` 指向该目录内的 `ksu.ko` / `ksud`。
- KLDA `1.1.52`（versionCode `10152`）
- APK sha256 `bd11f2f3e95af47d1ef6503a5b084784c441758286677b310d12d2f043060f1b`
- 1.1.52：外置套件路线启动前检查 kit 声明的管理器是否已安装，
  未安装直接提示需要安装哪个管理器，不再启动引擎后给「重启手机」的误导提示。
- KLDA `1.1.51`（versionCode `10151`）
- APK sha256 `0d75e3af2a6caaa4d98add8af4d7786404b793798c366abbc41d02cffe46a2b7`
- 1.1.51：修复升级后首次启动时设备密钥并发登记的竞态（`ensureDeviceKey`
  单飞、Keystore 生成同步），避免偶发一次「设备签名校验失败」；其余同 1.1.50。
- 1.1.50：启用 R8 混淆与资源压缩（APK 约 6.9 MB）；新增 Android Keystore
  ECDSA 设备请求签名、nonce 防重放、APK 签名证书摘要上送与服务端校验。
  1.1.48 及更早版本停止服务。
- 1.1.48：GT g08de + SukiSU Nova 时路线列表把 99491 标为不可用并禁止选择，
  自动选择跳过该组合；其余同 1.1.47。

## 许可证

App 层源码采用 Apache License 2.0，见 `LICENSE`。
版权与第三方归属见 `NOTICE` 和 `THIRD-PARTY-NOTICES.md`。
运行时许可证文本随 APK 放在 `app/src/main/assets/licenses/`。

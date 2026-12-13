# KLDA App（公开 App 层）

KLDA 是一个面向**自有设备/授权测试**的 Android 临时 root 项目。本仓库只公开
**App 层**：Compose UI、设备/内核检测、Shizuku 调用、管理器选择、日志与清理。

> 公开 App 层**不连接服务器**，也不包含 exploit 引擎、payload、`ko_patch`、
> KernelSU/SukiSU 的 KO 或 `ksud`、设备 profile、邀请码/绑定逻辑和资产下载。
> 它不能直接提权；需要自建者自行接入匹配和引擎，并承担授权责任。
> 详见 `app/src/main/assets/README.md`。

## 构建

要求：

- JDK 21
- Android SDK 37（compileSdk 37）
- Gradle 9.9.2（或兼容版本）
- 目标 ABI：arm64-v8a

```sh
gradle :app:assembleDebug
```

- 本仓库没有服务器地址、签名证书哈希或 API key 的默认值。
- 仓库不包含签名密钥。`assembleRelease` 产物默认未签名；需要分发时请使用
  你自己的签名配置，不要把 keystore 提交到仓库。
- 本机 Android SDK 的 aapt2 不可用时，可在 `~/.gradle/gradle.properties`
  设置 `android.aapt2FromMavenOverride=/path/to/aapt2`，不要提交到仓库。

## 公开范围

保留：

- Compose UI、主题与关于页；
- 设备/内核信息读取；
- Shizuku 权限请求与 `su` 状态检查；
- KernelSU 官方 / SukiSU Nova 管理器检测、选择与打开；
- `/data/local/tmp` 清理、日志显示与本地日志文件。

不在本仓库：

- `ServerClient`、`SignatureCheck`、服务器匹配与 manifest 验签；
- 邀请码兑换、设备绑定/解绑、token 持久化；
- exploit 引擎、payload、`ko_patch`、KO、`ksud`、设备 profile；
- 资产下载、运行日志上传、默认服务器和 QQ 群入口。

版本标识为 `1.1.58-open`（versionCode `10158`），**不对应官方 APK**，也不使用
官方服务器的签名或鉴权配置。代码保持无服务器匹配、无邀请码、无 exploit 引擎的
裁剪范围；1.1.18–1.1.58 的上述私有功能不会同步进本分支。

## 安全与使用边界

- 仅用于你拥有或明确获授权的设备。
- 本 App 层本身不执行提权、不写 boot 或分区。
- 如果你自行接入引擎或服务器，请自行确认上游许可证、设备授权和当地法律。
- 本项目与荣耀、KernelSU、SukiSU 等厂商/项目无官方关联。
- 不提供任何担保；使用风险自负。

## 许可证

App 层源码采用 Apache License 2.0，见 `LICENSE`。
版权与第三方归属见 `NOTICE` 和 `THIRD-PARTY-NOTICES.md`。
运行时许可证文本随 APK 放在 `app/src/main/assets/licenses/`。

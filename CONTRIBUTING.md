# Contributing

欢迎对 App 层（Compose UI、设备/内核检测、Shizuku 调用、服务器客户端、
匹配错误提示）提交 PR。

## 不要提交

- exploit 引擎、payload、`ko_patch`、后置脚本、`kernelsu.ko`、`ksud`
- 厂商固件/boot.img、私有签名密钥、token、`.env`、服务器数据
- 真实设备日志、序列号、QQ/群号、截图中的个人信息
- 任何你没有授权的第三方代码或素材

## 开发

```sh
gradle :app:assembleDebug \
  -PkldaServerBaseUrl=https://your-server.example \
  -PkldaOfficialSha256=<你的签名证书 SHA-256>
```

- 不要修改 `SignatureCheck` 的默认官方哈希来“绕过”官方校验；自构建请用
  Gradle 属性覆盖。
- 匹配失败文案请在 `MainActivity.matchErrorText()` 里增加可读原因，并保留
  原始错误用于日志排查。
- 安全漏洞请走私密渠道，见 `SECURITY.md`。

提交即表示你同意以 Apache-2.0 许可证贡献这些代码。

# Contributing

欢迎对 App 层（Compose UI、设备/内核检测、Shizuku 调用、管理器选择、
日志与清理）提交 PR。

## 不要提交

- exploit 引擎、payload、`ko_patch`、后置脚本、`kernelsu.ko`、`ksud`
- 厂商固件/boot.img、私有签名密钥、token、`.env`、服务器数据
- 服务器客户端、匹配/manifest 验签、邀请码/绑定逻辑
- 真实设备日志、序列号、QQ/群号、截图中的个人信息
- 任何你没有授权的第三方代码或素材

## 开发

```sh
gradle :app:assembleDebug
```

- 本仓库没有服务器地址、签名证书哈希或 API key 的默认值；不要重新引入官方
  服务器地址、证书哈希、邀请码或 token。
- 本仓库不接收服务器匹配、资产下载或提权执行代码；自建实现请放在独立
  fork 或独立模块，并自行承担授权与许可证责任。
- 安全漏洞请走私密渠道，见 `SECURITY.md`。

提交即表示你同意以 Apache-2.0 许可证贡献这些代码。

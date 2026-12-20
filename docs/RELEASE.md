# 发布

**没有明确指令不发布。** 不传、不打 tag、不发 release。

## 发布前要有的东西

全都在 `dist/` 里：

- [ ] `nknopen.exe`（Windows x64 公开版 CLI）与 `nknopen-gui.exe`（Windows x64 原生 Win32 GUI，零外部 DLL）
- [ ] `nknopen-macos`（macOS Apple Silicon `arm64` 公开版 CLI）与 `nknopen-macos.app/`（macOS `arm64` 原生 Swift+AppKit 桌面包）
- [ ] 全部 10 款 EXPEED 7 AArch64 EL3 SAPP 引导载荷：7 款机型 `nknboot-{z8,z9,z6iii,zf,z5ii,z50ii,zr}-SAPPLED.BIN` + 3 款通用只读模板 `nknboot-generic-{cfb,cfb-lo,sd}-SAPPLED.BIN`
- [ ] `nknmod` 运行时二进制（`NKNMOD.BIN`、`ml_stub.bin`、`NKNEXT/*.NKX`、`NKNMDL/`）由 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod) 独立发布（暂不开源其源码，零 `firmware/nknmod/` 源码进入 `NijiN.nknopen` 或 `nknopen-src.zip`）
- [ ] `nknopen-android.apk`（原生安卓 GUI APK）与 `nknopen-android-arm64`（Termux ARM64 公开版 CLI）
- [ ] `locales/`（`en.json`、`zh-CN.json` 共享多语言包）
- [ ] `nknopen-src.zip`（随件归档主机工具源码、GUI、`firmware/nknboot/` SAPP 源码、多语言包与 Apache-2.0 LICENSE / NOTICE；零 `firmware/nknmod/` 源码）
- [ ] `SHA256SUMS.txt`
- [ ] `MANIFEST.md`（发布边界写清楚）
- [ ] 自检 81/81 通过（含 LENSFF/MLZ 与 NikonF 零密钥回归），Go 单元测试全通过，原生英文默认与 `--lang zh-CN` / 外部 `locales/*.json` 切换通过
- [ ] `nknopen-macos.app` 纯 `arm64` 仅系统框架验证 + `--self-check` 通过
- [ ] `nknopen-gui.exe` PE 系统 DLL 导入验证 + C11 单测通过
- [ ] `nknopen-android.apk` 验签 + 17/17 JVM 单测通过；WebUSB 11/11 单测通过
- [ ] `firmware/nknboot/verify_qemu.py`（全机型 `verify-sapp` + QEMU 场景 1–4 实时联调）与 `scripts/verify_sapp_safety_gates.py` 通过
- [ ] 公开交付物零泄漏检查 + `python3 scripts/redline_scan.py` + `python3 scripts/test_sha256sums.py` 通过

## 不能发布的东西

- `nknopen-full.exe` / `nknopen-macos-full` / `nknopen-macos-full.app/` / `nknopen-android-arm64-full`（本地私有构建）：不进公开包、不进下载页、不进镜像。
- `firmware/nknmod/` 源码与内部 RE / 训练脚本：`nknmod` 暂不开源，不进入 `NijiN.nknopen` 或 `nknopen-src.zip`（仅于 `A2Sumie/NijiN.nknmod` 发布预编译二进制）。
- 任何设备读出来的数据（备份、日志、校准文件）。

## 发布时说什么

- 独立项目，非 Nikon 官方。
- 写操作有风险，自己衡量；EXPEED 7 真机硅片须按 M1→M2→M3 分阶段验证。
- 云功能默认关；程序原生英文默认，支持外部 `locales/*.json` 多语言切换。

## 出问题怎么退

删掉发布件、撤 tag、保留 `dist/` 里的构建记录和校验和即可追溯。

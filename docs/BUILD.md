# 构建

Go 1.21+，零第三方 Go 依赖；所有桌面 GUI 仅链接操作系统自带库（macOS 仅 Apple Silicon `arm64`，Windows 零外部运行库 DLL）。

## 各平台构建命令

### 1. 全部 10 款 EXPEED 7 AArch64 EL3 SAPP 救砖载荷（开源：`firmware/nknboot/`）

需要 `aarch64-linux-gnu-gcc` 与 `aarch64-linux-gnu-objcopy`：

```bash
python3 firmware/nknboot/build.py --all-models --out-dir dist
```

生成 7 款机型载荷 `dist/nknboot-{z8,z9,z6iii,zf,z5ii,z50ii,zr}-SAPPLED.BIN` 与 3 款通用只读模板 `dist/nknboot-generic-{cfb,cfb-lo,sd}-SAPPLED.BIN`（其中 `zr` 与 `generic-cfb-lo` 使用 `nknboot_zr.ld` 链接于 `0x800201600`，全部 4096B 对齐，源树 `firmware/nknboot/` 保持零二进制）。

> **说明**：Z 8 v3.12 机身端运行时扩展（`NKNMOD.BIN`、`ml_stub.bin`、`NKNEXT/*.NKX`、`NKNMDL/`）暂不开源，不随 `NijiN.nknopen` 源码树或 `nknopen-src.zip` 分发，请从 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod) 获取预编译二进制 Release。

### 2. macOS Apple Silicon（`arm64` 专用）CLI 与桌面 `.app`

仅在 macOS 上构建，严格输出纯 `arm64`（不含 `x86_64` 或 Universal）：

```bash
bash scripts/build_macos.sh                  # 生成 dist/nknopen-macos（IOKit 零扫描 USB-PTP）
bash scripts/build_macos_app.sh              # 生成 dist/nknopen-macos.app（Swift + AppKit，内置 CLI、SAPPLED 与 locales/*.json）
```

如需同步构建本地私有 `-tags full` 版本：`bash scripts/build_macos_app.sh --both`。

### 3. Windows x64 CLI 与原生 Win32 GUI

Windows 本机（PowerShell）：

```powershell
powershell -File scripts\build.ps1
powershell -File scripts\build_windows_gui.ps1
```

macOS / Linux 交叉构建（MinGW-w64 `x86_64-w64-mingw32-gcc`）：

```bash
bash scripts/build.sh                        # 交叉编译 dist/nknopen.exe、打包源码、写 MANIFEST 与校验和
bash scripts/build_windows_gui.sh            # 交叉编译 dist/nknopen-gui.exe + 跑 clang C11 单测 + 验 PE 系统 DLL 导入 + 同步 dist/locales/
```

远程构建（工作区 Windows 机）：`python3 scripts/wre_build.py`。

### 4. Android APK、Termux ARM64 CLI 与 WebUSB PWA

```bash
bash scripts/build_apk.sh                    # 跑 17 组 JVM 协议与控制单测并编译/签名/校验 dist/nknopen-android.apk
bash scripts/build_android.sh                # 静态交叉编译 dist/nknopen-android-arm64 (linux/arm64, CGO_ENABLED=0)
node mobile/webusb/test_nkns.mjs             # 跑 WebUSB 11 项协议与校验回归
```

## 交付目录 `dist/`

| 文件 | 说明 |
|---|---|
| `nknopen.exe` | Windows x64 公开版 CLI（原生英文 + `locales/*.json`），可发布 |
| `nknopen-gui.exe` | Windows x64 原生 Win32 桌面 GUI（零外部 DLL），可发布 |
| `nknopen-full.exe` | 本地私有构建（Windows `-tags full`），**不发布** |
| `nknopen-macos` | macOS Apple Silicon（`arm64`）公开版 CLI（IOKit 零扫描 USB-PTP + SAPP），可发布 |
| `nknopen-macos.app/` | macOS Apple Silicon（`arm64`）原生 Swift + AppKit 桌面包，可发布 |
| `nknopen-macos-full` | 本地私有构建（macOS `arm64` `-tags full`），**不发布** |
| `nknopen-macos-full.app/` | 本地私有桌面包（macOS `arm64` `-tags full`），**不发布** |
| `nknboot-{z8,z9,z6iii,zf,z5ii,z50ii,zr}-SAPPLED.BIN` | 7 款 EXPEED 7 AArch64 EL3 SAPP 救砖引导载荷（QEMU `qual_level=1` 通过），可发布 |
| `nknboot-generic-{cfb,cfb-lo,sd}-SAPPLED.BIN` | 3 款实验性通用只读 SAPP 模板（永久禁用 NOR 写），可发布 |
| `nknmod/*`（外部预编译） | Z 8 v3.12 机身端运行时二进制（`NKNMOD.BIN`、`ml_stub.bin`、`NKNEXT/*.NKX`、`NKNMDL/`），由 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod) 独立以二进制 Release 分发（本仓库暂不开源其源码） |
| `nknopen-android.apk` | 原生安卓 GUI APK（免 Root USB-C OTG，原生英文 + `locales/*.json`），可发布 |
| `nknopen-android-arm64` | Android Termux ARM64 公开版 CLI，可发布 |
| `nknopen-android-arm64-full` | Android Termux ARM64 本地私有构建（`-tags full`），**不发布** |
| `locales/` | 共享扁平 JSON 多语言包（`en.json`、`zh-CN.json`），可发布 |
| `nknopen-src.zip` | 开源主机工具 + GUI + `firmware/nknboot/` SAPP 载荷源码 + 多语言包 + 公开文档 + Apache-2.0 LICENSE + NOTICE（不含 `firmware/nknmod/` 源码） |
| `SHA256SUMS.txt` | 校验和 |
| `MANIFEST.md` | 哪些能公开、哪些不能 |

## 固件补丁、远端易失密钥与按模块制卡

主仓库**零内嵌任何 XOR 密钥表、外层 `auth_append` 或原厂固件字节**。`nknopen z8 inspect-bin` / `z8 patch-bin` / `sapp fw-unpack` 按以下严格优先级解析密钥与认证后缀：

1. 显式命令行参数（`--key` / `--auth-append`）
2. 环境变量（`NKNOPEN_FW_KEY_JSON` / `NKNOPEN_Z8_AUTH_APPEND`）
3. 本地用户缓存（`0600` 权限 JSON）
4. 默认远端公开易失仓 `https://raw.githubusercontent.com/A2Sumie/NijiN.nknvolatile/main`（可用 `--volatile-url <URL>` 覆盖，自动校验 `self_check` SHA-256 并原子写入 `0600` 本地缓存；传入 `--offline` 或 `NKNOPEN_OFFLINE=1` 时跳过联网）
5. 本地 BYOK 恢复（直接从用户自备官方 `Z_8_0312.bin` 纯内存自恢复 XOR 表与 `auth_append`）

常用命令（支持 CLI 与各桌面/移动端文档一致口径）：

```bash
# 1. 0312 官方固件体检与离线打入 ml_stub（支持 --volatile-url / --offline）
nknopen z8 inspect-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin
nknopen z8 patch-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0313.bin --version 03.13

# 2. 按模块细粒度启停编辑（NKX2_TAG_MOD_MASK = 0x001C，22 位独立模块，无预设，Core 永久受保护）
nknopen z8 profile modules --list
nknopen z8 profile modules --disable debug-tools,usb-io --out NKNMOD.CFG

# 3. 一键统一 NKNMOD/ 制卡与校验（支持 --disable 与 Route-1 Drop-In 子目录，永久硬锁 IPU Slot 5）
nknopen z8 card stage --card /Volumes/Z8_SD --disable debug-tools,usb-io
nknopen z8 card verify --card /Volumes/Z8_SD
```

## 自检与验证

```bash
dist/nknopen-macos selftest                  # 81 项协议、SAPP 与 LENSFF/MLZ 自检（失败退出码 1）
go vet ./... && go test -count=1 ./...       # 全部 Go 单元测试与回归
dist/nknopen-macos.app/Contents/MacOS/nknopen-gui --self-check
python3 firmware/nknboot/verify_qemu.py      # 7 机型 verify-sapp + QEMU 场景 1–4 实时联调
python3 scripts/redline_scan.py              # 红线扫描（零固件字节、零未标注二进制、Apache-2.0 许可在位）
```

校验和见 `dist/SHA256SUMS.txt`。

## 没相机能测什么

协议、命令构造、加密信封、云解析、纯 Go MBR+FAT32 制卡（稀疏磁盘镜像）、多语言文件加载、桌面 GUI 命令构建器、Android JVM 协议套件、WebUSB 套件以及 QEMU EL3 实时主机联调（Scenario 1–4）：全部可离线实测。
模拟传输 `--transport sim` / `--port sim:Z8` 可完整跑通界面与备份流程。真机枚举与实机读写（`qual_level=2`）需连接相机按 M1→M2→M3 验证。

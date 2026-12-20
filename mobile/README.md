# nknopen 移动端使用指南（Android / iPhone）

本目录提供不依赖 PC 的 Nikon EXPEED 7 SAPP 移动端备份与救砖工具，遵循 Apache-2.0 许可，零外部 CDN 依赖，可完全离线运行。

> 硬件边界提示：当前 `nknboot` 已通过 SC2007 QEMU 仿真验证（`qual_level=1`），但实机物理外设初始化（CFexpress PCIe/NVMe PHY、USB-C DWC3 PHY/VBUS、Octal-DDR NOR VCR0）尚未完成真机 Bring-up（`qual_level=2`）。在测试机完成只读验证前，请勿对主力机身执行写操作。

## 方案总览

| 移动端环境 | 工具入口 | 支持能力 | 是否需要 USB OTG |
|---|---|---|---|
| Android Chrome | `mobile/webusb/index.html` | WebUSB 直连 NOR/NAND 全量备份、EG 校验与写入、离线演示 | 是（演示/卡包无需） |
| Android Termux (ARM64) | `dist/nknopen-android-arm64` | 静态原生 CLI、`termux-usb` 设备访问、脚本化归档 | 是 |
| iPhone / iPad Safari | `mobile/webusb/index.html`（离线卡包页） | 本地校验 EG、计算 SHA-256、导出 `NKNREC.TXT` + `EG_STOCK.BIN` | 否（读卡器即可） |

## 一、Android Chrome WebUSB 零安装方案

Android Chrome 支持 WebUSB，可直接在浏览器内通过 USB CDC-ACM 跑 `NKNS` v1 二进制协议，无需安装 APK 或 root。浏览器规范要求 WebUSB 运行在安全上下文（`https://` 或 `http://localhost`）。

### 启动本地服务或离线 PWA

1. 在电脑或手机 Termux 中启动静态服务：

   ```bash
   cd scratch/nkn-open/mobile/webusb
   python3 -m http.server 8080 --bind 127.0.0.1
   ```

2. 若服务跑在电脑上，通过 USB 调试把端口映射到手机 `localhost`：

   ```bash
   adb reverse tcp:8080 tcp:8080
   ```

3. 在 Android Chrome 打开 `http://localhost:8080/`，可点击菜单「添加到主屏幕」作为离线 PWA 缓存（由 `manifest.webmanifest` 与 `sw.js` 缓存全部本地静态文件）。

### 连接与操作

| 任务 | 页面入口与操作步骤 |
|---|---|
| 无机身验证 | 在「连接」页点击「本地模拟演示 (Mock Z8)」，顶部资质徽标显示 `SIM`，可完整验证全量 NOR/NAND 备份、EG 预校验、`YES` 确认写入与 BootFW/Tail CRC-32 不变量复核。 |
| 连接实机 | 用 USB-C OTG 线连接 SAPP 机身，点击「连接 WebUSB (Android Chrome)」，在系统弹窗授权 `VID 0x1209 / PID 0x0001`（或 CDC 类设备）。 |
| 全量备份 | 在「备份」页点击「一键全量备份」，按 4 KiB（NOR）、2112 B（物理 NAND）与 2048 B（逻辑 `NISI` NAND）流式读取并逐件下载释放内存，最后导出含全部 SHA-256/CRC-32 的 `backup_manifest.json`。 |
| 写入 EG | 在「救砖」页选择已解包 EG 文件，确认离线预校验通过（有效 AArch64 首字、非 `NISI`、非加密官包，可选 2B CRC-16-XMODEM 尾部自动剥离）并输入大写 `YES` 后仅擦写 `0x160000+`，写后强制复核 BootFW 与校准尾区 CRC-32。 |

## 二、Android Termux + `termux-usb` 原生 CLI 方案

如需在 Android 上跑脚本化命令行或长时间归档，可交叉编译静态 ARM64 可执行文件并在 Termux 中运行。

### 1. 在开发机交叉编译

```bash
bash scripts/build_android.sh
```

脚本执行 `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/nknopen-android-arm64 ./cmd/nknopen`，生成零动态库依赖的单一可执行文件。

### 2. 在 Android Termux 中部署与授权 USB

从 F-Droid 安装 Termux 与 Termux:API，再将 `nknopen-android-arm64` 拷入手机下载目录并执行：

```bash
pkg update && pkg install termux-api libusb
mkdir -p "$HOME/bin"
cp /sdcard/Download/nknopen-android-arm64 "$HOME/bin/nknopen"
chmod +x "$HOME/bin/nknopen"

# 离线回归自检
"$HOME/bin/nknopen" selftest
```

插入 USB-C OTG 连接机身后，用 `termux-usb` 列出设备、申请 Android 系统权限并把打开的文件描述符交给进程：

```bash
termux-usb -l
DEV="$(termux-usb -l | tr -d '[]" ')"
termux-usb -r "$DEV"
termux-usb -e "$HOME/bin/nknopen" "$DEV"
```

建议将备份输出目录指向 `/sdcard/Download/nknopen-backup/`（需先执行一次 `termux-setup-storage`），避免 Termux 私有目录清理导致备份丢失。

## 三、iPhone / iPad 无 USB 离线 `NKNREC.TXT` 纯卡救砖方案

iOS/iPadOS 的 WebKit 内核不提供 WebUSB API，无法通过 USB 线直连机身，但可利用 `nknboot` 的纯卡自治恢复机制完成无电脑救砖：

1. 在 iPhone Safari 打开 `mobile/webusb/index.html`（本地静态页或局域网页面均可，纯 JS SHA-256 在非 HTTPS 环境下自动兜底），切换到「离线卡包」页。
2. 选择对应机身型号并选取手机「文件」里的已解包 EG 固件。页面自动检验 AArch64 首字、剔除可选 2B CRC-16 尾部并计算整文件 SHA-256。
3. 依次下载生成的 `NKNREC.TXT` 与净载荷 `EG_STOCK.BIN`（二者 SHA-256 严格一致）。
4. 使用 USB-C/Lightning 读卡器接上 MBR Entry 0 + FAT32 存储卡（512B 扇区且容量不超 2 TB，残留 GPT 头已清零），在 iOS「文件」App 中确认根目录仅有一个 `SAPPLED*.BIN`，再把 `NKNREC.TXT` 与 `EG_STOCK.BIN` 拷入同一根目录。
5. 将卡插入机身对应卡槽，按住下表组合键开机约 2 秒。`nknboot` 会先整文件校验 SHA-256，任一字节不符即零写入中止；通过后仅擦写 `0x160000+` EG 区并复核 BootFW 与校准尾区。

## 四、EXPEED 7 SAPP 按键组合与介质参考

| 机型 | 卡槽 | SAPP 入口组合键（开机按住约 2 秒） | NOR 单元 | 可写 EG 窗口 |
|---|---|---|---:|---|
| Z8 | CFexpress (slot 1/B) | `ISO + AF-ON + Shutter full` | 64 KiB | `0x160000..0x597ffff` |
| Z9 | CFexpress slot 1 | `AF-ON + Vertical AF-ON + Shutter full`（解竖拍锁） | 128 KiB | `0x160000..0x597ffff` |
| Z6III | CFexpress (slot 1) | `ISO + AF-ON + Shutter full` | 128 KiB | `0x160000..0x597ffff` |
| Zf | SD (slot 1) | `i + Delete + OK` | 64 KiB | `0x160000..0x597ffff` |
| Z5II | SD slot 2 | `Monitor-mode (M) + AF-ON + Shutter full` | 64 KiB | `0x160000..0x597ffff` |
| Z50II | SD (single) | `Picture Control + AE-AF lock + Shutter full` | 64 KiB | `0x160000..0x597ffff` |
| ZR | CFexpress only | `Fn1 (top) + Front REC + Playback` | 128 KiB | `0x160000..0x63fffff` |

CFexpress 物理兼容性说明：Z8/Z9/Z6III/ZR 在 BootFW 阶段请使用 2 TB 以内的 CFexpress 2.0（PCIe 3.0）存储卡，CFexpress 4.0（PCIe 4.0）卡可能无法完成链路训练。

## 资质等级说明

页面顶部徽标如实反映目标端 `HELLO` 返回的 `qual_level`：

- `SIM (0)`：浏览器内置 `MockNKNSDevice` 虚拟 Z8，用于离线检验 `NKNS` v1 帧封装、CRC-32/SHA-256 校验、下载流与 UI 交互。
- `QEMU (1)`：在 `NijiN.z8-qemu` SC2007 仿真器中验证的 EL3 `nknboot` 固件。
- `HW (2)`：在实体机身上按阶段（LED 指示 -> 只读 NOR 备份 -> 恢复写入）完成 Bring-up 后的固件状态。

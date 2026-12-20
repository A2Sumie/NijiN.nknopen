<p align="center"><img src="assets/lockup/nijin-lockup-transparent.png" alt="NijiN" width="240"></p>

# nknopen

开源相机服务工具。支持 Windows / macOS（Apple Silicon `arm64`）/ Android / WebUSB，接上相机就能用。
程序原生默认英文（`en`），通过共享外部多语言文件（`locales/en.json`、`locales/zh-CN.json` 及自定义 `locales/<lang>.json`）动态切换语言。
独立项目，非 Nikon 官方。Apache-2.0。

## 是什么

一个相机服务工具：读写机身内部数据、复位、校准、EXPEED 7 SAPP 制卡/救砖与全量 NOR+NAND 备份。
全部从零编写的开源实现，零第三方 Go 依赖、零外部运行时 DLL/dylib，Apache-2.0。

## 能干什么

**读 / 备份 = 可承诺**（5 个校准区读出与真机抓包逐字节一致）；**写 = 不承诺**（见下）。

- **读数据**：19 个读区按地址分块读（`0x94ff`，自动维护使能 `0xf001`..`0xf002`）；5 个校准区可全区读出备份落盘
- **Z8 有限 64 位地址读写**：`0x94ff/0xf032`（读）与 `0x94fe/0xf033`（写），单包 `<=1024B` 自动分块，内置 `0x40800918` 五条禁访规则与 EL1 未映射/只读地址保护
- **信息**：WPD `DEVICE` 属性、序列号读取（`0xfec1`）、固件版本（`0xf003` 实测记录号）、温度（`0xf271`）、电池、快门总数读取（`0xf046@8`）、USB 连接速率（`0x1015/0xd10c`）
- **错误日志**：三类错误记录读取（`0x94ff/0xf04c` 60B）与解码
- **校准/写数据**：已闭环校准区写走 `0x94fe` + 各区专属 `0x94fd` SNOR Flush 子码；十件套/三件套归档恢复与 `0xfdb2` 数据块链仍**不承诺**
- **复位**：5 种菜单复位（`0x1016 SetDevicePropValue` `0xd045/0xd20e/0xd15d/0xd015/0xd235`）及 Z8 `0x94fd/0xf031` 14 位掩码复位
- **时间同步**：`0x90c2` 主机控制态切换 + `0x1016/0x5011` 标准 33B UTF-16LE PTP 时间串
- **开发者工具**：内存调试器、原始命令台（opcode 直发）、探针日志
- **macOS 零目录扫描直连 USB-PTP（`--transport usb`，默认）**：直接通过系统 `IOKit` Bulk 管道收发 PTP 容器（不走 `ImageCaptureCore` / `ptpcamerad` 相册全量枚举，跳过数万张照片的分钟级扫描；亦支持 `--transport ptpip` 零扫描网口/Wi-Fi 通道）
- **原生桌面与移动端 GUI（原生英文默认 + 外部 `locales/*.json`）**：
  - **macOS Apple Silicon 桌面应用**（`dist/nknopen-macos.app`，纯 `arm64` Swift + AppKit，仅链接系统框架）：4 标签（PTP / Card Prep / SAPP Backup / EG Rescue）、顶部语言切换、内置 CLI 与全部 7 款 SAPP 引导载荷、实时日志流、危险操作输入 `YES` 弹窗
  - **Windows 原生桌面应用**（`dist/nknopen-gui.exe`，纯 C11 Win32 Unicode，零外部运行库 DLL）：与 macOS 一致的 5 标签工作流（含 `NKNMOD.BIN` 备卡部署）、顶部语言切换、异步 UTF-8 管道日志流与输入 `YES` 确认弹窗
  - **Android 免 Root APK**（`dist/nknopen-android.apk`）与 **WebUSB PWA**（`mobile/webusb/`）：USB-C OTG 连接、全量备份、EG 救砖、脱机卡包生成与实时语言切换
- **EXPEED 7 SAPP 备卡 / 一键制卡 / 救砖 / 全量 NOR+NAND 备份**：
  - 可移动存储卡枚举（`sapp disks`，macOS/Windows/Linux 纯标准库实现）、备卡体检（`card-inspect`）、无损 GPT→MBR 转换（`card-mbr`）、纯 Go 一键清空 GPT 并格式化可引导 MBR+FAT32（`card-format`）、`SAPPLED*.BIN` 部署与旧文件归档（`PARK*.BIN`）、`NKNREC.TXT` + `EG_STOCK.BIN` 脱机无 USB 救砖卡准备
  - 全部 7 款 EXPEED 7 机型 AArch64 EL3 引导载荷（`nknboot-{z8,z9,z6iii,zf,z5ii,z50ii,zr}-SAPPLED.BIN`，含 `ZR` 载入地址 `0x800200000` 与 4096B 对齐）及 3 款实验性通用只读模板（`nknboot-generic-{cfb,cfb-lo,sd}-SAPPLED.BIN`，永久禁用 NOR 写），内置干净实现 Synopsys DWC3 USB-C CDC-ACM 驱动与实时 `NKNS` v1 服务循环
  - **Z 8 机身背屏触屏恢复流程（`1024x682` SC2007 DISP + `I2C0 0x55` 电容触屏）**：开机无需连电脑即可直接点选 5 大流程——`1) 备份+安装 Patch (Z8 3.12)`（先完整备份 NOR+NAND 到 `NKNDUMP/DUMPxxxx/`，备份失败立即中止写闪存）、`2) 卸载 Patch (恢复原厂 8K)`、`3) 仅备份 (NOR+NAND)`、`4) 固件 .BIN 还原 (官方 Z_8_DDDD.bin 白名单 + key.json / EG_STOCK.BIN)`、`5) 高级还原（自选 NOR EG 和/或 NAND ANAND/NISI，坏块安全格式化并强制回读校验；BootFW 与校准尾区永久硬锁，拒绝盲写原始 `NAND_PHY.BIN`）`。所有写闪存确认弹窗强制显示 `"WILL DAMAGE"` 断电损坏警示与 `"Proceed"` 确认键，全界面采用严格 `O`/`-` 选中标记与两步选定-点击防误触（由 `scripts/verify_sapp_safety_gates.py` S1–S5 门禁回归验证）；使用 `nknopen sapp card-prep-touch` 一键制卡
  - **SAPP 供电与卡兼容必要提示**：在组合键 SAPP 模式下，`EX2070` 协处理器停泊于 `PowMg` 等待环（不启动 ADC/电池串口/充电 IC/PD 协商），因此 **SAPP 下无法检测电池电量/电压，也不支持 USB-C PD 充电**；执行刷写前请确保电量 `>=50%` 且全程切勿断电或拔卡。存储卡须为纯 MBR + FAT32/exFAT（`512B/扇区`、`<=2TB`；SAPP 不会在 `>3TB` 的卡上引导；部分自组 CFe-2230 转接卡因 PCIe `ExtCapID > 0x1E` 可能在 BootFW 阶段快闪拒绝引导）
  - **Z 8 v3.12 外置运行时扩展模块配合支持（`NKNMOD` 预编译二进制独立发布于 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod)，本仓库暂不开源 `nknmod` 机身端源码）**：
    - **引导、补丁、无密钥远端读取与按模块细粒度启停**：`nknopen` 提供完整的卡端部署、离线补丁、档案与模块掩码编辑工具链；`nknopen z8 patch-bin` / `inspect-bin` / `sapp fw-unpack` 主仓库**零内嵌任何 XOR 密钥表或外层 `auth_append` 字节**，默认按 `命令行参数 > 环境变量 > 本地缓存 > 远端公开易失仓 (https://raw.githubusercontent.com/A2Sumie/NijiN.nknvolatile/main) 自动校验并写入 0600 缓存 > 本地原厂 .bin BYOK 自恢复` 顺序解析（支持 `--volatile-url <URL>` 覆写与 `--offline` 离线模式）；支持通过 `NKX2_TAG_MOD_MASK (0x001C)` 对 22 个独立功能模块逐项启停（无预设，Core/OSD/Disarm/Slot-5 锁永久不可屏蔽：`nknopen z8 profile modules` 与 `nknopen z8 card stage --disable ...`，详见 `docs/Z8_MODULE_MASK_ABI.md`）；运行时二进制（`NKNMOD.BIN`、`ml_stub.bin`、`NKNEXT/*.NKX`、`NKNMDL/`）由 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod) 以预编译二进制形式发布
    - **统一 `NKNMOD/` 制卡与 Route-1 模型子目录校验**：`nknopen z8 card stage` / `z8 card verify` 支持单平铺 `.BIN`/`.ZMD` 及解包 Route-1 Drop-In 子目录（`NKNMOD/NKNMDL/<DIR>/{MANIFEST.BIN,WEIGHTS.BIN[,REMAP.BIN]}`，IEEE CRC-32 与 PCNNP/XM6NeuPro 头校验，永久硬锁 IPU Slot 5 / `0x02F8`，详见 `docs/Z8_CARD_LAYOUT_SPEC.md`）
    - **档案、陀螺仪、外部扩展与模型检验 CLI**：支持校验与编辑 `"NKNC"` 64B + `"NKX2"` TLV 档案（`z8 profile`）、校验 Gyroflow `.GCSV` v1.3 陀螺仪日志（`z8 gyro inspect`）、校验 `NKNEXT` 外部扩展双 CRC-32 容器（`z8 ext verify`）以及强制拦截 IPU Slot 5（`760` / `0x02F8`）的 AF 模型检验（`z8 af-model inspect`）
  - `NKNS` v1 二进制服务通道（支持 macOS/Linux/Windows 原生串口、QEMU `unix://`、内置 `sim` 仿真，以及 Android Termux 无 root `usbfd://<fd>` 纯 Go `usbfs` USB Host）
  - 一键全量备份 NOR（128 MiB）+ 物理 NAND（2048B+64B OOB）+ 逻辑 ANAND（`NISI` 卷），原子落盘并生成含 CRC-32/SHA-256 的 `backup_manifest.json`
  - **零密钥 Nikon 镜头固件 `LENSFF` / `MLZ` 与 F 卡口解包/重封**：`nknopen sapp fw-unpack`（自动识别相机包与 `LENSFF` 镜头包）、`nknopen sapp lens-unpack [--out-dir DIR] [--grid] <lens.bin>` 与 `nknopen sapp lens-pack --header <orig.bin|hex32> -o <out.bin> <plain.img>`；纯代数 O(1) 恢复 Z 口 `MLZ`（`"NikonML "` 二次多项式密钥流，涵盖原厂尼克尔 Z 与副厂转接环/镜头）及 F 口（`"NikonF  "` 512B 循环 XOR），校验外层大端 `CRC-16-XMODEM`、解析多段 MCU 边界并支持 262B 稀疏槽位提取（零硬编码密钥、零固件字节）
- **云功能**：账号、取数、固件、遥测 —— 都做好了，**默认关闭**

### 为什么不承诺写

- 介质是**串行 NOR**：program 只能 1→0、擦除只能整扇区 4/32/64KB → 0xFF，**写坏不可逆**；
- 校准/数据块写链（`0xfdb2`/`0xfeb2`）在 Z8 上**没有 opcode 级 handler**，命令很可能根本发不出去；
- 部分写域未由实测定谳的语义写（如 Shipment / 参考机身标志）默认**拒绝发送未知写**（构造可见、日志可查），直到实测证据把写域钉死。

## 怎么用

程序默认输出英文（`en`），传入 `--lang zh-CN` 或设置 `NKNOPEN_LANG=zh-CN` 即可切换简体中文；也可在可执行文件旁 `locales/` 目录或 `NKNOPEN_LOCALES_DIR` 中放入自定义 `<lang>.json` 覆盖或扩展语言：

```bash
nknopen                              # 启动交互菜单（默认英文；菜单 11 可实时切换语言）
nknopen --lang zh-CN info            # 切换中文查看版本与本地语言包信息
nknopen lang                         # 列出当前可用语言包
nknopen selftest                     # 自检（81 项协议、SAPP 与 LENSFF/MLZ 回归）
nknopen sapp models                  # 查看 7 款 EXPEED 7 机型/卡槽/按键/NOR 危险区
nknopen sapp disks                   # 列出可移动存储卡、挂载点与备卡建议
nknopen sapp card-format <disk>      # 一键清空 GPT 并格式化可引导 MBR+FAT32（需确认 YES）
nknopen sapp card-prep-touch --stub dist/nknmod/ml_stub.bin --mod dist/nknmod/NKNMOD.BIN <mount>  # 一键制备 Z8 背屏触屏恢复卡
nknopen sapp ports                   # 扫描可用的 SAPP USB 串口（macOS /dev/cu.usbmodem*）
nknopen sapp --port sim hello        # 连接内置 NKNS v1 仿真设备
nknopen sapp backup <dir>            # 一键备份 NOR + 物理/逻辑 NAND + 清单
nknopen sapp lens-unpack --out-dir ./out --grid <MLZ.bin>  # 零密钥解密 LENSFF/MLZ 或 NikonF 镜头固件
nknopen sapp lens-pack --header <orig.bin> -o <out.bin> <plain.img>  # 重封 MLZ 并回算外层 CRC-16-XMODEM
nknopen z8 mod inspect <NKNMOD.BIN>  # 校验 Z 8 v3.12 "NKNM" v1 容器头与 IEEE CRC-32
nknopen z8 mod stage --card <mnt> <NKNMOD.BIN>  # 原子部署 NKNMOD.BIN 并回读校验
nknopen z8 patch-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0313.bin --version 03.13  # 零密钥离线给官方 .bin 打入 ml_stub（支持 --verify/--revert）
nknopen z8 bootcfg write --order sd-first --out NKNBOOT.CFG  # 生成/校验 64B NKNBOOT.CFG 引导顺序
nknopen z8 profile inspect <P1.CFG>  # 校验 NKNC 64B + NKX2 TLV 档案（支持 set-lang/rename）
nknopen z8 profile modules --list    # 列出 22 个可独立启停模块（NKX2_TAG_MOD_MASK 0x001C；支持 --disable/--enable）
nknopen z8 card stage --card <mnt> --disable debug-tools,usb-io  # 一键制卡（支持 Route-1 模型子目录与按模块关闭）
nknopen z8 card verify --card <mnt>  # 全卡 CRC-32 + Route-1 Drop-In + IPU Slot 5 硬锁校验
nknopen z8 gyro inspect <DSC_0001.GCSV>  # 校验 Gyroflow .GCSV v1.3 陀螺仪日志
nknopen z8 ext verify <CEVABRST.NKX> # 校验 NKNEXT v1.1 外部扩展（CEVABRST / NPUCSTM）
nknopen z8 af-model inspect <SLOT8_CSTM.BIN>  # 校验 AF 模型并强制拦截 IPU Slot 5 (760)
nknopen help                         # 全部命令
```

Android 手机（Termux，无需 root）可通过 `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` 静态编译二进制配合 `termux-usb` 运行：

```bash
termux-usb -r -e "./nknopen sapp --port usbfd://\$FD backup ./cam_backup" /dev/bus/usb/...
```

危险操作（复位、对时、写内存、分区格式化、刷写）会要求显式输入大写 `YES` 确认，执行前请先核对命令构造。

## 云功能

默认不联网。想开：

```bash
nknopen --cloud        # 或配置里 cloud.enabled=true
```

开了才会发请求。请求格式见 `docs/CLOUD.md`。账号自己填，不存。

## 装与构建

Windows 拿 `dist/nknopen.exe` + `dist/nknopen-gui.exe` + `dist/locales/` 直接跑，不用装运行库；macOS（Apple Silicon `arm64`）直接打开 `dist/nknopen-macos.app` 或运行 `dist/nknopen-macos`。

自己编译（Go 1.21+，零第三方依赖）：

```bash
go build -o nknopen ./cmd/nknopen
```

各平台构建脚本（详见 `docs/BUILD.md`）：

- 全部 10 款 EXPEED 7 SAPP 载荷（7 机型 + 3 通用只读，开源位于 `firmware/nknboot/`）：`python3 firmware/nknboot/build.py --all-models --out-dir dist`
- SAPP 安全与红线门禁：`python3 scripts/verify_sapp_safety_gates.py && python3 scripts/redline_scan.py`
- macOS Apple Silicon（`arm64`）CLI：`bash scripts/build_macos.sh`
- macOS Apple Silicon（`arm64`）原生桌面 `.app`：`bash scripts/build_macos_app.sh`
- Windows 原生 Win32 GUI（跨平台 MinGW / 本机 PowerShell）：`bash scripts/build_windows_gui.sh` / `scripts\build_windows_gui.ps1`
- Windows CLI：`scripts\build.ps1`（本机）或 `bash scripts/build.sh`（交叉比对）
- Android APK 与 Termux ARM64 CLI：`bash scripts/build_apk.sh` / `bash scripts/build_android.sh`

> **关于 `nknmod` 机身运行时二进制**：`NKNMOD.BIN`、`ml_stub.bin`、`NKNEXT/*.NKX`、`NKNMDL/` 暂不开源，由独立仓库 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod) 以预编译二进制 Release 形式分发；本仓库（`NijiN.nknopen`）仅包含开源主机工具、跨平台 GUI、Android APK、WebUSB 与 `firmware/nknboot/` SAPP 引导载荷源码。

macOS 下如系统 `ptpcamerad` 已占用 USB 接口，退出「照片/预览」并执行 `pkill -9 ptpcamerad` 即可立即直连，零相册目录扫描；对存储卡做 `card-mbr` / `card-format` 前需先 `diskutil unmountDisk /dev/diskN` 再指向 `/dev/rdiskN`。

`dist/` 里是成品与源码包；`dist/MANIFEST.md` 逐项标明了哪些能公开、哪些不能。

## 注意什么

- **SAPP 与 NKNMOD 实机定级边界（诚实披露）**：`sim`（`qual_level=0`）与 `NijiN.z8-qemu` / Unicorn（`qual_level=1`）下的全部 10 款 SAPP 头检验与 S1–S5 安全门禁、`NKNS` v1 协议、DWC3 故障安全探测、NOR 危险区阻断、ANAND 逻辑读、脱机 `NKNREC.TXT`、实时主机到 QEMU 联调备份（Scenario 1–4），以及 Z 8 v3.12 `NKNMOD` Wave-3B（`ml_stub` SD-First / `NKNBOOT.CFG`、`CEVABRST.NKX` 8 模式、`NPUCSTM.NKX` + `SLOT8_CSTM.BIN`、被动 `.GCSV`、`mod_native_ui`、ASan/UBSan 单元与 `84/84` 字节级回滚）均已完成自动化回归验证；真机硅片（`qual_level=2`）实机验证清单见 `docs/REAL_HARDWARE_CHECKLIST.md`（其他 6 款 EXPEED 7 机型须按 `M1 点灯 → M2 只读全量备份 → M3 恢复写入` 分阶段验证，注意 `Z9/Z6III/ZR` 的 128 KiB NOR 擦除单元与 `Z9` 的 `usb1`）。
- **写操作可能弄坏相机**：数据丢失、设置清空、变砖都可能。只在自己能承担的设备上用。
- 逆向期间有一台测试机开机循环送修了。
- 本工具不含任何 Nikon 固件（所有 SAPP/EG/LI 均由用户自备）。
- 认识是不完整的，个别参数按文档标注的置信度对待。

## 许可

Apache-2.0（LICENSE）。权利与免责声明见 NOTICE.md。

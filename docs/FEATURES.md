# 功能

> **承诺边界（先看）**
>
> - **读 / 备份 = 可承诺（A 级）**：5 个校准区全区读出与抓包逐字节一致（两遍 SHA 相同），可存档、可比对、可作回归基线。
> - **写 = 不承诺**：写命令链（`0xfdb2`/`0xfeb2`）在 Z8 上**无 opcode 级 handler**（很可能发不出去）；
>   介质是串行 NOR（program 只能 1→0、擦除只能整扇区 4/32/64KB → 0xFF），**写坏不可逆**。
> - **写域未定谳项已 fail-safe 拒发**：Shipment 写 / 参考机身标志等命令构造可见、日志可查，但**拒绝发送未知写**；解除需实测证据定位写域。
> - 危险操作确认机制照旧（拒发发生在确认之前）。

## 多语言与桌面 / 移动端界面

- **原生英文默认 + 外部多语言文件**：全部程序（Go CLI/TUI、macOS AppKit GUI、Windows Win32 GUI、Android APK、WebUSB PWA）默认以英文（`en`）启动，共用扁平 UTF-8 JSON 语言包 `locales/en.json` 与 `locales/zh-CN.json`。
- **热切换与外部扩展**：CLI 支持 `--lang <code>` / `NKNOPEN_LANG` / `nknopen lang` 与 `NKNOPEN_LOCALES_DIR`；各端界面顶部提供语言下拉框，并在可执行文件/应用包旁的 `locales/` 目录放入任意 `<lang>.json` 即可自动识别并覆盖翻译。
- **macOS 原生桌面应用（`dist/nknopen-macos.app`）**：Apple Silicon `arm64` 专用 Swift + AppKit，零第三方库，4 标签工作台（PTP / Card Prep / SAPP Backup / EG Rescue）+ 共享实时日志流 + 危险操作 `YES` 弹窗。
- **Windows 原生桌面应用（`dist/nknopen-gui.exe`）**：纯 C11 Win32 Unicode，仅链接系统 DLL（零外部运行库），4 标签工作台 + 异步 UTF-8 管道日志流 + 危险操作 `YES` 弹窗。
- **Android APK（`dist/nknopen-android.apk`）与 WebUSB PWA（`mobile/webusb/`）**：免 Root USB-C OTG 连接、全量 NOR/NAND 备份、EG 刷写、脱机卡包生成与模拟 Z8。

## 设备

| 功能 | 说明 | 危险 |
|---|---|---|
| 读序列号 | 只读序列号查询（`0xfec1`） | — |
| 参考机身标志 | 参考机状态位 | **拒发**（写域未定谳） |
| 错误日志 | 三类记录读取（`0x94ff/0xf04c` 60B）与解码 | — |
| 设备信息 | WPD `DEVICE` 属性、序列号、固件版本（`0xf003`）、温度、电池、快门总数（`0xf046@8`）、USB 速率（`0x1015/0xd10c`） | — |
| 时间同步 | `0x90c2` 主机控制态 + `0x1016/0x5011` 33B UTF-16LE PTP String | 是 |
| Factory Reset | 整机复位（区分机型掩码，默认拦截盲发） | **拦截** |
| Refurbish | 多步组合流程（拦截伪 `0xd10c` 单指令） | **拦截** |
| Reboot | 协议无独立 PTP 重启指令（拦截伪 `0xd10c`） | **拦截** |
| 菜单复位 | 拍摄菜单(`0xd045`)/自定义(`0xd20e`)/白平衡(`0xd15d`)/视频拍摄(`0xd015`)/视频白平衡(`0xd235`) 经 `0x1016` | 是 |
| Z8 NVRAM 复位 | `0x94fd [0xf031, mask14b, 0, 0, 0]` 选择性 NVRAM 掩码复位 | 是 |

## 数据

| 功能 | 说明 | 危险 |
|---|---|---|
| 维护使能 | `0x94fd [0xf001,0,0,0,0]` 进入 / `[0xf002,0,0,0,0]` 退出（自动包裹全部 `0x94xx` 命令，防 `0xa004`） | — |
| 内存区读 | 19 个区，按地址 `0x94ff [area,addr/记录号,len,flags,0]`（`>0x8000` 自动分块） | — |
| 读出/备份 | 开区（`0xf001`）→ 逐区 `0x8000` 块读落盘 → 关区（`0xf002`），5 区镜像 = `.Z8_AdjData` | — |
| 内存区写 | 已闭环写子码走 `0x94fe`（`ICU_SZ_INFO` 自动 `flags=3`），写后按区发送专属 `0x94fd` Flush 子码 | 是 |
| Z8 有限地址读 | `0x94ff [0xf032, lo32, hi32, len(1..0x400), 0]`，支持 64 位 VA 自动分块读 | — |
| Z8 有限地址写 | `0x94fe [0xf033, lo32, hi32, len(1..0x400), 0]`，内置 `0x40800918` 五条禁访规则与只读/未映射保护 | 是 |
| 备份恢复 | 数字校准十件套、相机校准三件套（单区备份可承诺；整包恢复占位拦截） | 恢复=拦截 |
| 数据块 | 块码 Gq/Ac/SS/QQ/US/GA + 任意载荷（`0xfdb2` 在 Z8 无 opcode 级 handler） | 是（写面不承诺） |

## 标定

AF 微调、快门速度、快门监控、印记值 A/B、电子快门、后帘半速、电子快门监控。
**全部走 `0xfdb2` 块写 ⇒ 与写面同一风险：Z8 上很可能不达，不承诺。**

## 开发者

- 内存调试器（读写、hex 查看、存文件）
- 原始命令台：opcode + 参数 + 数据直接发，36 个 opcode 全列出
- 实测读面：温度记录（0xf271@1）、错误日志（0xf04c 60B）、版本记录（0xf003）、快门总数（0xf046@8）
- Reset Custom Settings
- 探针：命令构造打印、opcode 浏览、etext 探针、日志

## EXPEED 7 SAPP 救砖、备卡与全量 NOR+NAND 备份

> **定级与安全边界（诚实披露）**
>
> - **本地备卡、一键制卡与镜像校验（离线可用）**：纯 Go 标准库实现，零第三方依赖；支持全部 7 款 EXPEED 7 机型（`Z8`、`Z9`、`Z6III`、`Zf`、`Z5II`、`Z50II`、`ZR`，均已构建独立 `nknboot-<model>-SAPPLED.BIN`，其中 `ZR` 链接于 `0x800200000`）。
> - **`NKNS` v1 仿真、QEMU 与安全门禁回归（`qual_level = 0/1`）**：协议帧编解码、DWC3 故障安全探测、BootFW 危险区永拒、校准尾区门控、NOR 擦写与前后 CRC 核对、ANAND 逻辑页读、`NKNREC.TXT` 脱机恢复、实时主机 CLI 到 QEMU EL3 联调（`hello`/`status`/`nor-hash`/`nand-info`/`mem-read` 异常捕获/`backup`/`EXIT_SERVER`），以及 SAPP 触屏安全门禁（`scripts/verify_sapp_safety_gates.py` S1–S5：强制 `"WILL DAMAGE"` 断电损坏警示、官方 `Z_8_DDDD.bin` 根目录白名单、`O`/`-` 选中标记、两步选定-点击防误触）均已通过自动化回归验证。
> - **真机硅片定级（`qual_level = 2`）尚待实机分阶段 bring-up**：物理 USB-C DWC3 PHY/VBUS/TCA 复用枚举、CFexpress PCIe/NVMe PHY、Octal-DDR NOR 模式及 128 KiB NOR 擦除单元（`Z9`/`Z6III`/`ZR`）在真实相机上须严格遵循 `M1(点灯) → M2(只读全量备份) → M3(恢复写入)`，请勿跳过只读全量备份直接刷写。

| 功能 | CLI 命令 | 说明 | 危险 |
|---|---|---|---|
| 机型与危险区地图 | `nknopen sapp models` | 7 款 EXPEED 7 机型辨识码、载入地址、卡槽、按键组合与 Boot/EG/Tail 单元表 | — |
| 可移动存储卡列表 | `nknopen sapp disks` | 枚举外接/可移动存储卡设备路径、容量、扇区、挂载点与备卡建议（自动排除系统盘） | — |
| 备卡体检 | `nknopen sapp card-inspect <disk>` | 校验 512B 扇区（拒 4K）、`<=2 TiB` MBR LBA32 上限、MBR/GPT/Hybrid 与 FAT32/exFAT | — |
| 无损 GPT→MBR | `nknopen sapp card-mbr <disk>` | 写可引导 MBR Entry 0（`0x0C`/`0x07`）并清零主备 GPT，零修改分区数据 | 是 |
| 一键 MBR+FAT32 制卡 | `nknopen sapp card-format [--label NKNREC] <disk>` | 清零主备 GPT，写入可引导 MBR Entry 0 与标准 FAT32（含备份 VBR/FSInfo、双 FAT、根目录卷标）并自检 `BootFWReady=true` | 是 |
| 部署引导文件 | `nknopen sapp card-stage <mnt> <bin>` | 写入 `SAPPLED*.BIN`（`<=60` ASCII），冲突文件安全归档为 `PARK*.BIN`（永不删除） | — |
| 脱机救砖卡准备 | `nknopen sapp card-prep-offline <mnt> <model> <eg>` | 校验 EG 后写入 `EG_STOCK.BIN` 与 `NKNREC.TXT`（含 SHA-256，支持零 USB 卡内自恢复） | — |
| SAPP 打包与校验 | `nknopen sapp pack` / `verify-sapp` | 生成/校验 `BootFW` SAPP 头（`0x0000 B +0x1600`、`0x1500` 元数据、4096B 补齐与 `ZR` `0x800200000`） | — |
| 固件镜像检验 | `nknopen sapp verify-eg` / `verify-li` | 校验解包后 `EG`（AArch64 首字 + CRC-16-XMODEM）与 `LI`（`NISI` + 2048B 页对齐），拒收加密外包壳 | — |
| 相机/镜头固件解包与重封 | `nknopen sapp fw-unpack` / `lens-unpack` / `lens-pack` | 自动识别相机 `.bin`（外部 `key.json`）与零密钥 `LENSFF` 镜头包（Z 口 `MLZ` `"NikonML "` 二次多项式 / F 口 `"NikonF  "` 512B XOR），校验外层 `CRC-16-XMODEM`、解析多段 MCU、提取 262B 槽位并支持对称重封 | — |
| 在线握手与探针 | `nknopen sapp hello` / `status` / `nand-info` / `nor-hash` / `mem-read` | 经 `NKNS` v1 查询几何、BootFW CRC、ANAND 状态与带 EL3 异常捕获的内存读 | — |
| 单项读出备份 | `nknopen sapp nor-pull` / `nand-pull-phys` / `nand-pull-logical` / `nand-read-logical` | 原子 `.part`→重命名落盘；`nor-pull` 强制与目标 `NOR_HASH` 双重校验 | — |
| 一键全量备份 | `nknopen sapp backup <out_dir>` | 自动依次导出 `nor_full.bin`、`nand_phys.bin`、`nand_logical.bin` 并生成 `backup_manifest.json`（含字节数/CRC-32/SHA-256） | — |
| EG 刷写 | `nknopen sapp flash-eg <eg>` | 预校验 EG、记录前后 BootFW+Tail CRC、逐单元擦写回读验证，BootFW 单元永不触碰 | 是 |
| 卡内脱机恢复 | `nknopen sapp card-recover` | 触发 `CARD_RUN_RECOVERY`，按 `NKNREC.TXT` 全文件 SHA-256 核对通过后才擦写 EG | 是 |
| 手机端直连（无 root） | `--port usbfd://<fd>` 或 `--usb-fd <fd>` | 纯 Go Linux `usbfs` CDC-ACM Bulk 通道（零 CGO），配合 Android Termux `termux-usb -r -e` 免 root 备份/诊断 | — |

## Nikon Z 8 (`v3.12`) 外置运行时扩展（`NKNMOD` Wave-3B 与 `NKNEXT` v1.1）

全部运行态模块以 `"NKNM"` v1 / `"NKNX"` v1 外部容器加载至验证过的空闲 DRAM，不写机身闪存；按住 `MENU` 开机或拔出存储卡即可 0 ms 退回原厂。

### 核心机内功能（Wave-3B）

| 模块 | 实现与关键规格 | 说明 |
|---|---|---|
| 引导与多副本热切换 | `ml_stub.bin` + `NKNBOOT.CFG`（64 B `"NKNB"`）+ `mod_boot_mgr` | 默认 **SD 优先**（`B:\NKNMOD\NKNMOD.BIN -> A:\NKNMOD\NKNMOD.BIN`），双槽挂载同步消除 NVMe/SDHCI 竞态；支持 `sd-first`/`cfe-first`/`sd-only`/`cfe-only` 与自定义路径，机内扫描多副本（最多 16 份）做全量 IEEE CRC-32 校验后热切换 |
| 官方 `.bin` 离线补丁器与远端易失密钥 | `nknopen z8 inspect-bin` / `z8 patch-bin` | **零内嵌密钥、零固件字节**；支持 `flag > env > local cache > 默认远端公开易失仓 (https://raw.githubusercontent.com/A2Sumie/NijiN.nknvolatile/main，SHA-256 校验 + 0600 缓存) > 本地 BYOK 自恢复`（提供 `--volatile-url` 与 `--offline`）；严格校对 4 个未改内部模块与原厂 EG SHA-256 白名单，支持 `--version` / `--upgrade` / `--revert` / `--check` / `--verify` |
| 按模块细粒度启停（`0x001C`） | `NKX2_TAG_MOD_MASK = 0x001C`（8 B LE，22 位 `0..21`，`docs/Z8_MODULE_MASK_ABI.md`） | 支持逐项关闭任意非核心模块（**无预设**；Core/`DISP+i`/System/Disarm/Rollback/IPU Slot-5 锁永久不可屏蔽）；全开（全 1）自动省略 TLV 保持精确 64 B 旧版兼容；支持 `nknopen z8 profile modules` 与 `nknopen z8 card stage --disable ...` |
| 统一制卡与 Route-1 模型子目录 | `nknopen z8 card stage` / `z8 card verify` | 自动将核心二进制、扩展、Log/LUT、平铺 `.BIN`/`.ZMD` 及解包 Route-1 Drop-In 子目录（`NKNMOD/NKNMDL/<DIR>/{MANIFEST.BIN,WEIGHTS.BIN[,REMAP.BIN]}`，上限 16 目录）原子部署至 `\NKNMOD\` 并回读校验 IEEE CRC-32，**永久硬锁 IPU Slot 5（`5` / `760` / `0x02F8`）** |
| 多语言 OSD 与快捷档案 | `i18n_strings.py`（598 条）+ `"NKNC"` 64 B / `"NKX2"` TLV（`<=2,048 B`） | 8 标签页 OSD 支持 **EN / 日本語 / 简体中文**实时切换，全界面严格使用 `○`/`-` 选中标记（零对勾符号）；快捷配置档案支持 `P1..P6` + 最多 10 份 `\NKNCFG\*.CFG`，完整保留未知 TLV |
| 原生 UI 运行时标签覆盖 | `mod_native_ui`（`GuiSvc 0x4032E130` 27 指令纯内存叶子函数） | 零写闪存、可原子回滚；开启后把被占用的 Creative Picture Control（`C-1..C-16`，默认 `C-13 Sepia` `0x0594`）和视频 `N-Log`（`0x070A`）菜单项实时显示为当前 `.ZLT` LUT / 视频 Log 名称 |
| 17 种视频 Log 与 51 款胶片 LUT | `scripts/gen_zlg_log.py`（2,048 B `.ZLG`）+ `scripts/gen_film_luts.py`（`dist/film-luts/`） | 17 种官方规格 Log（含 `F-Log2 C`、`N-Log Clean`、`Apple Log 2`、`ACEScct` + QuickTime `mdta` 标签与全 Q9 `M2` 矩阵 + 保留原厂 OETF 的 3 级 View Assist）；51 款按厂方数据手册建模的胶片模拟 LUT（`33^3` `.cube` + `1,024 B` `ZLT1` `.ZLT` 及 16 槽精选卡包） |
| 被动零 IBIS Hook 陀螺仪日志 | `mod_gyro`（Gyroflow `.GCSV` v1.3，`X:\NKNGYRO\<STEM>.GCSV`） | **零 IBIS/VR `.text` Hook**；纯只读无锁轮询 3 槽 BodyVR SPI `0xD0` DRAM 环（`0x0A03B915C4`）、8 槽 `CNTPCT/24` 时间戳环与 IIM-42351/42352 加速度计，支持 `Off / Video / Still+PRE / All`、Body Raw / IBIS 补偿光学陀螺仪与精确 IMX609 `frame_readout_time` |
| 回放扩展菜单与连续触控 | `mod_playback_menu` + `mod_pb_classify` + `mod_ui_pb_render` + `mod_touch` | 单张回放自动识别单张/HDR/连拍/像素位移 NEF 序列；支持 `.ZLT` 强度（0–100%）与 EV 补偿（-3.0..+3.0 EV）连续滑杆、`Split Wipe` 对比拉帘及原生 6 步 DCF/LinkageFileService（`0x04180002`）/SnapBridge 保存；`mod_touch` **严格仅响应连续滑杆/拉帘拖拽，禁用按钮点触**（`6 px` 防误触死区、EVF 眼传感自动旁路） |

### `NKNEXT` v1.1 外部大功能扩展与自定义 NPU SDK

运行时扩展（`NKNMOD.BIN`、`ml_stub.bin`、`NKNEXT/*.NKX`、`NKNMDL/`）由独立仓库 [`A2Sumie/NijiN.nknmod`](https://github.com/A2Sumie/NijiN.nknmod) 以预编译二进制形式发布（暂不开源其源码）；本仓库提供开源校验与制卡 CLI（详见 [`docs/Z8_CARD_LAYOUT_SPEC.md`](Z8_CARD_LAYOUT_SPEC.md)）：

| 扩展 / 工具 | 实测体积与版本 | 能力与安全边界 |
|---|---|---|
| 统一计算摄影扩展 `CEVABRST.NKX`（`"CBRS"`） | `29,684 B`（`v1.1.0`，取代独立 `CEVAHDR.NKX`） | 聚合 **8 模式**（`Stack 1x`、`SuperRes 2x`、`HDR Fusion`、`Live ND`、`Live Composite`、`Lighten`、`Darken`、`Crowd Trim`）、渐进式 `DISP1_DIRECT` NV16 实时预览（`1024x682`）、`.ZLT` 调色、原生 DCF / PTP `0x4002` / SnapBridge 入库与动态参数（`Mode` / `LC Thresh` / `Warmup K`） |
| 自定义 NPU 管线 `NPUCSTM.NKX`（`"NPUP"`） | `6,296 B`（`v1.0.0`）+ 洁净演示模型 `SLOT8_CSTM.BIN`（`5,536 B`） | 基于 `NKNEXT` v1.1（368 B Host 表）在实时取景挂载 `IPU Slot 8`（`0x0302` / `1.81 MiB`），零拷贝读取 `384x256x3` 张量、纯整数 FP16 解码与贪心 IoU NMS、无锁 Seqlock 注入 `SubjectSelectService`（`OSD`/`ADD`/`REP`）、支持 7 阶段强制自动清理 |
| NPU 模型工具链与 Slot-5 永锁 | `scripts/npu_model_tool.py` + `nknopen z8 af-model` | 同时支持 IPU `PCNNP v2.1`（反汇编、防挂死静态验证、Slot-8 编译、NumPy FP16 仿真）与 DSP #2 `NP2K` `XM6NeuPro v2.2022`（深度结构/重定位检查、INT16 权重补丁、`.ZMD v1` 打包与 Slot-M0 `0x17` 校验）；**永久硬锁 IPU Slot 5（`760` / `0x02F8` AE/AWB/ADL 场景分类器）** |

### Z 8 Wave-3B 主机 CLI 命令

| 功能 | CLI 命令 | 说明 |
|---|---|---|
| 官方 `.bin` 体检与补丁/校验/回滚 | `nknopen z8 inspect-bin\|patch-bin --in Z_8_0312.bin ...` | 零内嵌密钥（默认自动从 `A2Sumie/NijiN.nknvolatile` 拉取校验并缓存，支持 `--volatile-url`/`--offline`/本地 BYOK），校验 4 模块 + EG SHA-256 白名单 |
| 引导顺序配置 | `nknopen z8 bootcfg inspect\|write` | 读写并校验 64 B `"NKNB"` `NKNBOOT.CFG`（默认 `sd-first`） |
| 配置档案与按模块启停 | `nknopen z8 profile inspect\|set-lang\|rename\|modules` | 校验/编辑 `"NKNC"` 64 B + `"NKX2"` TLV 档案与 22 位 `NKX2_TAG_MOD_MASK (0x001C)`，无损保留未知 TLV |
| 统一制卡与全卡校验 | `nknopen z8 card stage\|verify --card <mnt> [--disable ...]` | 原子部署并回读校验 `\NKNMOD\` 全量文件、模块掩码与 Route-1 Drop-In 子目录，永久拦截 IPU Slot 5 |
| 陀螺仪日志校验 | `nknopen z8 gyro inspect <file.gcsv>` | 校验 Gyroflow `.GCSV` v1.3 头部、采样率、单调时间戳与 `frame_readout_time` |
| `.NKX` 外部扩展检验 | `nknopen z8 ext inspect\|verify <file.nkx>` | 校验 128 B `"NKNX"` v1/v1.1 头、CRC-32、载入 VA、能力位与余量 |
| AF 模型检验/打包/扫描 | `nknopen z8 af-model inspect\|pack\|scan\|slots` | 校验 `.ZMD v1` 与原始 `.BIN`（`Z8M1`/`XM6NeuPro`/`PCNNP`），强制拒收 IPU Slot 5（`760`） |

## 云

账号信息、KGD 取数（三路）、固件检查、遥测、EULA。
实现完整，**默认关闭**，开了才联网。

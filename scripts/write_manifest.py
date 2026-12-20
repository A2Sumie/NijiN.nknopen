#!/usr/bin/env python3
"""write_manifest.py — 生成 dist/MANIFEST.md：逐项标注交付物可否发布。"""
from __future__ import annotations

import datetime
import pathlib

HERE = pathlib.Path(__file__).resolve().parents[1]
DIST = HERE / "dist"

TEMPLATE = r"""# dist/ 交付清单（MANIFEST）

生成时间: {ts}

| 文件 | 内容 | 可否发布 | 说明 |
|---|---|---|---|
| `nknopen.exe` | **公开版 CLI**（Windows x64 默认构建） | **可发布**（等用户发字） | 原生英文默认 + 外部 `locales/*.json` 多语言；相机服务、EXPEED 7 SAPP 备卡/制卡/备份/救砖与零密钥 `LENSFF/MLZ` 镜头固件解包/重封；云面默认关 |
| `nknopen-gui.exe` | **公开版桌面 GUI**（Windows x64 原生 Win32） | **可发布**（等用户发字） | 仅链接 Windows 系统 DLL（零外部运行库）；原生英文默认 + 外部 `locales/*.json` 切换；7 标签统一操作台（含 Wave-4 `Card Prep`、`ml_stub` 固件补丁器与 Gate `6G-3` 镜头/转接环调试台） |
| `nknopen-full.exe` | **本地私有构建**（Windows `-tags full`） | **不发布、不入库发布集** | 本地自用构建 |
| `nknopen-macos` | **公开版 CLI**（macOS Apple Silicon `arm64`） | **可发布**（等用户发字） | 纯 `arm64`；IOKit 零目录扫描直连 USB-PTP + SAPP 备卡/制卡/备份/救砖 + `z8 inspect-bin\|patch-bin` + `z8 lens` 调试套件 + 零密钥 `LENSFF/MLZ` 解包/重封 + `z8 mod\|card-stage\|card-verify`；仅链接系统框架，原生英文 + `locales/*.json` |
| `nknopen-macos.app/` | **公开版桌面 GUI**（macOS Apple Silicon `arm64` Swift + AppKit） | **可发布**（等用户发字） | 纯 `arm64` 仅链接系统框架；8 标签工作台（含 Wave-4 备卡、`FW Patcher` 与 `Lens Debug`）；内置 `nknopen-macos`、全部 10 款 `nknboot-*-SAPPLED.BIN`（7 机型 + 3 通用只读）与 `locales/*.json`（支持外部覆盖） |
| `nknopen-macos-full` | **本地私有构建**（macOS `arm64` `-tags full`） | **不发布、不入库发布集** | 本地自用构建（含内部 ZFK dev-extract SAPP 整合以获取 Z6III/新式机身 NOR+NAND） |
| `nknopen-macos-full.app/` | **本地私有桌面包**（macOS `arm64` `-tags full`） | **不发布、不入库发布集** | 本地自用构建（内嵌 `internal-zfk/` 仅限本地内部使用） |
| `internal-zfk/` | **本地私有 ZFK dev-extract SAPP 资产 + `zflashcli-macos`**（CC BY-NC-SA 4.0） | **不发布、不入库发布集** | 仅限 `-tags full` 内部使用（Z6III/Z9/Zf/Z5II/Z50II/ZR/Z8 真机 NOR+NAND 提取）；零渗入公开版与 `nknopen-src.zip` |
| `nknboot-z8-SAPPLED.BIN` | **Z8 EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x840200000`） | **可发布**（等用户发字） | 零 Nikon 固件字节干净实现（含 DWC3 CDC-ACM 驱动、`NKNS` v1 服务循环、EX2070 SPI `body[0x15]` 实时 EN-EL15c/3P 电量与低电量告警、`ML_STUB` 预检及 SAPP 防砖保护；QEMU 12/12 场景全通过） |
| `nknboot-z9-SAPPLED.BIN` | **Z9 EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x840200000`） | **可发布**（等用户发字） | 4096B 对齐，零 Nikon 固件字节；`verify-sapp` 通过，真机硅片（`qual_level=2`）须分阶段实机验证 |
| `nknboot-z6iii-SAPPLED.BIN` | **Z6III EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x840200000`） | **可发布**（等用户发字） | 4096B 对齐，零 Nikon 固件字节；`verify-sapp` 通过，真机硅片（`qual_level=2`）须分阶段实机验证 |
| `nknboot-zf-SAPPLED.BIN` | **Zf EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x840200000`） | **可发布**（等用户发字） | 4096B 对齐，零 Nikon 固件字节；`verify-sapp` 通过，真机硅片（`qual_level=2`）须分阶段实机验证 |
| `nknboot-z5ii-SAPPLED.BIN` | **Z5II EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x840200000`） | **可发布**（等用户发字） | 4096B 对齐，零 Nikon 固件字节；`verify-sapp` 通过，真机硅片（`qual_level=2`）须分阶段实机验证 |
| `nknboot-z50ii-SAPPLED.BIN` | **Z50II EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x840200000`） | **可发布**（等用户发字） | 4096B 对齐，零 Nikon 固件字节；`verify-sapp` 通过，真机硅片（`qual_level=2`）须分阶段实机验证 |
| `nknboot-zr-SAPPLED.BIN` | **ZR EXPEED 7 SAPP 救砖引导载荷**（AArch64 EL3, `0x800200000`） | **可发布**（等用户发字） | `nknboot_zr.ld` 链接于 `0x800201600`，4096B 对齐，零 Nikon 固件字节；`verify-sapp` 通过，真机硅片（`qual_level=2`）须分阶段实机验证 |
| `nknboot-generic-cfb-SAPPLED.BIN` | **实验性通用只读 SAPP 模板**（CFexpress, `0x840200000`） | **可发布**（等用户发字） | 永久禁用 NOR 写入与 `NKNREC` 刷写（只读探针/备份模板，供 `sapp gen-custom` 离线改 `0x1525` 辨识码）；4096B 对齐，零 Nikon 固件字节 |
| `nknboot-generic-cfb-lo-SAPPLED.BIN` | **实验性通用只读 SAPP 模板**（CFexpress 低址, `0x800200000`） | **可发布**（等用户发字） | 永久禁用 NOR 写入（`nknboot_zr.ld` 链接于 `0x800201600`，供未来低载入地址 EXPEED 7 机型离线定制）；4096B 对齐，零 Nikon 固件字节 |
| `nknboot-generic-sd-SAPPLED.BIN` | **实验性通用只读 SAPP 模板**（SD 槽, `0x840200000`） | **可发布**（等用户发字） | 永久禁用 NOR 写入（纯 SD 槽通用只读模板，供 `sapp gen-custom` 离线改 `0x1525` 辨识码）；4096B 对齐，零 Nikon 固件字节 |
| `nknmod/NKNMOD.BIN` | **Nikon Z 8 v3.12 外置运行时扩展模块**（`"NKNM"` v1, Stage-4A Cave #2 `0x412A4000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；含 64B 容器头与 IEEE CRC-32（`z8 mod inspect\|stage` 与 `z8 card-verify` 校验），部署至卡内统一父目录 `\NKNMOD\NKNMOD.BIN`（保持卡根目录整洁）；默认静默自动载入，按 `DISP+i` 呼出 OSD，按住 `MENU` 或拔卡保持 100% 原厂；内置 17 套 Cinema Log 曲线、最高 64 槽硬件 LUT（含 6 支原创 Signature LUT + 51 套胶片 LUT）、3 标签回放工作台、IMX609 `DG-AETTR` 双增益拍摄、78 项 My Menu、Debug 元数据开关、Route-1 模型热替换与 `NKNEXT` v2.1 扩展桥（零 AF 伺服改动，Slot-5 硬锁） |
| `nknmod/NKNPROBE.BIN` | **Nikon Z 8 v3.12 按需 CMOS/MMIO 活体探针覆盖层**（`"NKNM"` v1, Cave #1 `0x40B00000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；部署至卡内 `\NKNMOD\NKNPROBE.BIN`；EL1 Data-Abort 异常护盾（原生 SOLID 链零 `.text` 补丁）、IMX609 SPI8 64 KiB 实时抓包/直读/VD 同步注入与 TTL 自动回滚、`CMD_SNAPSHOT_CMOS`、MIPU/DISP1 介入式 DSP 探针与 CEVA 探针；配 `nknopen z8 cmos\|dsp\|ceva ...` 经 USB 3.2 PTP 操控 |
| `nknmod/NKNACM.BIN` | **Nikon Z 8 v3.12 按需 USB-ACM 调试终端覆盖层**（`"NKNM"` v1, Cave #1 `0x40B10000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；部署至卡内 `\NKNMOD\NKNACM.BIN`；接管 SC2007 USB0 DWC3 枚举 CDC-ACM 串口（`VID=0x1209/PID=0x4E4B`）供 `nknopen z8 cmos acm-console` 交互；输入 `exit` 或关机无损还原原厂 MTP/PTP |
| `nknmod/ml_stub.bin` | **Nikon Z 8 v3.12 Cave #0 充电安全载入桩**（VA `0x40196000`, `<=4 KiB`） | **可发布**（等用户发字） | 零 Nikon 固件字节；默认冷启动 `STOCK_BYPASS` 零卡 I/O，`MAIN_ON==0` 充电唤醒即时退出；按 BootFW/SAPP 协议位于卡根目录 `ML_STUB.BIN`（引导时优先载入 `\NKNMOD\NKNMOD.BIN`，兼容旧根目录回退）；仅作为配合用户自备 v3.12 EG 的开源构建件，QEMU `qual_level=1` 通过，真机 `qual_level=2` 待实机验证 |
| `nknmod/ml_stub.txt` | **Nikon Z 8 v3.12 Cave #0 载入桩元数据清单**（`NKNSTUB=1`） | **可发布**（等用户发字） | 与 `nknmod/ml_stub.bin` 配套的 ASCII 清单（`STUB_SIZE`、`STUB_CRC32`、`CAVE_OFF`、`HOOK_OFF` 与指令护栏），按 SAPP 协议随 `ML_STUB.BIN` 位于卡根目录供备卡脚本与安装器核验 |
| `nknmod/NKNEXT/CEVABRST.NKX` | **CevaBurst Unified v2.0.0 外置扩展**（`"NKNX"` v1 `CBRS`, Cave #1 `0x40990000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；128B 双 CRC-32 容器（`<= 256 KiB`），统一 10 模式含 NEON 对齐叠图、HDR 与 IMX609 双增益线性融合（`DG-AETTR` Mode 4）、三脚架创意合成、6 轴 IMU `.BIM` 融合、Mode 9 14-bit RAW 景深合成与单张/多帧 14-bit 线性光学 HDF/Halation/LaCA/LoCA，部署至卡内 `\NKNMOD\NKNEXT\CEVABRST.NKX` |
| `nknmod/NKNEXT/NPUCSTM.NKX` | **Custom NPU Pipeline 外置扩展**（`"NKNX"` v1 `NPUP`, Cave #1 `0x40990000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；128B 双 CRC-32 容器（`<= 256 KiB`），基于 `NKNEXT` v1.1 NPU 控制接口驱动 IPU Slot 8 自定义推理流程（与原厂 Slot 5 硬隔离），部署至卡内 `\NKNMOD\NKNEXT\NPUCSTM.NKX` |
| `nknmod/NKNEXT/NKNSCOP.NKX` | **Real-Time Video Scopes 外置扩展**（`"NKNX"` v1 `SCOP`, Cave #1 `0x40990000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；实时亮度波形图、RGB 分量、矢量示波器、直方图与 12 套 Log 伪色（`< 1 ms/frame`），部署至卡内 `\NKNMOD\NKNEXT\NKNSCOP.NKX` |
| `nknmod/NKNEXT/POSESKEL.NKX` | **Pose / Skeleton Prediction AF 外置扩展**（`"NKNX"` v1 `POSE`, Cave #1 `0x40990000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；纯 Apache-2.0 动力学与 7 关键点骨架头部/人眼遮挡预测、多人 360° 防跳门控与尼康 AF 目标框交接（零 AF 伺服修改，Slot-5 永久硬锁），部署至卡内 `\NKNMOD\NKNEXT\POSESKEL.NKX` |
| `nknmod/NKNEXT/FACEPRIO.NKX` | **Face Priority Registration AF 外置扩展**（`"NKNX"` v1 `FPRI`, Cave #1 `0x40990000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；双阶人脸识别（Tier-1 HOG+LBP + Tier-2 Slot-8 INT8）配 `\NKNMOD\FACE\FACES.DB` 8 人优先级仲裁与手动副选择器礼让（零 AF 伺服修改，Slot-5 永久硬锁），部署至卡内 `\NKNMOD\NKNEXT\FACEPRIO.NKX` |
| `nknmod/NKNEXT/SUBJEYE.NKX` | **Universal Subject Eye AF 外置扩展**（`"NKNX"` v1 `SEYE`, Cave #1 `0x40990000`） | **可发布**（等用户发字） | 零 Nikon 固件字节；多目标通用眼部/关键点检测与精确定位（支持 5 种主体模式，基于 Route-2 `NKNEXT` v2.1 桥接 IPU Slot 8，零 AF 伺服修改，Slot-5 永久硬锁），部署至卡内 `\NKNMOD\NKNEXT\SUBJEYE.NKX` |
| `nknmod/NKNMDL/SLOT8_CSTM.BIN` | **IPU Slot 8 干净室演示模型**（`PCNNP` v1） | **可发布**（等用户发字） | 零原厂权重、纯干净室最小测试模型，配 `NPUCSTM.NKX` 验证 Slot 8 推理链路（部署至卡内 `\NKNMOD\NKNMDL\SLOT8_CSTM.BIN`；严禁装入 Slot 5） |
| `nknmod/NKNMDL/SLOT8_POSE.BIN` | **IPU Slot 8 `PoseMicroNet-7` INT8 骨架模型**（`PCNNP` v2.1, `91,072 B`） | **可发布**（等用户发字） | 纯干净室 Apache-2.0 权重量化导出（基于 COCO 2017 CC-BY-4.0 蒸馏+QAT-INT8，0 B SRAM 溢出），配 `POSESKEL.NKX` 使用（部署至卡内 `\NKNMOD\NKNMDL\SLOT8_POSE.BIN`；严禁装入 Slot 5） |
| `nknmod/NKNMDL/SLOT8_FACE.BIN` | **IPU Slot 8 `FaceMicroNet-128` INT8 人脸嵌入模型**（`PCNNP` v2.1, `88,480 B`） | **可发布**（等用户发字） | 纯干净室 Apache-2.0 权重量化导出（基于大规模公开人脸数据集蒸馏+ArcFace QAT-INT8，LFW 92.98% / AUC 98.02%，0 B SRAM 溢出），配 `FACEPRIO.NKX` 与 `enroll_face_db.py` 使用（部署至卡内 `\NKNMOD\NKNMDL\SLOT8_FACE.BIN`；严禁装入 Slot 5） |
| `nknmod/presets/` | **17 套硬件 Cinema Video Log 曲线包**（`*.ZLG`, `NZLG` v1 2,048 B） | **可发布**（等用户发字） | 零 Nikon 固件字节；部署至卡内 `\NKNMOD\LOG\`；含 IEEE CRC-32、CamRGB→目标色域 Q10 M1、229 节点 15b/12b LUT、BT.709 Q9 M2、中性 CPXS 与 Display Engine View Assist 表（`LOG3G10`、`DWG_DI`、`LOGC3`、`LOGC4`、`SG3CSL3`、`SG3_SL3`、`CLOG2_CG`、`CLOG3_CG`、`VLOG_VG`、`BMD_GEN5`、`DJI_DLOG`、`DJIDLOG2`、`FLOG2_FG`、`FLOG2C`、`NLOGCLN`、`APPLOG2`、`ACESCCT`） |
| `film-luts/` | **51 套干净室胶片 LUT 资产包**（`zlt/*.ZLT` + `cube/*.cube` + `catalog.json`） | **可发布**（等用户发字） | 零 Nikon 固件字节；1,024 B `ZLT1` v1 硬件 MIPU 查表（部署至卡内 `\NKNMOD\LUT\`，默认与 6 支 Signature LUT 一并归入共 57 槽 `<= 64`）与配套 33³ `.cube` 3D LUT 参考、目录索引及精选 16 槽子集 `z8_nknlut_top16/NKNLUT/`（配 Signature LUT 共 22 槽） |
| `signature-luts/` | **6 支原创克制 Z 8 风格 LUT 资产包**（`01DAILY`..`06ACTN` `.ZLT` + `.cube` + `catalog.json`） | **可发布**（等用户发字） | 零 Nikon 固件字节；基于 Z 8 真实光谱响应与视觉感知原理原生构造进 EXPEED 7 MIPU（含 `flags=2` `M2_Y` 灰阶不变亮度塑形），真机闭环实测 6/6 全绿（1.19–1.68 ΔE00）；备卡与发布打包默认自动并入卡内 `\NKNMOD\LUT\`（兼容 51 槽全集与 16 槽精选集） |
| `nknopen-android.apk` | **原生安卓 GUI APK**（`org.nknopen.android`） | **可发布**（等用户发字） | Android 8..15 免 Root USB-C OTG 原生 GUI；内置全部 10 款 SAPP 载荷，原生英文默认 + `locales/*.json` 实时切换 |
| `nknopen-android-arm64` | **Android Termux ARM64 公开版 CLI** | **可发布**（等用户发字） | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`，支持 `termux-usb` `usbfd://` 与外部 `locales/*.json` |
| `nknopen-android-arm64-full` | **Android Termux ARM64 本地私有构建**（`-tags full`） | **不发布、不入库发布集** | 本地自用构建 |
| `locales/` | **共享多语言包**（`en.json`、`zh-CN.json`） | **可发布**（等用户发字） | 扁平 UTF-8 JSON，供 CLI/TUI、macOS GUI、Windows GUI、Android 与 WebUSB 共用；支持同目录放入 `<lang>.json` 扩展 |
| `nknopen-src.zip` | 开源主机工具源码 + 公开文档 + `gui/` + `locales/` + `firmware/nknboot/` + `android/` + `mobile/` + Apache-2.0 LICENSE（不含暂不开源的 `firmware/nknmod/` 源码） | **可发布**（等用户发字） | Apache-2.0 源码归档 |
| `SHA256SUMS.txt` | 校验和 | 随件 | 逐件 SHA-256 |
| `MANIFEST.md` | 本清单 | 随件 | 发布边界 |

## 卡内统一目录布局

- 卡根目录（`A:\` / `B:\`）保持整洁，仅保留原厂 `DCIM\`、`NIKON\`、单一父目录 `NKNMOD\`，以及按 BootFW/SAPP 协议必须位于根目录的恢复/安装文件（`SAPPLED.BIN`、`ML_STUB.BIN`、`ML_STUB.TXT`、`NKNBKP.TXT`、`NKNREC.TXT`）。
- 全部 NKNMOD 运行时与子目录归集于 `\NKNMOD\` 下：`NKNMOD.BIN`、`NKNPROBE.BIN`、`NKNACM.BIN`、`NKNBOOT.CFG`、`NKNEXT\`、`NKNMDL\`、`LOG\`、`LUT\`（6 支 Signature LUT + 胶片 LUT）、`PROF\`、`FACE\`、`GYRO\`、`SND\`。

## 发布门槛

**本仓库一切发布动作等用户发字**。未收到明确发布指令前：
`dist/` 只作为交付与验证产物，不上传、不打 tag、不发 release。

## 私有构建处置

`nknopen-full.exe`、`nknopen-macos-full`、`nknopen-macos-full.app/`、`nknopen-android-arm64-full`、`internal-zfk/` 为本地自用构建与内部资产，
不进入公开发布集、不进公开下载页、不进第三方镜像。

## 红线

- 零 Nikon 固件字节（`scripts/redline_scan.py` 例行核查）
- macOS 产物严格仅含 Apple Silicon `arm64`（不含 `x86_64` 或 Universal）
- 零第三方 Go 依赖、零外部运行时 DLL/dylib
- 非 Nikon 官方软件（NOTICE.md）
- 危险操作显式输入 `YES` 确认
"""


def main() -> int:
    DIST.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    (DIST / "MANIFEST.md").write_text(TEMPLATE.format(ts=ts), encoding="utf-8")
    print(f"wrote {DIST / 'MANIFEST.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

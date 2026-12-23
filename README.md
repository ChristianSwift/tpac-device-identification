# tpac-device-identification

TPAC 的可选 OpenWrt 24.10 软件包。通过本地 OUI 索引、DHCP 线索及可选的 mDNS、SSDP 辅助识别终端，并提供只读 AP 能力档案。默认离线。代码采用 [GPL-3.0-only](LICENSE)，注册信息来源见 [NOTICE](tpac-device-identification/files/usr/lib/tpac_identification/NOTICE)。

## 官网 AP 型号规格

开发库 2026.12.23.1 采集自 [TP-LINK 中国商用无线接入点目录](https://smb.tp-link.com.cn/product.html?classid=126&typeid=1)，覆盖 281 个产品页面、277 个不同名称（含外观款式）。[数据清单](tpac-device-identification/data/ap-catalog.json) 中的 id 对应官网 product_{id}.html?v=specification。相同名称的多个页面分别保留。官网未标明的字段留空，型号资料不证明某个硬件或固件已验证。

clients 为最大关联数，capacity 为最大无线带机量，recommended 为推荐带机量，load 为未注明口径的带机量，ssids 为 SSID 数。total 表示未分频段的值，-1/-2 表示同频段不同射频。mbps 为标称速率，step_dbm 是调节步长，standards 仅列网页明确出现的协议。FAT 仅对应独立模式。参数缺失不代表不支持。

设备上选择开发渠道后按原有流程更新和回退，无需向厂家发送 AP 信息。旧引擎需先安装本分支的软件包才能读取新增字段。维护者用 Python 3 和 beautifulsoup4 执行以下步骤，人工复核清单再提交。第二步也可以传入原始 IEEE CSV 重新编译前缀表。

```sh
python3 scripts/import-ap-catalog.py "$(mktemp -d)"
python3 scripts/build-identification-db.py tpac-device-identification/files/usr/lib/tpac_identification/devices.db
sh ci/build.sh
```

## 0.3.0-1

与 TPAC 0.3.0 同步版本。识别库继续单独更新，数据库版本与 IPK 版本独立。射频管理、SSID 重建和 DHCP 固定地址由 TPAC 核心及 LuCI 提供。卸载识别包后，设备推测和能力档案不可用，已验证设备的射频设置仍可管理。修改或更新识别规则不会扩大射频写入范围。

## 0.2.3-1 开发版

可在客户端详情中为多个 MAC 指定同一个设备档案名。仅由管理员手动关联，档案名保存在 identification/profiles.json，清除识别缓存不删除关联。清空档案名可解除关联。按 MAC 独立保留修正、租约和日志，合并查看历史需要配套控制器和 LuCI。

在此仓库执行 `python3 tools/blind_mac.py` 后每行输入一个 MAC 或前三个字节，结束输入即可离线盲测。输出仅含序号、前缀、地址类型和注册机构。名称和型号不从 MAC 单独推断。不要把实际设备地址写入公开测试数据。

## 0.2.0-5

数据库 2026.12.22.3 提供 131 条设备规则、6 条主机名精确匹配规则、4 种 DHCP 参数请求列表和 40,194 条 MA-L 前缀。型号规则按设备名称中的明确型号线索推测，优先保留直接上报的型号。主机名可以自行修改，不能作为访问控制依据。Apple、华为、小米、三星、联想、TP-LINK、Synology、QNAP、Aqara、Tuya 高可信结果使用原创字母徽标，其余显示设备类别图标。展示徽标需搭配 luci-app-tpac 0.2.0-3 或更新版本。

## 构建和安装

运行 `sh ci/build.sh` 即可在 Python 3.11 或更新环境中完成离线测试和打包。两个平台的分支 CI 提供 IPK、devices.db 和 SHA256SUMS。版本标签 v* 触发独立发布。将三个文件放到路由器同一空目录，检查校验值后安装。

```sh
sha256sum -c SHA256SUMS && opkg install ./tpac-device-identification_*.ipk
ubus call tpac identification_status
```

依赖 tpac >= 0.2.0-1 和 ca-bundle。安装后控制器自动重新加载识别模块。等待数秒后核对 identification_status 中的 engine_version 和数据库 version。配置及人工修正保存在 /etc/tpac/identification/。详见[主项目使用指南](https://github.com/ChristianSwift/luci-app-tpac/blob/codex/0.2.0/docs/device-identification.md)。

## 兼容和更新

模块公开 API_VERSION = 1 和 run(bridge)。控制器传入的桥接对象提供控制器状态、配置目录、接口、停止信号、命令队列及 publish(snapshot)。破坏兼容性的改动需升级接口版本及最低依赖。tests/compat 中的三个模块取自主项目 d4d015e3，仅用于离线测试和编译规则，运行时使用已安装的控制器。主项目按提交固定本仓库的代码并运行集成测试。

修改 [规则](tpac-device-identification/data/rules.json) 时递增数据库版本，保存 IEEE MA-L CSV 来源及摘要，运行以下命令并复核差异。

```sh
python3 -B scripts/build-identification-db.py /path/to/oui.csv
sh ci/build.sh
```

在线更新默认关闭。稳定渠道指向本仓库 main，预览渠道指向 codex/0.3.0。更新失败时保留当前库。也可手动导入 devices.db。

### 射频能力约束

精确匹配型号、硬件和固件后，按射频编号及频段读取可选的 `limits`。模式、信道、带宽和功率取控制器已适配集合的交集。若存在 `mutex_channel`，它表示原厂分配给该射频的允许信道集合。没有实测记录时不填。单个 channel、width 和 mode 值仅记录历史配置，不能推断完整范围。首份范围来自 TL-AP1308GI-PoE V2 的双频测试，不从其他硬件版本继承参数。

`data/hardware-limits.json` 单独记录 TL-AC100 V4 1.4.3 的 APDB 1.0.17 中可核对的硬件规格，按型号和硬件版本精确查找。共 102 个组合、131 条频段记录。每个频段给出关联数、SSID 数、功率上下限和可选的信道集合。它们仅供参考和收窄已验证的选项。库中 TL-AP1308GI-PoE 只有 1.0，2.0 的双频测试档案独立维护。

#### 核对原厂 AC 协商记录

在开发机上运行 `python3 scripts/apdb_limits.py /path/to/apdb_nego.db`，可追加 `--fwid <固件ID>`。工具只读取 JSON，在终端列出相同、新增、变更和有歧义的记录。支持旧版 `ap_list` / `multi_ap_list`，以及新版 `ap_item_list` 中的分组和从 0 开始的 `ap_index`。固件 ID 与 AP 显示的固件版本分别处理。原始导出文件请留在本地。

协商记录只用于人工复核。只有确认硬件、固件、地区和射频对应关系后才更新档案。不同固件的记录有冲突时，保留各自的候选值。控制器运行时无需连接原厂 AC。

# 客户端更新分析与声明修复

这套工具用于比对两个版本的 `ffxiv_dx11.exe`（支持同地区版本升级，也支持国际服与国服之间的跨地区对比），自动检查 C# 源码中的结构体大小、字段偏移、虚函数槽位和特征码，并在人工核对后生成、应用安全的源码修复计划。

工具链由两个脚本组成：

1. `ffxiv_client_update.py`：离线分析脚本，建立两端二进制函数索引，结合 Git 源码声明与可选基线提交输出 JSON 报告。
2. `ffxiv_client_update_apply.py`：计划生成与写入脚本，基于报告生成布局修复计划或特征码修复计划，经确认后校验写回源码。

## 环境与依赖

- **Python 环境**：Python 3.10 及以上，安装以下依赖：

```bash
python -m pip install capstone pefile PyYAML ahocorasick-rs Send2Trash
```

- **Git**：`git` 必须在 `PATH` 中可用。脚本通过 `git ls-files` 发现源码，并通过 `git cat-file` 读取历史基线提交，不会切换或修改工作区。
- **客户端与命名数据**：
  - 参考端与目标端的 `ffxiv_dx11.exe`（仅支持 x64 PE）。
  - 参考端对应的 FFCS 命名数据 YAML（可选，但提供后才能定位构造函数与虚表，进而检查结构体分配大小与虚函数槽位）。
- **IDA 与 MCP**（仅生成特征码修复计划时需要）：IDA 9 及以上，打开目标客户端数据库并启用 `ida-pro-mcp` HTTP 服务。

## 配置文件说明

本目录内置了三份预设配置，涵盖常规版本更新与跨地区核对：

| 配置文件 | 比对方向 | 扫描源码范围 | 参考端命名数据 |
| --- | --- | --- | --- |
| `client-update.cn.json` | 国服 7.57 -> 国服 7.58 | FFCS、Expansion、DailyRoutines、OmenTools、KamiToolKit | `data.generated.yml` |
| `client-update.global.json` | 国际服 7.57hf1 -> 国际服 7.58 | FFCS、Expansion | `old/data_2026.10.16.0000.0000.yml` |
| `client-update.global-to-cn.json` | 国际服 7.58 -> 国服 7.58 | FFCS、Expansion | `data.yml` |

若国服配置所需的 `data.generated.yml` 尚不存在或对应其他版本，先按 [README.crossclient.md](README.crossclient.md) 生成对应参考端的命名数据。

### 配置字段含义

配置文件中的所有相对路径均以配置文件所在目录为基准解析，也支持通过同名命令行参数覆盖：

| 字段 | 说明 |
| --- | --- |
| `source` / `target` | 参考端与目标端 `ffxiv_dx11.exe` 路径 |
| `roots` | 待扫描的源码目录列表；仅处理已纳入 Git 跟踪且路径不含 `obj`、`bin` 的 `.cs` 文件 |
| `data` | 参考端命名数据 YAML；若包含 `_crossclient.target_sha256`，脚本会校验其与 `source` 一致 |
| `baseline_root` / `baseline_revision` | 指定单个仓库在更新前的源码目录与 Git 提交（两项必须成对提供） |
| `baselines` | 为其他仓库指定基线提交的数组，每项包含 `root` 与 `revision` |
| `cache` | 缓存基准路径；实际读写时会将后缀替换为 `.source.json` 和 `.target.json` |
| `source_index` / `target_index` | 直接指定已生成的索引文件以复用缓存（例如跨地区对比复用两端目标索引） |
| `report` | 分析报告输出路径（JSON） |

使用基线提交时，脚本会用基线中的旧声明与当前工作区源码联合比对，方便追踪“哪些项已经改过、哪些项尚未改完”。注意：若某个配置了基线的仓库在当前工作区中存在基线提交里没有的新增 `.cs` 文件，读取基线时会直接报错。

后续版本迭代时，需同步更新配置中的客户端路径、基线提交、`data` 文件以及输出文件名。

## 标准工作流

以下步骤均在 `lib/FFXIVClientStructs/ida` 目录下执行。

### 第一步：建立函数索引并执行比对

先分别扫描参考端和目标端生成函数索引，再执行完整比对。以国服更新为例：

```bash
python -X utf8 -B ffxiv_client_update.py --config client-update.cn.json --phase source
python -X utf8 -B ffxiv_client_update.py --config client-update.cn.json --phase target
python -X utf8 -B ffxiv_client_update.py --config client-update.cn.json
```

检查国际服更新时，将 `--config` 替换为 `client-update.global.json` 并执行相同的三条命令。

注意事项：

- 每条命令默认限时 270 秒（可通过 `--seconds` 调整，合法范围为 `1..280`）。任一步骤失败或超时时，先排查原因再继续下一步。
- 例如 `client-update.cn.json` 会生成 `update-cn-7.58.cache.source.json`、`update-cn-7.58.cache.target.json` 与报告 `update-cn-7.58.json`。
- 只要客户端二进制未更换，修改 C# 源码后只需重新运行第三条比对命令（默认 `--phase compare`），无需重建索引。

当国际服与国服的目标索引均已生成后，可直接执行跨地区比对：

```bash
python -X utf8 -B ffxiv_client_update.py --config client-update.global-to-cn.json
```

该配置通过 `source_index` 和 `target_index` 直接复用 `update-global-7.58.cache.target.json` 与 `update-cn-7.58.cache.target.json`，输出 `update-global-to-cn-7.58.json`。若提示索引缺失或客户端不匹配，需先重新执行对应版本配置的 `--phase target`。

### 第二步：解读分析报告

报告顶层包含 `summary`（各类状态计数）、`structures`（结构体检查结果）和 `signatures`（特征码检查结果）。

#### 结构体字段状态（`structures[].fields[].status`）

每条字段附带 `candidates`（候选偏移）与 `evidence`（命中的方法名及两端指令地址），便于直接在 IDA 中跳转核对。

| 状态 | 含义与处理方式 |
| --- | --- |
| `unchanged` | 两端对齐指令观测到的偏移一致，无需修改 |
| `candidate` | 观测到唯一的新偏移候选；核对证据后可纳入布局修复计划 |
| `already-updated` | 当前工作区源码已更新为候选偏移，无需重复处理 |
| `conflict` | 不同指令给出了多个矛盾偏移，需在 IDA 中人工确认 |
| `unobserved` | 未在对齐的实例方法中观测到该偏移访问，需人工核对 |
| `declaration-removed` | 基线中存在的字段在当前源码中已被删除，无需恢复 |

#### 结构体大小状态（`structures[].size_status`）

脚本通过构造函数（`ctor` / `Ctor`）调用前的内存分配现场收集分配大小证据，并同步统计对齐方法中观测到的最大访问范围。

| 状态 | 含义与处理方式 |
| --- | --- |
| `allocation-unchanged` | 分配现场证实结构体大小未变 |
| `allocation-candidate` | 分配现场给出唯一的新大小候选；**仅此状态会自动进入布局修复计划** |
| `already-updated` | 未取得分配证据，但当前源码大小已与基线不同，仍建议结合分配现场确认 |
| `conflict` | 多处分配现场给出了不同的大小，需在 IDA 中核对 |
| `access-range-increased` | 观测到的最大访问范围超过了声明大小且大于参考端范围，结构体很可能变大，需人工核对 |
| `baseline-range-exceeds-declaration` | 观测到的最大访问范围超过了声明大小，但未超过参考端范围，说明原声明可能本身偏小 |
| `unproven` | 未收集到匹配的分配证据 |

#### 虚函数槽位状态（`structures[].virtual_slots[].status`）

| 状态 | 含义与处理方式 |
| --- | --- |
| `unchanged` | 目标端虚表中唯一匹配到原槽位 |
| `candidate` | 目标端虚表中唯一匹配到新槽位，可纳入布局修复计划 |
| `already-updated` | 当前源码已更新为候选槽位 |
| `unresolved` | 虚表未定位、目标函数未映射或在虚表中未唯一命中，需在 IDA 中核对 |

#### 特征码状态（`signatures[].status`）

脚本扫描所有长度不少于 4 字节的特征码字符串，并标注声明类型（`MemberFunction`、`StaticAddress`、`VirtualTable`、`raw`）。

| 状态 | 含义与处理方式 |
| --- | --- |
| `matched` | 两端唯一命中，且目标地址与二进制函数映射一致 |
| `unverified-target` | 两端唯一命中，但参考端地址不在函数映射中，身份尚未完全证实 |
| `wrong-target` | 两端唯一命中，但目标地址与函数映射不一致（命中了错误位置），需修复 |
| `target-unresolved` | 参考端唯一命中，但目标端未命中或命中多处，需修复 |
| `source-unresolved` | 参考端未命中或命中多处，需人工核对原特征码 |
| `declaration-updated` | 基线中的特征码在当前源码中已被替换或删除，应查看对应新特征码的结果 |
| `current-target-unique` | 当前源码新增特征码在目标端唯一命中（无基线映射可交叉验证） |
| `current-target-unresolved` | 当前源码新增特征码在目标端未命中或命中多处 |
| `baseline-signature-disagreement` | 新增特征码与同方法基线特征码在目标端的命中地址不一致，且缺少确定性函数映射 |

### 第三步：生成修复计划

生成计划阶段不会修改任何源码文件，所有待改动项与被跳过项都会写入计划 JSON 供人工审核。

#### 生成布局修复计划

```bash
python -X utf8 -B ffxiv_client_update_apply.py \
  --kind layouts \
  --report update-cn-7.58.json \
  --plan layouts.plan.json
```

布局计划会自动提取以下具备唯一候选的条目，并保留原有的十进制或 `0x` 十六进制字面量格式：

- `status == "candidate"` 的字段偏移；
- `status == "candidate"` 且当前源码中仍存在的虚函数槽位；
- `size_status == "allocation-candidate"` 的结构体大小。

#### 生成特征码修复计划

在 IDA 中打开目标客户端并确认 `ida-pro-mcp` 服务地址后执行：

```bash
python -X utf8 -B ffxiv_client_update_apply.py \
  --kind signatures \
  --report update-cn-7.58.json \
  --ida-url "http://127.0.0.1:13338/mcp" \
  --plan signatures.plan.json
```

脚本执行逻辑与边界：

- 先校验本地 `target` 文件以及 IDA 数据库的 SHA-256 均与报告一致。
- 仅处理 `status` 为 `target-unresolved` 或 `wrong-target`，且 `mapped_match` 非空的条目。
- **仅自动生成 `MemberFunction` 的特征码**：调用 `make_signature`（`x64dbg` 格式，双问号通配符）原样保存工具输出，并立即在目标客户端中复核唯一命中预期地址。
- `StaticAddress`、`VirtualTable`、`raw`（如 `CompSig`、内存补丁、读取指令立即数的签名等）会记入 `rejected`（原因为 `requires-consumer-semantics-review`），必须结合调用方偏移、宽度与用途人工处理。
- 生成失败或复核未唯一命中预期地址的条目同样记入 `rejected`（`signature-generation-failed` / `generated-signature-disagreement`）。
- 单次生成同样受 270 秒超时限制。

### 第四步：审核并应用修复计划

检查计划文件中的 `edits` 与 `rejected` 确认无误后，执行应用命令：

```bash
python -X utf8 -B ffxiv_client_update_apply.py --plan layouts.plan.json --apply
```

应用特征码计划时，将 `--plan` 替换为 `signatures.plan.json`。注意 `--apply` 不可与 `--report` 或 `--ida-url` 同时传入。

写入安全机制：

- **全量预校验**：应用前在内存中校验所有待改文件的 SHA-256、替换区间及原文内容；任意一处不匹配则整体中止，不会写入部分文件。
- **链接保护**：拒绝修改符号链接和硬链接文件。
- **自动备份**：写入前将原文件副本复制到临时目录并送入系统回收站。
- **编码规范**：写回时保留文件原有换行符，使用 UTF-8 无 BOM 编码。

若布局计划与特征码计划涉及同一个源码文件，不可连续应用两份基于同一份报告生成的计划（第一份应用后会改变文件 SHA-256，导致第二份校验失败）。正确做法是：先应用第一份计划，重新运行 `ffxiv_client_update.py` 生成最新报告，再生成并应用第二份计划。完成后再次运行比对命令复核剩余条目；跨地区共用声明还需同步验证另一地区客户端。

## 常见报错排查

| 报错信息 | 常见原因与处理 |
| --- | --- |
| `请先分别使用 --phase source 和 --phase target 建立两端索引` | 未运行索引阶段，或 `source_index` / `target_index` 指向的文件不存在 |
| `函数缓存与指定客户端不匹配` | 更换了客户端但沿用了旧索引文件，需重新执行对应 `--phase` |
| `命名数据与参考客户端不匹配` | `data` 中的 `_crossclient.target_sha256` 与当前 `source` 客户端不一致 |
| `指定基线不存在源码文件` | 配置了基线提交的仓库中存在当前工作区新增的 `.cs` 文件，需调整基线提交或先处理新增文件 |
| `IDA 数据库与目标客户端不匹配` | `--ida-url` 指向的 IDA 实例打开的不是报告对应的目标客户端 |
| `源码已发生变化` / `替换范围或原文不匹配` | 生成报告或计划后源码被修改，需基于当前源码重新运行比对并生成计划 |

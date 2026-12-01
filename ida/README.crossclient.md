# 跨客户端符号迁移与 IDA 导入

这套工具用于把参考客户端已有的 FFXIVClientStructs（以下简称 FFCS）命名数据与结构定义，迁移到另一个版本或地区的 `ffxiv_dx11.exe`，再导入目标客户端的 IDA 数据库。

整个流程分为两步，由两个脚本分别完成：

1. `ffxiv_crossclient.py`：在 IDA 外部离线运行，比对参考端与目标端二进制文件，生成适配目标端的命名数据、映射缓存和差异报告。
2. `ffxiv_crossclient_ida.py`：在 IDA 内部运行，校验目标客户端指纹后，将生成的命名数据与结构体定义导入当前数据库。

若需要进一步核对 C# 源码中的字段偏移、结构体大小、虚函数槽位和特征码，参见 [README.client-update.md](README.client-update.md)。

## 环境与准备

- **Python 环境**：Python 3.10 及以上，安装 `pefile`、`capstone`、`PyYAML`（需支持 `CSafeLoader`，Windows 官方 wheel 默认包含）：

```bash
python -m pip install pefile capstone PyYAML
```

- **IDA 环境**：IDA 9 及以上，内置 Python 环境需已安装 `PyYAML`，且已按 FFCS 原有要求配置好游戏数据路径（用于自动导入 EXD 类型）。
- **输入文件**：
  - 参考端与目标端的 `ffxiv_dx11.exe`（仅支持 x64 PE）。
  - 与参考端版本匹配的命名数据（如本目录的 `data.yml` 或 `old/` 下的历史文件）。
  - 结构定义文件（默认使用本目录的 `ffxiv_structs.yml`）。

## 第一步：离线生成目标端命名数据

在 `lib/FFXIVClientStructs/ida` 目录下执行 `ffxiv_crossclient.py`。下面以国际服 7.57hf1 迁移到国服 7.57 为例：

```bash
python -X utf8 -B ffxiv_crossclient.py \
  --source "E:/Program Files (x86)/SquareEnix/FINAL FANTASY XIV - A Realm Reborn/clients/7.57hf1/ffxiv_dx11.exe" \
  --target "E:/Program Files (x86)/上海数龙科技有限公司/clients/7.57/ffxiv_dx11.exe" \
  --data "old/data_2026.10.16.0000.0000.yml" \
  --output "data.generated.yml" \
  --mapping "crossclient.generated.json" \
  --report "crossclient.report.json"
```

### 命令行参数

| 参数 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--source` | 是 | 无 | 参考端 `ffxiv_dx11.exe` 路径 |
| `--target` | 是 | 无 | 目标端 `ffxiv_dx11.exe` 路径 |
| `--data` | 否 | 同目录 `data.yml` | 参考端对应的命名数据 YAML |
| `--structs` | 否 | 同目录 `ffxiv_structs.yml` | FFCS 结构定义 YAML，用于解析特征码与静态成员并交叉核对映射 |
| `--output` | 是 | 无 | 生成的目标端命名数据路径（YAML） |
| `--mapping` | 是 | 无 | 两端函数与地址映射缓存路径（JSON） |
| `--report` | 是 | 无 | 迁移结果与异常条目报告路径（JSON） |

三个输出路径必须互不相同，且不能指向任意输入文件，否则脚本会直接报错退出。

### 输出文件说明

- **`data.generated.yml`（`--output`）**：包含已重定位到目标端默认基址的 `globals`、`functions`、`classes`，以及附加的 `_crossclient` 元信息（记录两端 SHA-256、目标端基址、预解析的特征码与静态地址）。该文件既可直接用于 IDA 导入，也可作为 [README.client-update.md](README.client-update.md) 中配置项 `data` 的输入。
- **`crossclient.generated.json`（`--mapping`）**：保存二进制函数匹配与符号解析缓存（当前格式版本为 `schema: 5`）。后续若仅更新了 `--data` 或 `--structs` 而未更换客户端，再次运行同一命令会直接复用已有的二进制映射，仅增量重算变化的部分。
- **`crossclient.report.json`（`--report`）**：汇总迁移统计与待人工核对项，主要字段如下：
  - `resolved`：按 `globals`、`functions`、`member_functions`、`vtbls`、`instances` 分类统计的成功迁移数量。
  - `unresolved` / `unresolved_count`：`--data` 中未能唯一迁移到目标端的条目列表；二进制映射产生冲突的地址也会归入此处，不会写入输出 YAML。
  - `conflict_count`：两端映射过程中发现的地址冲突总数。
  - `native_unresolved`：`--structs` 中未能在目标端解析，或因与二进制映射冲突而被剔除的成员函数、静态成员与虚表条目。
  - `signature_disagreements`：二进制映射得到的目标地址与特征码在目标端命中的地址不一致的条目（包含 `source`、`binary_target`、`signature_target`）。

### 缓存复用与重跑规则

- 中断后重新执行原命令可继续利用已写入的 `--mapping` 缓存。
- 更换参考端或目标端客户端时，必须更换 `--mapping` 文件路径（或先移除旧缓存）；脚本会校验缓存中的两端 SHA-256，不匹配时拒绝运行。
- 当参考端与目标端指向同一个文件时，脚本会跳过重复解析，直接按原地址输出。

## 第二步：导入 IDA 数据库

### 常规导入

1. 在 IDA 中打开目标客户端的 `ffxiv_dx11.exe`（或对应的 `.i64` 数据库），等待初始自动分析完成。
2. 通过 `File -> Script file...` 运行本目录下的 `ffxiv_crossclient_ida.py`。
3. 在弹出的文件选择窗口中选中第一步生成的 `data.generated.yml`。
4. 按 `ffxiv_structimporter.py` 的交互提示完成结构体导入（建议选择 SrcLang 模式）。

### 脚本执行机制

`ffxiv_crossclient_ida.py` 运行期间会自动处理以下事项：

- **客户端一致性校验**：核对 YAML 中 `_crossclient.target_sha256` 与当前 IDA 数据库的输入文件 SHA-256，不匹配时立即中止。
- **自动基址重定位**：按当前 IDA 数据库的实际 `image_base` 调整所有地址，即使数据库加载基址与 PE 默认基址不同也能正确落位。
- **零磁盘污染**：通过内存拦截替换 `data.yml` 的读取内容，不会改动磁盘上原有的 `data.yml` 和 `ffxiv_structs.yml`。
- **自动补齐 EXD 类型**：先调用 `ffxiv_idarename.py` 完成重命名；随后加载 `ffxiv_structimporter.py`，若检测到当前数据库缺少 EXD 基础类型，会自动先执行 `ffxiv_exdgetters.py`，再导入结构体并修正主基类与虚表定义。

### 导入扩展结构（可选）

若需要额外导入 Expansion 结构载荷（JSON 格式），可在 IDA 的 Python 控制台显式调用 `run` 函数：

```python
import ffxiv_crossclient_ida

# 同时导入基础命名数据与扩展结构
ffxiv_crossclient_ida.run(
    data_path="D:/.../data.generated.yml",
    expansion_path="D:/.../expansion.json",
)

# 或仅导入扩展结构（复用载荷自带的 data）
ffxiv_crossclient_ida.run(expansion_path="D:/.../expansion.json")
```

扩展导入模式会校验扩展载荷的 `target_sha256`，仅创建扩展新增的结构体与枚举，复用数据库中已有的基础类型，并将字段注释与位域说明写入结构体成员注释。

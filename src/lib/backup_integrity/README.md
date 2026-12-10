# KeyBackupIntegrity（KBI）— 密钥模块备份与恢复完整性校验组件

面向 SoftHSM 密钥服务的**备份/恢复完整性校验组件**。它是一个零第三方依赖的
C++11 静态库（自带 SHA-256 / HMAC-SHA-256），密钥服务可在进程内直接调用，
也可通过附带的 `kbi_tool` 命令行或示例适配器使用。

针对线上事故“备份恢复后部分密钥对解不开、恢复演练失败”，组件从根因上覆盖
四类问题：备份被截断/损坏、校验值可伪造、并发恢复产生半恢复状态、恢复过程
内存/耗时不可控。

## 需求与保障对照

| 要求 | 实现机制 | 自动化验证 |
| --- | --- | --- |
| 单密钥恢复可用 | 单记录容器往返，逐记录 SHA-256 + 清单认证 | `testSingleAndMultiKey`（6 种长度，含 1 B 与 100 KB） |
| 多密钥恢复可用 | 120 条异构记录（含 UTF-8 标签、多种 keyType/flags）字节级一致 | `testSingleAndMultiKey` |
| 跨版本备份可用 | 可读旧版 v1 容器（`writeLegacyV1Backup`），记录带 `schemaVersion`，支持迁移探针/迁移 Sink；OpenSSL 真实 RSA-2048/EC-P256 密钥恢复后签名验签 | `testCrossVersionAndMigration`、`OpenSslKeyScenarios` |
| 增量备份可用 | Full + 多段 Incremental 链，支持新增/更新/删除墓碑，增量清单绑定前一容器摘要 | `testIncrementalChainV2`、`testCrossVersionAndMigration` |
| 截断备份不崩溃/不越界 | 所有长度来自输入均先做边界与剩余字节校验，`readExact` 遇 EOF 即 `TruncatedBackup`；截断点 + 随机切口 + 超大长度声明测试 | `testTruncationAndMalformed`（含 90+ 切口） |
| 伪造校验值被拒绝且可观测 | v2 清单使用 HMAC-SHA-256（密钥由密钥服务托管）；**对整个备份逐字节翻转 2850 个位置全部被拒**；错密钥拒绝；每个拒绝返回独立 `Status` + 非空 `detail` + `EventSink` 事件 | `testForgedChecksums`、`testObservability` |
| 内存硬上限 | `Options.maxMemoryBytes` 预算器对清单/记录缓冲预留计费；`maxManifestBytes`/`maxRecordBytes`/`maxKeyCount` 等独立硬限；流式分块哈希 | `testMemoryCaps`；64 MiB 备份在 `ulimit -v 256MiB` 下恢复，峰值 RSS ≈ 4.7 MiB |
| 耗时 ≤ 现有实现 1.2 倍 | 单遍流式、无整文件拷贝、HMAC 仅覆盖小清单；与同等“分帧+SHA+落盘”的朴素实现对比，中位耗时比 0.84–1.08（严格门限 1.20 通过） | `--bench-strict`（见 `VERIFICATION.md`） |
| 多节点并发无数据竞争 | 进程内按目标路径 `std::mutex` 注册表 + 跨进程/共享文件系统 `flock`；TSan 干净；16 线程 × 5 轮 + 16 进程混跑 A/B 备份 | `testThreadConcurrency`、`testProcessConcurrency`（TSan 下跳过 fork 用例） |
| 不产生半恢复状态 | 全部记录先落入私有 staging，校验+密钥探针全部成功后才用**单次原子 symlink 替换**发布 `current`；失败 `abort()` 清理 staging，旧发布不动 | `testForgedChecksums` 原子性断言、`DirectoryRestoreSink` |

## 目录结构

```
src/lib/backup_integrity/
├── KeyBackupIntegrity.h      # 公共 C++ API（kbi::Guard / RestoreSink / Options / Report）
├── KeyBackupIntegrity.cpp    # 容器编解码、认证读取、链校验、Guard 实现
├── BackupCrypto.h             # 自包含 SHA-256/HMAC、常量时间比较、内存预算、POSIX 文件/锁工具
├── DirectoryRestoreSink.cpp  # 事务性目录 Sink：staging + 原子 symlink 发布 + 锁约定
├── kbi_tool.cpp              # 命令行：verify / restore / chain / backup-dir / backup-v1
├── CMakeLists.txt            # 独立构建，也被顶层 src/lib/CMakeLists.txt 以 add_subdirectory 引入
├── Makefile.am               # Autotools 集成（make check）
├── build_and_test.sh         # 一键配置/构建/测试
├── examples/
│   └── softhsm_token_example.cpp  # 对接 ObjectStore token 目录的示例
└── test/
    ├── TestFramework.h
    ├── BackupIntegrityTests.cpp   # 全部验收场景 + 并发 + 性能基准
    └── OpenSslKeyScenarios.cpp    # 可选：真实 RSA/EC 密钥恢复后可用性（KBI_WITH_OPENSSL）
```

## 备份容器格式（v2，当前版本）

所有整数小端。布局为“定长头 → 记录帧序列 → 结束标记 → 认证清单块”，
清单在文件尾部、其偏移记录在头部：

- 固定头 64 B：魔数 `KBIF`、`version=2`、`headerSize=64`、flags（bit0=增量）、
  authMode（0=无密钥 SHA-256，1=HMAC-SHA-256）、创建时间、`manifestLength`、
  `recordCount`、`totalPayload`、`manifestOffset`、保留位。
- 记录帧：`keyId(u64)`、`schemaVersion(u32)`、`keyType(u32)`、`flags(u32)`
  （bit0=删除墓碑）、`labelLen(u16)+label`、`payloadLen(u64)`、
  `payloadSha256[32]`、`payload`。
- 结束标记 8 B：`KBI-END!`；读取后偏移必须恰好等于 `manifestOffset`。
- 清单块：`u32 manifestLen` + 规范化清单字节 + `32 B` 认证标签。
  标签 = `HMAC-SHA256(key, 域分隔串 ‖ 64 B 头 ‖ 清单字节)`（无密钥时为
  SHA-256）。清单内逐记录保存身份与载荷摘要，并包含 `backupId`、
  `baseBackupId`、`baseDigest` 链信息。
- 读取方先按 `manifestOffset` 取清单并验证标签（伪造/错密钥立即
  `AuthenticationFailed`），再回卷流式校验每条记录的 SHA-256 与帧/清单
  一致性；任何长度越界、EOF、尾字节多余都返回明确错误码。
- `Report::fileSha256`（v2）即上述认证标签，增量备份的 `baseDigest`
  必须填前一容器的该值，`restoreChain` 逐段校验链绑定。

旧版 **v1**（`KBIV`，32 B 头，无密钥）：头 + 服务版本/标签 + 同样的记录帧 +
结束标记 + 对前缀整体的 SHA-256 尾部摘要。`writeLegacyV1Backup` 用于
复现旧密钥服务产物；`verify/restore/restoreChain` 可直接读取，混合链
“v1 全量 → v2 增量”受支持。

> 安全提示：无 `integrityKey` 的 v2 只提供完整性检测，不能防御“能重写整个
> 备份的攻击者”。生产环境必须由密钥服务注入受管密钥（例如由 token 主密钥
> / KEK 派生），并妥善保护该密钥。HMAC 比较使用常量时间实现。

## 快速开始

```bash
# 一键构建并运行全部验收测试（含 OpenSSL 真实密钥场景）
src/lib/backup_integrity/build_and_test.sh

# 或手动 CMake
cmake -S src/lib/backup_integrity -B /tmp/kbi-build -DKBI_BUILD_TESTS=ON
cmake --build /tmp/kbi-build -j
ctest --test-dir /tmp/kbi-build --output-on-failure
/tmp/kbi-build/backup_integrity_tests --bench-strict   # 1.2x 性能门限
```

命令行：

```bash
KEY_HEX=$(openssl rand -hex 32)
kbi_tool backup-dir <token-object-dir> backup.kbi --key-hex "$KEY_HEX" --id token-2026
kbi_tool verify      backup.kbi --key-hex "$KEY_HEX"
kbi_tool restore     backup.kbi --state-root /var/lib/softhsm/restore --key-hex "$KEY_HEX"
kbi_tool chain       base.kbi inc1.kbi inc2.kbi \
                     --state-root /var/lib/softhsm/restore --key-hex "$KEY_HEX"
kbi_tool backup-v1   <old-key-dir> legacy.kbi          # 生成旧版 v1 兼容备份
```

CLI 的 `restore/chain` 默认使用 `<state-root>/.kbi-restore.lock` 作为跨进程
锁路径；拒绝时退出码为 1，用法错误为 2，成功为 0，错误码与原因打印到
stderr（同时触发事件回调）。

## 密钥服务集成（C++）

```cpp
#include "softhsm/KeyBackupIntegrity.h"   // 安装后；树内为 "KeyBackupIntegrity.h"
using namespace kbi;

Options opt;
opt.integrityKey = masterKey;            // 32B 受管 HMAC 密钥
opt.maxMemoryBytes = 32u * 1024 * 1024; // 恢复内存硬上限
opt.eventSink = [](int code, const std::string& d){ auditLog(code, d); };
Guard guard(opt);

// 1) 备份：来源回调逐键提供 Record（大密钥也可在回调内流式填充）
Manifest m; m.backupId = "token-1"; m.keyCount = keys.size(); m.kind = BackupKind::Full;
size_t i = 0;
RecordSource src = [&](Record& r) -> bool {
    if (i == keys.size()) return false;
    fillRecordFromObjectStore(keys[i++], r);   // keyId/label/schemaVersion/payload
    return true;
};
std::array<uint8_t,32> tag;
Result wr = guard.writeBackup("/backup/token-1.kbi", m, src, &tag);

// 2) 恢复前校验（不改目标）
Report rep;
Result vr = guard.verify("/backup/token-1.kbi", &rep);

// 3) 恢复：参考 Sink 做“暂存 + 原子发布”，并可挂真实密钥可用性探针
KeyProbe probe = [](const RecordView& kv) -> Result {
    return softHsmCanParseAndUse(kv);        // 例如解析/解包该密钥对象
};
DirectoryRestoreSink sink("/var/lib/softhsm/tokens/restore-root", probe);
Result rr = guard.restore("/backup/token-1.kbi", sink, sink.lockPath());
// rr.ok() 时 sink.currentPath() 即新发布的完整密钥树；否则旧树原样保留
```

密钥服务也可以实现自己的 `RestoreSink`（直接写入 ObjectStore 的对象文件或
SQLite 后端），组件保证：进入 `acceptRecord` 的每条记录都已通过摘要与认证；
只有 `commit()` 被调用后状态才生效；任何失败都会 `abort()`。对于跨版本密钥
格式迁移，在自定义 Sink/`KeyProbe` 中按 `RecordView::schemaVersion` 转换即可
（测试中的 `MigratingSink` 与 OpenSSL 场景给出了可运行示例）。

SoftHSM 接入点建议：

- 文件对象后端（`src/lib/object_store/ObjectFile.cpp`、`OSToken.cpp`）：以
  token 目录下对象文件为记录载荷（示例 `examples/softhsm_token_example.cpp`
  可直接编译运行）；`keyId` 可映射对象 UUID 的稳定数值/或由服务维护映射表，
  `label` 保存相对路径/UUID。
- SQLite 后端（`DBToken.cpp`）：对数据库文件做一致性快照后作为单条/多条
  记录，或导出逻辑对象为记录；恢复时由服务在事务内导入，再由本组件做容器
  完整性与链校验。
- 多节点部署：共享文件系统上所有节点使用同一 `<state-root>/.kbi-restore.lock`
  （`flock` 语义覆盖 NFS/本地 POSIX FS）；若无共享文件系统，可在调用层把
  `lockPath` 替换为分布式锁（etcd/Redlock 等）的获取/释放包装，组件的
  `Guard::restore(..., lockPath)` 与 `RestoreSink` 生命周期保持不变。

## 并发与原子性模型

1. 进程内：按锁路径在 `MutexRegistry` 中取同一把 `std::mutex`，同进程多线程
   恢复同一状态根串行化；不同状态根互不阻塞。
2. 跨进程/多节点（共享 FS）：对 `<stateRoot>/.kbi-restore.lock` 加
   `flock(2)` 排他锁；`Options::blockingLock=false` 时抢锁失败立即返回
   `LockBusy`（可观测、可重试）。
3. 事务内：`DirectoryRestoreSink` 在 `releases/.staging-<pid>-<rand>/` 私有
   暂存全部记录；`beginRestore` 在持锁状态下清理崩溃残留 staging。
4. 发布：全部记录与探针成功后，staging 改名为 `releases/release-<pid>-<rand>`，
   再用 `rename(2)` 原子替换 `current` 符号链接并 fsync 目录。读者通过
   `current/...` 访问，永远只能看到“旧完整树”或“新完整树”。
5. 失败路径：任何校验/探针/写入错误都调用 `abort()` 删除 staging，`current`
   与已发布 release 不变；进程崩溃后残留 staging 由下次持锁恢复清理。

## 内存与性能

- 数据面流式分块（默认 64 KiB，可配且内部钳制在 4 KiB–1 MiB）；记录载荷
  仅在需要 `RestoreSink` 连续视图时按 `maxRecordBytes` 上限缓冲一条；清单
  缓冲受 `maxManifestBytes` 与 `maxMemoryBytes` 预算约束，超限返回
  `MemoryLimitExceeded`，不会按不可信长度分配。
- 性能基准（`backup_integrity_tests --bench-strict`，1000×16 KiB/轮，中位数）：
  组件恢复与“同等分帧+SHA+落盘”朴素实现比值约 0.99（多次运行 0.84–1.08），
  满足 ≤1.2×；详见 `VERIFICATION.md`。

## 构建集成

- 独立 CMake：见上。安装产物为
  `<prefix>/include/softhsm/KeyBackupIntegrity.h` 与
  `<prefix>/lib/softhsm/libsofthsm_backup_integrity.a`。
- 已接入 SoftHSM 顶层 CMake：`src/lib/CMakeLists.txt` 增加
  `add_subdirectory(backup_integrity)`；组件测试默认关闭
  （`-DKBI_BUILD_TESTS=ON` 单独开启），不影响平台 `BUILD_TESTING=OFF`
  的冒烟构建（已用 `cmake -S . -B /tmp/build-* -DBUILD_TESTING=OFF`
  全树构建验证）。
- 已接入 Autotools：`src/lib/Makefile.am` 的 `SUBDIRS` 与 `configure.ac`
  的 `AC_CONFIG_FILES` 增加该目录；`autogen.sh && ./configure &&
  make -C src/lib/backup_integrity check` 通过。

## 设计约束与非目标

- 组件负责**备份容器的完整性、真实性（HMAC）、版本链、有界资源与原子恢复
  事务**；密钥材料本身的加解密/格式迁移由密钥服务通过 `KeyProbe`/自定义
  `RestoreSink` 完成（组件不接触 KEK 以外的密钥语义）。
- v1 为兼容旧版的无密钥格式，仅提供完整性；新备份应使用 v2 + HMAC 密钥。
- 备份产物文件本身建议由服务以临时文件 + 原子 rename 落盘（`writeBackup`
  内部已如此处理），并对备份存储做访问控制与静态加密。

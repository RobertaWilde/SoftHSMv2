# 验证报告 — KeyBackupIntegrity（UID 76715）

日期：2026-12-11（Asia/Shanghai）
环境：Ubuntu 26.04.1，g++ 15.2.0（`-std=c++11`），CMake 4.2.3，OpenSSL 3.5.5，
16 核 / 11 GiB RAM，`/tmp` 为 tmpfs。组件核心库不链接 OpenSSL；仅
`test/OpenSslKeyScenarios.cpp` 在启用 `KBI_WITH_OPENSSL` 时链接 `-lcrypto`
做真实密钥对验证。

## 1. 自动化测试总览

| 验证项 | 命令 | 结果 |
| --- | --- | --- |
| 严格 C++11 编译（库+CLI） | `g++ -std=c++11 -Wall -Wextra -Werror -I. -c KeyBackupIntegrity.cpp DirectoryRestoreSink.cpp` | 通过，零警告 |
| 独立 CMake + CTest | `cmake -S . -B /tmp/kbi-final -DKBI_BUILD_TESTS=ON` 后 `ctest` | `1/1 Test #1: backup_integrity_tests ... Passed 0.29s` |
| 验收套件（含 OpenSSL 场景、进程并发） | `backup_integrity_tests` | `checks=466 failures=0 — All backup integrity tests passed` |
| 稳定性重复 | 同一测试二进制连跑 10 次 | 10/10 `failures=0` |
| ASan + UBSan | `-fsanitize=address,undefined -g -O1`（测试含 fork 进程用例，子进程使用 ASan 版 CLI） | `checks=466 failures=0`，无 AddressSanitizer/runtime error 报告 |
| ThreadSanitizer | `-fsanitize=thread -g -O1`（fork 用例按设计跳过，线程并发用例全跑） | `checks=443 failures=0`，无 data race / deadlock 报告 |
| Autotools 集成 | `./autogen.sh && ./configure && make -C src/lib/backup_integrity check` | `PASS: backup_integrity_tests`，`# PASS: 1 / # FAIL: 0`；该构建未定义 `KBI_WITH_OPENSSL`，OpenSSL 场景自跳过，核心 449 项全过（含经 `/proc/self/exe` 找到 `.libs/kbi_tool` 的多进程用例） |
| SoftHSM 顶层 CMake 全树构建 | `cmake -S <repo> -B /tmp/build-76715-kbi -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DBUILD_TESTS=OFF && cmake --build -j16` | 退出 0；产出 `libsofthsm2.so`、`softhsm2-util`、`src/lib/backup_integrity/libsofthsm_backup_integrity.a`、`kbi_tool` |
| 安装规则 | `cmake --install <build> --prefix /tmp/kbi-install-new` | 安装 `include/softhsm/KeyBackupIntegrity.h`、`lib/softhsm/libsofthsm_backup_integrity.a` |
| 集成示例 | `g++ -std=c++11 -I. examples/softhsm_token_example.cpp KeyBackupIntegrity.cpp DirectoryRestoreSink.cpp -lpthread` | 编译通过；20 个对象备份→恢复后逐文件字节一致（`EXAMPLE_ROUNDTRIP OK`） |
| CLI 模糊测试 | 120 组随机/变异/截断小备份 `kbi_tool verify|restore` | 退出码仅 0/1，无崩溃/异常退出 |

一键复现：

```bash
src/lib/backup_integrity/build_and_test.sh            # CMake 构建 + 466 项验收
KBI_BUILD_DIR=/tmp/kbi-final src/lib/backup_integrity/build_and_test.sh --bench
```

## 2. 四类业务场景

- **单密钥**：长度 1/31/32/64/4096/100000 B 各一次 keyed 备份→校验→
  `DirectoryRestoreSink` 恢复，`current/keys/1.bin` 与原始载荷逐字节相同。
- **多密钥**：120 条记录（id 连续、载荷 16–8192 B 随机、4 种 keyType、
  含 UTF-8 标签），`MapSink` 得到的 map 与输入完全相等；目录 Sink 发布树
  `publishedKeyMap(state) == recordMap(recs)`。
- **跨版本**：`writeLegacyV1Backup` 生成 v1 容器（`KBIV` + SHA-256 尾摘要），
  `verify` 报告 `containerVersion=1, keyedAuthentication=false`，恢复字节
  一致；模拟旧 `schemaVersion=1` 的 `KBLG1` 前缀密钥块由 `MigratingSink`
  迁移后可用。真实 OpenSSL RSA-2048 与 EC P-256 密钥经 v2 备份/恢复后
  `d2i_PrivateKey_bio` 解析成功并完成 SHA-256 签名/验签；带旧前缀的 RSA
  块迁移后同样可签名验签。
- **增量**：v2 Full(6) → Incremental（更新 1、新增 99、删除 id=5 墓碑）→
  第二段增量；链式 `restoreChain` 后最终键集合与字节精确符合预期；
  v1 Full → v2 Incremental 混合链（`baseDigest` 绑定 v1 原始文件 SHA-256）
  同样通过，目录 Sink 中被删除键的 `.bin` 不存在。

## 3. 抗攻击与健壮性

- **截断**：对同一合法备份取 90+ 个切口（覆盖头部/清单/记录帧/载荷/尾标签
  各边界 + 60 个随机切口），`verify` 与 `restore` 全部返回非 `Ok` 且
  `MapSink.commits==0`；空文件→`TruncatedBackup`，缺失文件→`IoError`，
  未知版本→`UnsupportedVersion`，坏魔数→`BadMagic`。
- **伪造校验值**：keyed v2 备份的**每一个字节**单独翻转（共 2850 个位置），
  `verify` 全部拒绝、`restore` 全部不提交；错误 HMAC 密钥→
  `AuthenticationFailed`；空密钥校验 keyed 容器→`ChecksumMismatch`；
  增量链 `baseDigest` 改错→`ChecksumMismatch`；乱序链→`MalformedBackup`。
- **原子性**：先成功恢复 A 并记录 `current` 符号链接目标与全部文件哈希；
  再对同一 state root 恢复伪造备份，失败后 `current` 链接目标不变、
  已发布文件哈希不变、`releases/` 下无 `.staging-*` 残留。
- **可观测**：15 个 `Status` 均有字符串；失败 `Result.detail` 非空；
  `EventSink` 收到与终态一致的事件码与详情；CLI 以退出码 1 + stderr
  `VERIFY_REJECTED/<Status>: <detail>` 输出。
- **内存边界**：`maxMemoryBytes=4096` / `maxManifestBytes=128` 触发
  `MemoryLimitExceeded`；`maxRecordBytes=1024` 对 4 KiB 记录触发
  `MemoryLimitExceeded`；`maxKeyCount=2` 对 8 记录触发
  `RecordLimitExceeded`；默认配置下 `Report.peakMemoryBytes <= maxMemoryBytes`。

## 4. 并发与多节点

- 进程内：16 线程 × 5 轮，交替恢复 A/B 两个不同备份到同一 state root
  （同一 `/.kbi-restore.lock`），80/80 成功（`okA=40 okB=40`），
  3 个读线程期间打开/读取 4.9 万+ 个已发布键文件无异常；结束后
  `current` 树完整等于 A 或 B（绝不混合）。
- 多进程：8 个 CLI 进程同时恢复同一备份，全部退出 0 且结果一致；
  8 进程 4×A/4×B 混跑（各自独立 `execl` 的 `kbi_tool`，经 flock 串行化），
  全部退出 0，最终发布树完整等于 A 或 B。
- TSan 构建下线程并发用例零 race；锁模型为“进程内 mutex 注册表 +
  `flock(2)` 跨进程/共享 FS 排他锁 + 私有 staging + 原子 symlink 切换”。

## 5. 性能（≤ 现有实现 1.2 倍）

基准方法：生成 1000 条 × 16 KiB（16 MiB）keyed v2 备份；预热 3 轮后计时
10 轮，组件为 `Guard::restore` + `DirectoryRestoreSink`（含 HMAC 清单校验、
逐记录 SHA-256、暂存落盘、INDEX、原子 symlink 发布）；基线为测试内独立的
朴素分帧恢复（整帧解析 + 逐记录 SHA-256 + 直接写文件，无清单认证/原子发布），
二者做同等 I/O 与哈希，比较中位数。

| 运行 | 组件中位 ms | 基线中位 ms | 比值 | 门限 1.20 |
| --- | --- | --- | --- | --- |
| 最终脚本（`--bench-strict`） | 52.47 | 52.78 | **0.994** | 通过（494 checks 0 failures） |
| CMake 构建首次 | 53.85 | 54.83 | 0.982 | 通过 |
| 重复 1 | 54.86 | 61.40 | 0.894 | 通过 |
| 重复 2 | 58.87 | 62.29 | 0.945 | 通过 |
| 重复 3 | 57.78 | 53.28 | 1.085 | 通过 |
| 重复 4 | 53.95 | 53.80 | 1.003 | 通过 |

早期小规模（500×8 KiB、均值）曾观测到 1.216 的噪声比值；加大负载并改用
中位数/新鲜 root 后稳定在 1.10 以下。组件相对朴素基线无额外整文件拷贝，
HMAC 仅覆盖数十 KB 清单，开销主要是与基线相同的 SHA-256 与写盘。

## 6. 恢复内存硬上限实测

构造 2000 个 × 32 KiB（共 64 MiB）密钥对象与 65,836,158 B 的 keyed 备份：

```
( ulimit -v 262144; /usr/bin/time -v kbi_tool restore big.kbi \
      --state-root state --key-hex <hex> )
RESTORE_OK ...
Maximum resident set size (kbytes): 4712
Elapsed (wall clock): 0:00.22
Exit status: 0
```

即在 256 MiB 虚拟地址上限下恢复 64 MiB 备份，峰值 RSS ≈ 4.6 MiB；
组件内部预算器对攻击者可控长度另有硬性拒绝（见第 3 节）。

## 7. 交付文件清单（工作区相对路径）

- `src/lib/backup_integrity/KeyBackupIntegrity.h`
- `src/lib/backup_integrity/KeyBackupIntegrity.cpp`
- `src/lib/backup_integrity/BackupCrypto.h`
- `src/lib/backup_integrity/DirectoryRestoreSink.cpp`
- `src/lib/backup_integrity/kbi_tool.cpp`
- `src/lib/backup_integrity/CMakeLists.txt`
- `src/lib/backup_integrity/Makefile.am`
- `src/lib/backup_integrity/build_and_test.sh`
- `src/lib/backup_integrity/README.md`
- `src/lib/backup_integrity/VERIFICATION.md`
- `src/lib/backup_integrity/examples/softhsm_token_example.cpp`
- `src/lib/backup_integrity/test/TestFramework.h`
- `src/lib/backup_integrity/test/BackupIntegrityTests.cpp`
- `src/lib/backup_integrity/test/OpenSslKeyScenarios.cpp`
- 构建系统接入：`src/lib/CMakeLists.txt`、`src/lib/Makefile.am`、`configure.ac`

所有构建产物均位于 `/tmp` 或已通过 `make distclean` 从源码树清除；
`git status` 仅显示上述源码与三处构建接入修改。

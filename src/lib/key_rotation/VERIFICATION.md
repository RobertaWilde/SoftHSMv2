# 验证报告 — KeyRotation（UID 82213）

日期：2026-12-12（Asia/Shanghai）
环境：Ubuntu 26.04，GCC 15.2，CMake 4.2，16 核。

## 自动化结果

| 验证项 | 命令 | 结果 |
| --- | --- | --- |
| 严格编译 | `g++ -std=c++11 -Wall -Wextra -Werror -pedantic ...` | 通过，零警告 |
| 独立 CMake + CTest | `cmake -S src/lib/key_rotation -B <build> -DBUILD_TESTS=ON` | `1/1 Passed` |
| 验收测试 | `key_rotation_tests` | `681 checks, 0 failures` |
| 重复稳定性 | 验收测试连续 20 轮 | 20/20 通过 |
| ASan + UBSan | 同套验收测试 | 通过，无报告 |
| TSan | 同套验收测试（含线程与进程并发） | 通过，无 data race 报告 |
| 全树 CMake | `cmake -S . -B <build> -DBUILD_TESTS=OFF` + 全量构建 | 通过 |
| Autotools | `autoreconf -fi`、`configure --disable-p11-kit`、`make -C src/lib/key_rotation check` | `PASS: key_rotation_tests` |
| CLI 冒烟 | `init` → `verify` → `read` → `cmp` → `list` | 通过 |

当前测试共 681 个断言检查，覆盖：

- SHA-256 标准向量（空串、`abc`、多块输入）；
- 空快照与多键快照完整往返；
- 发布前验签探针失败不切换 `CURRENT`；
- expected generation 冲突不覆盖获胜版本；
- 重复 ID、单键超限在提交前拒绝；
- 1 ms 预算下超时轮换不发布；
- 100 次连续轮换，每次读取都必须完整属于 A 或 B，不能混合；
- 4 个读者与 1 个写者并发，读者观察到 700–1100 次完整快照；
- 8 个写线程 × 10 次轮换串行成功；
- 6 个进程 × 5 次轮换跨进程串行成功；
- 1 个写者副本进程连续 50 次轮换，另 1 个读者副本进程持续读取，0 次混合；
- 键文件篡改返回 `IntegrityFailure` 且不返回部分键集；
- 清单篡改返回 `CorruptState`；
- 正常轮换后无 staging 残留，所有 generation 可枚举。

## 百次轮换时延

每轮 12 个键，启用默认持久化 `fsync`。测试逐轮记录组件返回的
`latencyMicros`，并强制断言 `<= 200000 us`。

20 轮重复测试中观测到的单次最大时延为 **679 us**；最终冒烟轮次为
**780 us**。整体观测范围约 330–780 us，远低于 200 ms 门限。

## 并发与原子性观察

- 读者读取期间不使用排他锁，因此不会被轮换阻塞；`CURRENT` 切换是单次
  `rename(2)`。
- 并发读者在 100 次写轮换期间执行了数百到上千次读取，0 次混合、0 次读取
  失败。
- 进程内并发由规范化状态根对应的共享 `timed_mutex` 串行化；跨进程由同一
  `.rotation.lock` 上的 `flock(LOCK_EX)` 串行化。
- 失败轮换、预算超限和验证拒绝测试均确认 `CURRENT` 仍指向旧 generation。

## 构建接入

- `src/lib/CMakeLists.txt` 增加 `add_subdirectory(key_rotation)`；
- `src/lib/Makefile.am` 增加 `key_rotation` 子目录；
- `configure.ac` 增加组件及其测试的 `Makefile` 输出；
- 组件安装头文件 `<prefix>/include/softhsm/KeyRotation.h`，库和 CLI 分别
  安装到 SoftHSM 库目录与 `bin`。

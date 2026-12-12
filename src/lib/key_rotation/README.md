# KeyRotation — 多副本密钥原子轮换组件

面向 SoftHSM 密钥服务的轮换组件。它解决的核心问题是：旧实现把每个密钥
对象独立落盘，轮换时“删旧键 / 写新键”之间存在可见窗口，不同副本和并发
请求可能分别看到一半旧键、一半新键，最终表现为部分请求验签失败。

本组件把一次轮换变成**一个不可变快照的原子发布**。读者只可能看到完整的
旧版本或完整的新版本，不存在混合状态。

## 需求对照

| 要求 | 实现 |
| --- | --- |
| 多副本原子生效 | 新版本完整写入后，用一次 `rename(2)` 原子替换 `CURRENT` 符号链接 |
| 轮换时延 ≤ 200 ms | 默认端到端预算 200 ms，锁等待、落盘、预发布验证共用该截止时间；超时在发布前回滚 |
| 失败可回滚 | 未发布失败直接丢弃 staging；发布后持久化失败补偿切回旧 `CURRENT`；另提供显式 `rollback()` |
| 并发轮换无竞争 | 进程内按规范化路径复用同一把 `std::timed_mutex`；跨进程/副本用 `flock(2)` 排他锁；可选 expected-generation CAS |
| 连续一百次轮换无混合 | 每个版本目录不可变，旧版本保留，读者在一次读取内只绑定一个版本；测试覆盖 100 次连续轮换和 4 读者并发 |

## 存储模型

```text
<stateRoot>/
├── CURRENT                     # 符号链接：generations/<active-generation>
├── .rotation.lock              # 跨进程 flock 排他锁
└── generations/
    ├── g-<random>-<seq>/       # 已发布、不可变
    │   ├── manifest.bin
    │   └── keys/
    │       ├── 00000000.key
    │       └── ...
    └── g-<random>-<seq>/       # 下一次轮换的新版本
```

`manifest.bin` 包含格式版本、generation、父 generation、revision、创建时间、
键数量、总字节数，以及每个键的 ID/类型/标签/版本/长度/SHA-256。清单尾部
再带整体 SHA-256。读取时先校验清单，再逐键校验长度与摘要；任一失败都返回
`CorruptState` 或 `IntegrityFailure`，不会返回部分键集。

### 发布流程

1. 获取进程内锁和共享存储上的 `flock` 排他锁。
2. 校验 expected generation，可选的 CAS 防止覆盖别人刚完成的轮换。
3. 在 `generations/.staging-*` 写入全部键文件和清单；文件权限 `0600`。
4. 可选调用密钥服务的 `validator`，例如对新键执行真实签名/验签探针。
5. `fsync` 所有文件和目录，再把 staging 原子 `rename` 为正式 generation。
6. 创建临时符号链接并 `rename` 覆盖 `CURRENT`；这一步是唯一提交点。
7. `fsync` 状态根。若失败，补偿切回旧 generation 并返回错误。

### 读取语义

读者只读取一次 `CURRENT`，随后从该 generation 读取清单与键。发布过程不会
修改旧 generation，因此即使 `CURRENT` 在读取期间切换，本次读取仍是旧版本的
完整快照。读取不加排他锁，不会阻塞轮换。

## 失败与回滚

| 失败位置 | 可见状态 | 处理 |
| --- | --- | --- |
| 锁等待超时 / 预算耗尽 | 旧版本 | 不创建可见版本 |
| 参数、重复 ID、超限 | 旧版本 | 提交前拒绝 |
| `validator` 拒绝 | 旧版本 | 删除 staging，返回 `ValidationRejected` |
| 写键、写清单、fsync、rename 失败 | 旧版本 | 删除 staging/孤立 generation |
| `CURRENT` 的 `rename` 前崩溃 | 旧版本 | 新 generation 最多成为不可达孤儿 |
| `CURRENT` 的 `rename` 后崩溃 | 旧或新版本 | 两者都是完整快照，不存在混合 |
| 发布后根目录 fsync 失败 | 已补偿回旧版本 | 返回 `IoError` |
| 读取时文件被篡改/截断 | 不返回数据 | 返回 `IntegrityFailure` |

显式回滚会先完整校验目标 generation，确认可用后才切换 `CURRENT`。默认保留
所有 generation，因此已拿到旧快照的请求不会被中途删文件。

## C++ API

安装后头文件为 `<softhsm/KeyRotation.h>`，树内为
`src/lib/key_rotation/KeyRotation.h`。

```cpp
#include <softhsm/KeyRotation.h>

using namespace softhsm::keyrotation;

Options options;
options.stateRoot = "/var/lib/key-service/rotation";
options.maxRotationLatency = std::chrono::milliseconds(200);
options.validator = [](const std::vector<KeyRecord>& candidate,
                       std::string& detail) {
    // 在发布前用候选键做真实签名/验签或 PKCS#11 可用性探针。
    if (!probeAllKeys(candidate))
    {
        detail = "candidate key probe failed";
        return false;
    }
    return true;
};

Manager manager(options);

// 读取当前完整快照；失败时 keys 不会被部分填充。
ReadResult current = manager.read();
if (!current.ok())
{
    fail(current.status, current.detail);
}

// 构造下一代完整键集，并以当前 generation 做 CAS。
std::vector<KeyRecord> next = buildNextKeySet(current.keys);
Result rotated = manager.rotate(next, current.generation);
if (!rotated.ok())
{
    fail(rotated.status, rotated.detail);
}

// 最近一次轮换失败或业务需要时，可原子回退到父版本。
Result reverted = manager.rollback();
```

`KeyRecord.payload` 是服务定义的密钥材料或包装后的密钥块。组件不解释其
密码学语义；密钥服务应传入已加密/已包装的数据，或在 `validator` 中完成
解析与可用性验证。

### 与 SoftHSM 文件令牌对接

1. 把令牌目录中的 `token.object` 与全部 `*.object` 映射为 `KeyRecord`，
   `id` 使用对象文件名，`payload` 使用完整对象文件内容。
2. `Manager::rotate()` 发布整套对象集合。
3. 副本处理请求前调用 `Manager::read()`，或通过配置把令牌目录指向
   `<stateRoot>/CURRENT`，确保整个请求生命周期只使用一个 generation。

CLI 已自动忽略 `generation` 和 `*.lock`，因此可以直接把文件后端令牌目录
作为 `--source`。

## CLI

```bash
# 初始化空快照
key_rotation_tool init --root /var/lib/key-service/rotation

# 从完整令牌目录发布下一代
key_rotation_tool rotate \
  --root /var/lib/key-service/rotation \
  --source /var/lib/softhsm/tokens/<token> \
  --expected "$(key_rotation_tool current --root /var/lib/key-service/rotation \
                 | sed -n 's/.*generation=\([^ ]*\).*/\1/p')"

# 校验、读取、列出、回滚
key_rotation_tool verify --root /var/lib/key-service/rotation
key_rotation_tool read --root /var/lib/key-service/rotation --output /tmp/snapshot
key_rotation_tool list --root /var/lib/key-service/rotation
key_rotation_tool rollback --root /var/lib/key-service/rotation
```

退出码：`0` 成功，`1` 校验/IO/冲突失败，`2` 用法错误。失败原因会输出
`Status: detail (latency_us=...)`。

## 构建与测试

```bash
# 独立构建
cmake -S src/lib/key_rotation -B /tmp/key-rotation-build \
      -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build /tmp/key-rotation-build -j
ctest --test-dir /tmp/key-rotation-build --output-on-failure

# 全树构建
cmake -S . -B /tmp/softhsm-build -DBUILD_TESTS=OFF
cmake --build /tmp/softhsm-build -j
```

测试覆盖 SHA-256 向量、完整快照往返、验证失败回滚、CAS 冲突、超时回滚、
100 次连续轮换、4 读者/1 写者并发、8 写者进程内并发、6 进程跨进程并发、
键文件与清单篡改检测，以及 generation 保留和 staging 清理。

## 部署前提与边界

- `stateRoot` 必须是所有副本共享的同一 POSIX 文件系统，并支持原子
  `rename(2)`、符号链接和 `flock(2)` 语义。若各副本使用彼此独立的本地盘，
  本组件不能替代共识协议；应把 `stateRoot` 放在共享存储，或在调用层用
  分布式锁/协调服务串行化轮换。
- 建议状态根权限为 `0700`，仅密钥服务账号可读写。组件创建的新文件为
  `0600`，但不会修改已存在根目录的权限。
- 清单摘要用于检测损坏和混合，不是针对能任意重写存储的攻击者的认证。
  需要防伪造时，应在外层对 manifest 或整个 generation 做 HMAC/签名，或把
  根目录置于受控存储。
- 默认保留全部 generation，优先保证已打开请求的稳定性。需要回收磁盘时，
  应在确认不再有旧版本读者后，由运维工具清理不可达 generation。
- `validator` 由密钥服务实现，应遵守 `maxRotationLatency` 预算；组件会在它
  返回后再次检查预算，超预算不会发布。

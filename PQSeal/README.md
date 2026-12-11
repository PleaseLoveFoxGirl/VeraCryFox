# PQSeal

PQSeal 是一个 Linux/POSIX 与 Windows x64 命令行工具及 C11 核心库，用 **X25519＋ML-KEM-768 混合密钥建立** 和 **AES-256-GCM 分块认证加密** 保护文件。私钥文件由 scrypt 派生密钥后再加密。

当前版本：`0.1.0`。这是经过本地回归和 Sanitizer 验证的工程版本，**尚未经过独立安全审计、形式化证明或合规认证**。

## 功能

- 标准 ML-KEM-768（不是旧 Kyber 格式）与 X25519 共享秘密经 HKDF-SHA256 组合。
- 64 KiB 分块，内存占用不随文件大小增长；支持空文件和跨块文件。
- 每块绑定完整容器头、块序号、明文长度和 final 标志。
- 拒绝错误密码、错误接收者、篡改、截断、尾随数据、块重放/重排及非法长度。
- 私钥使用 scrypt（N=131072，r=8，p=1）和 AES-256-GCM 保存，权限为 `0600`。
- 密码默认无回显交互输入；自动化仅从文件描述符读取，不接受密码命令行参数。
- 输出默认不覆盖。POSIX 写临时文件、`fsync` 后通过同目录硬链接原子发布；Windows 使用不带替换标志的 `MoveFileEx` 原子发布；失败删除临时输出。
- POSIX 输入、密钥和输出路径拒绝非普通文件及符号链接；密钥读取有严格大小上限。Windows 使用 CRT 普通文件检查，尚未实现重解析点防护。

## 构建

要求：Linux/POSIX、C11 编译器、CMake ≥3.16、Ninja、Git、OpenSSL ≥3.0、Python 3（测试）。

一条命令构建固定提交版本的 liboqs、PQSeal 并运行测试：

```sh
./scripts/bootstrap.sh
```

脚本将依赖放在项目 `.deps/`，不需要 root。也可使用已有依赖：

```sh
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DOQS_ROOT=/path/to/oqs-install
cmake --build build -j2
ctest --test-dir build --output-on-failure -j1
```

固定的 liboqs 提交：`94b421ebb82405c843dba4e9aa521a56ee5a333d`（0.14.0）。构建脚本会核对实际提交，不以浮动分支作为复现依据。

## 使用

```sh
# 生成 alice.pub 和 alice.sec；交互输入并确认密码
./build/pqseal keygen --out-prefix alice

# 只需要接收者的公钥即可加密
./build/pqseal seal --recipient alice.pub report.pdf report.pqs

# 使用私钥解密；已有 restored.pdf 时拒绝覆盖
./build/pqseal open --identity alice.sec report.pqs restored.pdf
```

自动化示例（密码来自受保护的环境变量，不进入进程参数）：

```sh
printf '%s\n' "$DEPLOY_PASSPHRASE" | \
  ./build/pqseal open --identity alice.sec --passphrase-fd 0 report.pqs restored.pdf
```

不要把真实密码直接写入命令、脚本、日志或 shell 历史。`--passphrase-fd` 接受单个十进制描述符；读取第一行并移除 LF/CRLF。

## 容器规范

所有整数均为大端。`PQSEAL_HEADER_SIZE = 1172`。

| 偏移 | 长度 | 含义 |
|---:|---:|---|
| 0 | 8 | `PQSEAL1\0` |
| 8 | 2 | 版本，当前为 1 |
| 10 | 2 | 算法套件，当前为 1 |
| 12 | 4 | 分块明文长度，固定 65536 |
| 16 | 8 | 明文总长度 |
| 24 | 16 | HKDF 随机盐 |
| 40 | 12 | AES-GCM 基础 nonce |
| 52 | 32 | 临时 X25519 公钥 |
| 84 | 1088 | ML-KEM-768 密文 |

密钥建立输入为 `X25519_shared || ML_KEM_shared`。HKDF 使用随机盐、算法域分离字符串及完整头部作为 info。每块 AES-GCM 的 AAD 为：

```text
完整1172字节头部 || uint64块序号 || uint32明文块长 || uint8 final
```

nonce 由基础 nonce 与块序号低 32 位异或得到。每块附 16 字节认证标签。空文件也包含一个经认证的 final 空块。

### 密钥文件

- 公钥：8 字节 `PQPUB001`＋32 字节 X25519 公钥＋1184 字节 ML-KEM 公钥，共 1224 字节。
- 私钥明文：32 字节 X25519 私钥＋2400 字节标准 ML-KEM 私钥，共 2432 字节。
- 私钥容器：8 字节 `PQSEC001`、scrypt 参数、16 字节盐、12 字节 nonce、2432 字节密文和 16 字节标签，共 2496 字节。

这里的格式是本项目新增的工程格式，不冒充 OpenSSL、CMS 或 age 的兼容格式；版本升级不会静默解释为其它套件。

## 安全边界

- **接收者加密，不是发送者签名。** 任何持有公钥的人都能生成密文；AES-GCM 标签证明密钥持有与完整性，不证明现实身份。
- 混合结构同时输入经典和后量子共享秘密，避免只依赖其中一条路径；这不构成完整协议的形式化安全证明。
- 私钥密码只保护静态私钥，不是文件密码。忘记密码无法恢复私钥。
- 接收者私钥泄露会暴露其可解密的历史密文；本版本不提供身份撤销、硬件密钥或阈值解密。
- 已认证前缀先写临时文件，完整文件验证成功后才发布。临时文件权限为 `0600`，失败会清理；同账户恶意进程仍属于本机威胁边界之外。
- 当前实现依赖 OpenSSL/liboqs 的算法与平台安全属性。本项目自身没有侧信道、故障注入或长期模糊测试结论。
- 原子发布避免覆盖目标，但未承诺掉电后的目录项持久性；当前没有对父目录执行 `fsync`。

## 已执行验证

2026-12-08，在 GCC 11.4、OpenSSL 3.0.2、上述 liboqs 固定提交上实际执行：

- Release 严格警告构建：`-Wall -Wextra -Wpedantic -Werror -Wshadow -Wformat=2`。
- 单元测试：整数编码、公开尺寸合同、原子写入与禁止覆盖。
- 集成往返：0、1、65535、65536、65537、300123 字节。
- 头部、密文和标签共 11 个指定位置篡改，全部拒绝且没有发布输出。
- 截断、尾随、相邻块交换、错误密码、错误接收者、已有目标保护，全部符合预期。
- 固定种子 12 次随机单比特变异，全部拒绝。
- 同一集成套件在 AddressSanitizer＋UndefinedBehaviorSanitizer＋LeakSanitizer 下通过。
- GCC `-fanalyzer` 全量路径分析通过；其发现的输出关闭短路径资源泄漏已修复，并重新通过上述全部回归。

这些是工程测试证据，不等于第三方审计或“绝对安全”。

## 与既有源码的关系

工程约束参考了合作仓库 `lib_math_security` 的认证头部、显式长度、失败关闭和原子文件适配经验，以及 `cipherext-toolkit` 的密码输入和默认不覆盖原则。PQSeal **没有链接实验性自研密码算法作为安全核心**；标准密码运算由 OpenSSL 与 liboqs 提供。这样保留既有项目的可复用工程成果，同时避免把研究原型误包装成经过验证的密码标准。

## 后续工作

- Windows 原生文件语义与 MSVC 构建。
- 公钥指纹、密钥说明和签名发布清单。
- 公开测试向量、持续模糊测试和独立跨实现互操作。
- 大文件并发性能基准、父目录持久化选项和外部安全审计。

## 许可

MIT，见 [LICENSE](LICENSE)。OpenSSL 与 liboqs 分别保留其上游许可。

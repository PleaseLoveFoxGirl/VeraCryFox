# VeraCryFox

VeraCryFox 是从 CipherExt 工程中抽出的**完全自研**部分：`math/lifox` 与 `security/lifox` 保持 math / security 命名，提供可被 Tkinter 直接调用的原生密码与数学内核。与第三方参考实现（mbedtls、openssl、wolfssl、liboqs、mlpack 等）严格分离，本目录不包含任何上游源码。

## 目录

```
math/lifox/       SHA-256、ChaCha20、GF(2)、PFR 定点能量、Thue–Morse、簇突变、正则性摘要、子集采样、TC 组合器
security/lifox/   Poly1305、AEAD、异态加密、签名、完整性、C API（lifox_capi.c）与构建脚本
cipherext/        ctypes 绑定、随机擦除、可否认隐藏卷
tests/            集成检查与双平台日志
demo_gui.py       三页演示界面（安全擦除 / 隐藏卷 / 内核自检）
```

## 构建与运行

```sh
python security/lifox/build.py      # 生成 cipherext/_lifox_security.dll 或 .so
python tests/test_lifox_integration.py
python demo_gui.py
```

Windows 需 MinGW gcc 与 `-ladvapi32`（脚本已处理）；Unix 使用 gcc/clang。

## 设计映射

| 前沿方向 | 落地机制 |
| --- | --- |
| 矩阵乘法复杂度 | GF(2) 64×64 分块线性层 |
| 多项式 Freiman–Ruzsa | 字节直方图加法能量（8.24 定点）健康检查 |
| 非周期铺砌 | Thue–Morse 非周期调度字 |
| 正则性结构 | MMR + 综合征完整性摘要与损伤定位 |
| 可积概率（采样） | reservoir 子集采样 |
| 可积概率（分块组合） | 簇突变密钥调度 |
| 簇代数 | y 变量突变与派生 |
| 拓扑循环同调 TC | 循环迹组合器哈希 |

## 三个界面页

| 页面 | 功能 | 验证 |
| --- | --- | --- |
| 安全擦除 | 1–32 遍 OS 随机数覆写，每块写入前 PFR 校验，fsync 后截断 | 报告含大小、遍数、校验块数、耗时 |
| 隐藏卷 | 载体=盐+AEAD 密文+随机填充；隐藏偏移由密码派生；双密码分别打开隐藏/外层 | 隐藏/外层内容各自正确，错误密码认证失败，载体通过 PFR |
| 内核自检 | 自检、AEAD、PFR 随机/结构判别、完整性与损伤定位 | JSON 结果，含损伤偏移 |

## 验证结果

| 项目 | Windows（MinGW gcc 13.2） | Linux（Debian 12 / gcc 12.2） |
| --- | --- | --- |
| 原生核心构建 | 通过 | 通过 |
| 集成检查 | 15/15 PASS | 15/15 PASS |
| GUI | 构造并运行通过 | 模块导入通过（python3-tk） |

检查覆盖：原生自检、AEAD 回环与篡改拒绝、PFR 随机接受/结构拒绝、完整性完好/损伤定位、擦除截断、隐藏卷创建与双密码打开、错误密码拒绝、GUI 导入。

### Windows 日志

```text
PASS native core available
PASS selftest
PASS aead roundtrip
PASS aead tamper rejected
PASS pfr random accepted
PASS pfr structured rejected
PASS integrity intact
PASS integrity damage located (offset=8192)
PASS wipe truncates
PASS hidden volume created
PASS carrier passes PFR
PASS hidden payload recovered
PASS outer payload recovered
PASS wrong password rejected
PASS gui module imports

ALL CHECKS PASSED
```

### Linux 日志

```text
PASS native core available
PASS selftest
PASS aead roundtrip
PASS aead tamper rejected
PASS pfr random accepted
PASS pfr structured rejected
PASS integrity intact
PASS integrity damage located (offset=8192)
PASS wipe truncates
PASS hidden volume created
PASS carrier passes PFR
PASS hidden payload recovered
PASS outer payload recovered
PASS wrong password rejected
PASS gui module imports

ALL CHECKS PASSED
```

## 边界

- Lifox 签名为 WOTS+/Merkle 演示实现，生产签名应使用 Ed25519 等成熟方案。
- 隐藏卷为容器级可否认存储，不等同于分区级隐藏卷。
- SSD 因磨损均衡与写放大，随机覆写不保证物理残留清除。
- 本目录不修改 VeraCrypt 原生卷驱动与挂载路径。

# Meridian Public · 密码学存证核验套件与投资人门户设计

[English](README.md) | 简体中文

**Meridian** 是一套面向跨市场中性收益追踪的零托管透明审计与投资人展示平台。

本公开仓库收录 Meridian 除核心交易策略与私密参数之外的**开源工程基础设施**：

| 模块 | 路径 | 说明 |
|---|---|---|
| **离线存证核验器** | `crates/meridian-verify` | 零外部依赖纯 Rust 实现的 FIPS-180-4 SHA-256 / HMAC 工具，任何第三方均可在离线环境下独立复算并核验 `composite_proof_sha256` 审计指纹。 |
| **存证与压力测试规范** | `docs/PROOF_SPEC.md` | 字节级账本指纹拼接规则与滑点/延迟折价压力测试公开公式。 |
| **架构与工程红线** | `docs/ARCHITECTURE.md`, `docs/CI_GUARDRAILS.md` | 零托管只读平台架构及单文件 <= 500 行、零警告 CI 规范。 |
| **投资人门户设计系统** | `portal-demo/index.html` | 零 CDN、中英双语的轻量投资人首页演示（纯模拟示例数据）。 |

## 快速离线验真

```bash
cargo test --workspace
cargo run -p meridian-verify -- /path/to/run_dir --expected-composite <64位SHA256>
```

## 线上公开展示

- 公开门户与透明审计入口：**https://515858.xyz**
  - `/proof` — SHA-256 账本完整性指纹
  - `/realism` — 执行真实度与滑点折价压力测试
  - `/tearsheet` — 双语可打印机构月报

> **声明**：所有公开接口均为严格只读模拟追踪（`orders_submitted: false`），不提交实盘交易订单，历史或模拟数据不构成未来收益承诺。

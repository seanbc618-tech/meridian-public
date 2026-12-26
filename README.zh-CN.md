# Meridian Public · 密码学存证核验套件与投资人门户设计

[![Meridian Live Proof](https://515858.xyz/badge.svg)](https://515858.xyz/proof)

[English](README.md) | 简体中文

**Meridian** 是一套面向跨市场中性收益追踪的零托管透明审计与投资人展示平台。

本公开仓库收录 Meridian 除核心交易策略与私密参数之外的**开源工程基础设施**：

| 模块 | 路径 | 说明 |
|---|---|---|
| **离线存证核验器** | `crates/meridian-verify` | 零外部依赖纯 Rust 实现的 FIPS-180-4 SHA-256 / HMAC 工具，任何第三方均可在离线环境下独立复算并核验 `composite_proof_sha256` 审计指纹。 |
| **存证与压力测试规范** | `docs/PROOF_SPEC.md` | 字节级账本指纹拼接规则与滑点/延迟折价压力测试公开公式。 |
| **架构与工程红线** | `docs/ARCHITECTURE.md`, `docs/CI_GUARDRAILS.md` | 零托管只读平台架构及单文件 <= 500 行、零警告 CI 规范。 |
| **投资人门户设计系统** | `portal-demo/index.html` | 零 CDN、中英双语的轻量投资人首页演示（纯模拟示例数据）。 |
| **浏览器离线 WebCrypto 核验器** | `portal-demo/verify.html` | 单文件零 CDN 网页核验器，使用浏览器原生 `crypto.subtle` SHA-256 本地复核 `/proof` JSON 或原始账本文件。 |
| **公开舰队一键验真脚本** | `scripts/verify_live_fleet.sh` | 零外部依赖审计脚本（仅需系统自带 `python3` 标准库），自动拉取 `/api/v1/public/fleet` 与各流 `/proof` 并本地复算全部 SHA-256 承诺。 |
| **开源工程红线巡检脚本** | `scripts/check_public_guardrails.sh` | 一键核验零外部依赖、Clippy `-D warnings`、单元测试、浏览器 JS 语法、OPSEC 与零 CDN 合规性。 |

## 快速离线验真

```bash
cargo test --workspace
cargo run -p meridian-verify -- /path/to/run_dir --expected-composite <64位SHA256>
cargo run -p meridian-verify -- --proof-json /path/to/proof.json
cargo run -p meridian-verify -- --dd-pack /path/to/investor_dd_room
cargo run -p meridian-verify -- --batch /path/to/proof_a.json /path/to/run_b_dir
bash scripts/verify_live_fleet.sh https://515858.xyz
```

也可以直接用浏览器打开 `portal-demo/verify.html`，无需信任服务端，本地一键复核任意 `/proof` 存证 JSON 或本地原始三文件。

## 离线核验影子日志

以下两条命令任选一条。按目录核验时，程序会读取其中的 `shadow_journal.jsonl`。两种方式都拒绝指向日志文件的符号链接。

```bash
cargo run -p meridian-verify -- --shadow-dir ./shadow
cargo run -p meridian-verify -- --shadow-journal ./shadow/shadow_journal.jsonl
```

程序逐行按原始载荷字节复算 SHA-256，与行尾的 `event_hash` 比对。同时检查 `seq` 从 0 开始逐条加 1，`prev_hash` 与上一条事件哈希一致（首条为 64 个 0），且每条的 `orders_submitted` 均为 false。核验通过后输出 `events_verified`、`orders_submitted_all_false` 和 `final_chain_hash`。

如果 DD 包含有 `alpha_shadow/summary.json`，`--dd-pack` 会核对清单中的校验和，并检查摘要中的 `orders_submitted: false`、`redacted: true`、`verified: true` 及 64 位十六进制的 `final_chain_hash`。将该哈希与日志核验结果比对，即可确认两者是否一致。

## 线上公开展示

- 公开门户与透明审计入口：**https://515858.xyz**
  - `/guide` — 双语零基础小白入门指南（`?lang=zh|en`）
  - `/proof` — SHA-256 账本完整性指纹（支持 RFC-9110 `ETag` / `304` 条件缓存）
  - `/realism` — 执行真实度与滑点折价压力测试
  - `/compare` — 多流脱敏 A/B 对照（含重叠窗口配对 Student-t 显著性检验）
  - `/tearsheet` — 双语可打印机构月报
  - `/badge.svg`、`/alpha-badge.svg` 与 `/share-card.svg` — 实时 SHA-256 存证徽章与 1200×630 OpenGraph 社交分享卡片 SVG（支持 `ETag` / `304`）
  - `/api/v1/public/fleet` — 多流脱敏舰队健康与存证摘要 JSON（支持 `ETag` / `304`）
  - `/api/v1/public/alpha/shadow` — 严格脱敏多会话黑盒影子状态、SHA-256 链哈希、4 小时滚动健康徽章与下采样净值曲线
  - `/openapi.json` — OpenAPI 3.1 机器可读接口规范（55 条路由）

> **声明**：所有公开接口均为严格只读模拟追踪（`orders_submitted: false`），未提交交易订单，历史或模拟数据不构成未来收益承诺。

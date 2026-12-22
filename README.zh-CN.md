<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo.svg">
  <img src="assets/logo-dark.svg" alt="XMATR GPU Sharing" width="380">
</picture>

<br><br>

**开放、分布式的 GPU 计算网络。**

把分散在各处的 GPU 连成一张真正能提交任务的网络 ——
签名任务模板、隔离执行、结果可验证。

[![CI](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml/badge.svg)](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Status](https://img.shields.io/badge/status-P0%20walking%20skeleton-8dc21f)
![Node channel](https://img.shields.io/badge/node%20channel-mTLS-2f81f7)

<br>

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

</div>

---

## XMATR 是什么？

XMATR 是一个开放、分布式的 GPU 计算网络。与其租用整块集群，不如把不同机器
上的空闲 GPU 汇聚成一条统一队列，向它提交批处理任务。网络在隔离环境中运行
签名任务模板，并记录执行结果，让有效算力在事后仍可被验证。

本仓库是项目的**公开主页**，只存放外部使用者可以直接使用的产物：控制面、
节点客户端、任务模板 SDK、协议规范、示例代码与公开文档。

> 下文描述的是这些产物的目标形态；已落地内容请见[当前状态](#当前状态)。

## 不一样的地方

<table>
  <tr>
    <td align="center" width="33%"><br>🌐<br><br><b>天生开放</b><br><br>由可公开检查、构建和运行的产物组成：控制面、节点客户端、SDK 与协议规范。<br><br></td>
    <td align="center" width="33%"><br>🧩<br><br><b>签名任务模板</b><br><br>提交固定的签名模板，而不是任意容器。网络接受的工作始终明确、可审查。<br><br></td>
    <td align="center" width="33%"><br>🔐<br><br><b>节点双向认证</b><br><br>节点通过 mTLS 通道接入，注册侧维护硬件指纹与基于租约的资源限额。<br><br></td>
  </tr>
  <tr>
    <td align="center" width="33%"><br>⚙️<br><br><b>真正的调度器</b><br><br>基于租约的分发、超时与幂等重试，让批处理队列在异构机器之间持续流转。<br><br></td>
    <td align="center" width="33%"><br>📦<br><br><b>隔离执行</b><br><br>每个任务拥有独立沙箱、最小权限以及签名输入输出，节点无需信任工作负载。<br><br></td>
    <td align="center" width="33%"><br>🧾<br><br><b>结果可验证</b><br><br>只追加的审计轨迹，可回溯跑了什么、在哪跑的、产出了什么。<br><br></td>
  </tr>
</table>

## 工作流程

<div align="center">

| ① 提交 | ② 调度 | ③ 执行 | ④ 验证 | ⑤ 记录 |
| :---: | :---: | :---: | :---: | :---: |
| 签名模板 | 队列 + 租约分发 | 节点隔离运行 | 结果校验 | 审计轨迹 |

</div>

1. **提交**：通过 Task API 提交签名任务模板。
2. **调度**：队列以租约方式把任务分发给合适的已注册节点。
3. **执行**：在 mTLS 节点通道之上，于任务级沙箱内运行。
4. **验证**：按模板预期校验返回结果。
5. **记录**：把执行结果写入审计轨迹。

## 仓库内容

| 路径 | 说明 |
| :--- | :--- |
| `xmatr-control-plane/` | Rust 控制面 —— Task API、调度器、节点 mTLS 通道 |
| `assets/` | 品牌标识：`logo.svg`、`logo-dark.svg`、`icon.svg` |
| `.github/workflows/` | CI —— fmt、clippy、build、test |
| `rust-toolchain.toml` | 固定的 stable Rust 工具链 |

节点客户端、任务模板 SDK、协议规范、示例代码与公开文档会在就绪后陆续发布到这里。

## 快速开始

需要较新的 stable Rust 工具链（见 `rust-toolchain.toml`）。

```sh
git clone https://github.com/waingspace/XMATR-GPU-Sharing.git
cd XMATR-GPU-Sharing
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### 本地运行控制面

控制面依赖 PostgreSQL 与 Redis，仓库提供了便于本地开发的 compose 文件：

```sh
docker compose up -d postgres redis
./scripts/gen_certs.sh
cargo run -p xmatr-control-plane
```

然后：

```sh
curl -s http://127.0.0.1:8090/health
```

配置通过环境变量读取（见 `xmatr-control-plane/.env.example`）。

## 当前状态

早期 **P0 walking skeleton（最小可走通骨架）**。公开仓库正在按产物逐步填充，
当前工作包见 issue 列表。在首条端到端链路被验证之前，接口会偏小、改动会较频繁，
请预期存在粗糙之处。

## 参与贡献

项目尚处早期，非常欢迎你的想法。

- 🐛 **发现问题？** [提交 issue](https://github.com/waingspace/XMATR-GPU-Sharing/issues)。
- 💡 **有建议？** 发起 [discussion](https://github.com/waingspace/XMATR-GPU-Sharing/discussions)。
- 🔧 **想动手？** Fork 后保持 `cargo fmt` / `cargo clippy` 干净，再提交 PR。

请勿在本公开仓库提交方案、规划与内部设计决策 —— 这里只保留使用者可直接使用的产物。

---

<div align="center">

<img src="assets/icon.svg" alt="XMATR" width="32">

<sub>为开放的算力网络而建。 · XMATR GPU Sharing</sub>

</div>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo.svg">
  <img src="assets/logo-dark.svg" alt="XMATR GPU Sharing" width="380">
</picture>

<br><br>

**オープンな分散 GPU コンピューティングネットワーク。**

散在する GPU を、実際にジョブを投入できるネットワークへ ——
署名付きタスクテンプレート、分離実行、検証可能な結果。

[![CI](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml/badge.svg)](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Status](https://img.shields.io/badge/status-P0%20walking%20skeleton-8dc21f)
![Node channel](https://img.shields.io/badge/node%20channel-mTLS-2f81f7)

<br>

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

</div>

---

## XMATR とは

XMATR はオープンな分散 GPU コンピューティングネットワークです。クラスタ全体を
借りる代わりに、複数マシンのアイドル GPU をひとつのキューにまとめ、バッチ
ジョブを投入します。ネットワークは署名付きタスクテンプレートを分離環境で
実行し、結果を記録するため、有用な計算を後から検証できます。

このリポジトリはプロジェクトの**公開ホーム**です。外部の利用者が直接使える
成果物のみを置いています：コントロールプレーン、ノードクライアント、タスク
テンプレート SDK、プロトコル仕様、サンプル、公開ドキュメント。

> 以下はこれら成果物の目標像です。実際に公開済みの内容は[現状](#現状)をご覧ください。

## 特徴

<table>
  <tr>
    <td align="center" width="33%"><br>🌐<br><br><b>設計からオープン</b><br><br>コントロールプレーン、ノードクライアント、SDK、プロトコル仕様など、誰でも検査・ビルド・実行できる公開成果物で構成されます。<br><br></td>
    <td align="center" width="33%"><br>🧩<br><br><b>署名付きタスクテンプレート</b><br><br>任意のコンテナではなく、固定の署名付きテンプレートを投入します。ネットワークが受け付ける処理は常に明示的でレビュー可能です。<br><br></td>
    <td align="center" width="33%"><br>🔐<br><br><b>相互認証されるノード</b><br><br>ノードは mTLS チャネルで参加し、レジストリ側でハードウェアフィンガープリントとリースベースのリソース上限を管理します。<br><br></td>
  </tr>
  <tr>
    <td align="center" width="33%"><br>⚙️<br><br><b>本物のスケジューラ</b><br><br>リースベースのディスパッチ、タイムアウト、冪等リトライにより、異種マシン間でバッチキューを動かし続けます。<br><br></td>
    <td align="center" width="33%"><br>📦<br><br><b>分離実行</b><br><br>タスクごとに最小権限のサンドボックスと署名付き入出力を持つため、ノードはワークロードを信頼する必要がありません。<br><br></td>
    <td align="center" width="33%"><br>🧾<br><br><b>検証可能な結果</b><br><br>追記のみの監査ログにより、何がどこで実行され、何が返ったかを確認できます。<br><br></td>
  </tr>
</table>

## 仕組み

<div align="center">

| ① 投入 | ② スケジュール | ③ 実行 | ④ 検証 | ⑤ 記録 |
| :---: | :---: | :---: | :---: | :---: |
| 署名テンプレート | キュー + リース配分 | ノードで分離実行 | 結果チェック | 監査ログ |

</div>

1. **投入**：Task API から署名付きタスクテンプレートを送信します。
2. **スケジュール**：キューがリースにより適切な登録ノードへ配分します。
3. **実行**：mTLS ノードチャネル上で、タスク単位のサンドボックス内で動きます。
4. **検証**：テンプレートの期待値に対して返却結果を照合します。
5. **記録**：実行結果を監査ログに残します。

## リポジトリの中身

| パス | 内容 |
| :--- | :--- |
| `xmatr-control-plane/` | Rust 製コントロールプレーン —— Task API、スケジューラ、ノード mTLS チャネル |
| `assets/` | ブランドロゴ：`logo.svg`、`logo-dark.svg`、`icon.svg` |
| `.github/workflows/` | CI —— fmt、clippy、build、test |
| `rust-toolchain.toml` | 固定された stable Rust ツールチェーン |

ノードクライアント、タスクテンプレート SDK、プロトコル仕様、サンプル、公開
ドキュメントは、準備が整い次第ここに公開されます。

## クイックスタート

新しい stable Rust ツールチェーンが必要です（`rust-toolchain.toml` 参照）。

```sh
git clone https://github.com/waingspace/XMATR-GPU-Sharing.git
cd XMATR-GPU-Sharing
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### コントロールプレーンをローカルで動かす

コントロールプレーンには PostgreSQL と Redis が必要です。ローカル開発用の
compose ファイルを用意しています：

```sh
docker compose up -d postgres redis
./scripts/gen_certs.sh
cargo run -p xmatr-control-plane
```

続けて：

```sh
curl -s http://127.0.0.1:8090/health
```

設定は環境変数から読み込まれます（`xmatr-control-plane/.env.example` 参照）。

## 現状

初期段階の **P0 walking skeleton** です。公開リポジトリは成果物ごとに少しずつ
整備されており、現在の作業パッケージは issue を参照してください。最初の
エンドツーエンド経路を実証するまで、API は小さく、変更も頻繁です。

## コントリビューション

初期段階のプロジェクトです。ご意見を歓迎します。

- 🐛 **バグを見つけたら** [issue を作成](https://github.com/waingspace/XMATR-GPU-Sharing/issues)。
- 💡 **アイデアがあれば** [discussion](https://github.com/waingspace/XMATR-GPU-Sharing/discussions) を開始。
- 🔧 **開発するなら** Fork して `cargo fmt` / `cargo clippy` を通し、PR を送ってください。

提案・計画・内部設計の決定事項はこの公開リポジトリに置かないでください。
ここは利用者が直接使える成果物のための場所です。

---

<div align="center">

<img src="assets/icon.svg" alt="XMATR" width="32">

<sub>オープンな計算ネットワークのために。 · XMATR GPU Sharing</sub>

</div>

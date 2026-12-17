<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../assets/logo-dark.svg" />
  <img src="../../assets/logo-light.svg" alt="ShipCheck" width="320" />
</picture>

<h3>Vibe-Coding アプリのためのゼロ依存 Rust デプロイ前セキュリティスキャナー</h3>

<p>
  Supabase の RLS 漏れ、<code>NEXT_PUBLIC_</code> 秘密鍵露出、公開 Firestore ルール、未検証 Stripe Webhook、危険な CORS をミリ秒単位で検出。外部 Crate 0・ネイティブ Rust MCP サーバー内蔵。
</p>

<p>
  <a href="../../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <strong>日本語</strong>
</p>

</div>

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-madireis-shipcheck-2e5f0b26/badge.svg)](https://www.tensorblock.co/mcp/servers/github-madireis-shipcheck-2e5f0b26)

```bash
cargo install --git https://github.com/madireis/shipcheck
shipcheck scan .
```

詳細は [README.md](../../README.md) をご覧ください。

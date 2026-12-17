<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../assets/logo-dark.svg" />
  <img src="../../assets/logo-light.svg" alt="ShipCheck" width="320" />
</picture>

<h3>专为 AI 生成应用打造的零依赖 Rust 上线前安全扫描器 &amp; MCP 服务器</h3>

<p>
  毫秒级捕获 Supabase 缺失 RLS、<code>NEXT_PUBLIC_</code> 泄露密钥、公开 Firestore 规则、未验签 Stripe Webhook、宽松 CORS 与幻觉依赖包。<br />
  <strong>0 外部 Cargo Crate · 多线程原生 Rust · 本地零遥测 · 原生 stdio MCP</strong>
</p>

<p>
  <a href="../../README.md">English</a> · <strong>简体中文</strong> · <a href="README.ja.md">日本語</a>
</p>

</div>

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-madireis-shipcheck-2e5f0b26/badge.svg)](https://www.tensorblock.co/mcp/servers/github-madireis-shipcheck-2e5f0b26)

```bash
cargo install --git https://github.com/madireis/shipcheck
shipcheck scan .
shipcheck scan . --json
```

详情请参见 [README.md](../../README.md)。

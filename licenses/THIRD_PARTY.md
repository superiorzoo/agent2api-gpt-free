# 第三方代码来源与许可

`agent2api-gpt-free` 本体采用 **GNU Affero General Public License v3.0 only (AGPL-3.0-only)** 授权，与官方 `agent2api-wasm-sdk` 保持一致（见根目录 `LICENSE`）。

下列参考实现的协议逻辑被以 Rust 重新实现或按规范移植到本插件中（纯算法/协议流程，不包含任何原项目的账号数据或私有文件）：

1. **basketikun/chatgpt2api** — MIT License
   - 仓库：https://github.com/basketikun/chatgpt2api
   - 版权：`Copyright (c) 2026 kunkun`
   - 参考范围：ChatGPT 网页后端对话与图片协议（`/backend-api/f/conversation`、`conversation/prepare`、`chat-requirements` PoW/Turnstile、`files` 上传与 estuary 下载、`conversation/init` 的 `image_gen` 额度解析、RT `oauth/token` 续期参数与网页请求头形态），对应 `src/pow.rs`、`src/turnstile.rs`、`src/webapi.rs`、`src/auth.rs` 的部分协议流程。

2. **puaicg/magpie-gptpool**（fork 自 `yang0/magpie-gptfree`） — MIT License
   - 仓库：https://github.com/puaicg/magpie-gptpool
   - 上游：https://github.com/yang0/magpie-gptfree
   - 参考范围：`lib/credentials.mjs` 的 `parseAccounts` 5 种卡密行格式与分隔符切分规则（对应 `src/txt.rs` 与 `scripts/import-txt.mjs`）、Sentinel 登录 PoW 算法（FNV-1a + avalanche，源自 `python/utils/sentinel.py`，对应 `src/pow.rs`）、邮箱+密码+TOTP OAuth 流程（参考 `python/auth_worker.py` 的流程描述，对应 `src/auth.rs`）。
   - 说明：`magpie-gptpool` 的 `python/auth_worker.py` 上游源自 `yang0/chatgpt2api-dsh` 的 `scripts/auth-worker.py`（https://github.com/yang0/chatgpt2api-dsh ，MIT License，`Copyright (c) 2026 ChatGPT2API DSH integration contributors`）；本插件 `src/auth.rs` 为独立 Rust 实现，仅参考其公开 OAuth 流程。

---

## MIT License 原文

MIT License

Copyright (c) 2026 kunkun
Copyright (c) 2026 yang0 (upstream: https://github.com/yang0/magpie-gptfree)
Copyright (c) 2026 puaicg (this fork: https://github.com/puaicg/magpie-gptpool)
Copyright (c) 2026 ChatGPT2API DSH integration contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

# AGENTS.md

`agent2api-gpt-free`：面向社区开源的 Agent2API 第三方网页提供商插件（Provider Plugin, `provider_category: "web"`）。
只提供 ChatGPT 免费号网页通道的**图片生成**与**图片编辑**能力，外加生图额度查询；不支持文本对话、语音和工具调用模拟。

## 常用命令

- 单元测试：`cargo test --lib`
- 离线 TXT 差分测试：`node tests/txt_differential.mjs`（可用 `MAGPIE_CREDENTIALS_MJS=<credentials.mjs 路径>` 或第一个位置参数传入 magpie 解析器做原版对拍，未提供时独立跑内部断言）。
- 构建 WASM：`cargo build --release --target wasm32-unknown-unknown`（需先 `rustup target add wasm32-unknown-unknown`）。
- 打包：`bash scripts/pack.sh` 会把根目录 `pack.json`、`wasm.json`、`gpt-free.wasm`、`assets/` 打平进 `dist/agent2api-gpt-free-<version>-wasm32-unknown-unknown.zip`（或走 GitHub Actions Release CI）。
- 本地隔离测试：下载独立 `agent2api-server` 到隔离目录，设置独立的 `AGENT2API_PROXY_HOME`、空闲 `AGENT2API_PROXY_PORT` 与 `AGENT2API_HOST=127.0.0.1` 启动（严禁使用默认 `~/.agent2api` 目录）。

## 红线

- 严禁 WASI 导入；严禁声明第三方不可用能力；`wasm.json` 不加规范外顶层字段；`pack.json` 只声明一个 provider。
- 严禁改动用户本机已安装的 Agent2API（如 `~/.agent2api`）或用户其他项目目录；测试只用隔离实例和隔离 `AGENT2API_PROXY_HOME`。
- 不绕过上游人机验证 / CAPTCHA；遇到交互验证按结构化错误返回给用户。
- 账号凭证只用 `accounts.cas.v1`（`account.update` with `expect`）原子写回；`token.refresh` / `token.ensure` 遵守宿主生命周期。
- 代理完全跟随宿主传入（登录 `proxy`、账号代理上下文），不自建代理池、不写死代理。
- 未经真实账号端到端验证前保持 `wasm.json` `"verified": false`。
- 提交与日志中禁止写入 GitHub Token、账号密码、完整 AT/RT/Cookie；测试凭据只能放 `_tools/`（已 gitignore）。

## 目录地图

| 路径 | 放什么 | 不放什么 |
| --- | --- | --- |
| 根目录 `pack.json` / `wasm.json` / `Cargo.toml` / `Cargo.lock` | 清单与构建配置（仓库根目录要求） | 账号数据、测试凭据 |
| `README.md` / `LICENSE` / `AGENTS.md` | 使用说明、协议（AGPL-3.0-only）、项目索引 | 流水账与进度日志 |
| `src/` | Rust WASM 源码：`lib.rs`（ABI 分发/元数据/错误语义）、`txt.rs`（magpie 5 种 TXT/JSON 解析）、`auth.rs`（密码/TOTP/PKCE/Sentinel 登录与 RT 续期）、`http.rs`（宿主 http.v1/Cookie 罐/安全重定向封装）、`account.rs`（归一化/公开视图/身份去重/token.ensure/refresh/expiring CAS 写回）、`webapi.rs`（网页 bootstrap/prepare/sentinel/conduit/SSE/上传/轮询/下载）、`image_gen.rs`（images.generate / images.edit 入口）、`models.rs`（静态生图模型目录）、`pow.rs` / `turnstile.rs`（PoW 与 Turnstile 计算）、`quota.rs`（生图额度查询）、`login.rs`（auth.methods 表单声明）、`util.rs`（纯函数工具） | 前端 `ui/` 目录、原生可执行代码 |
| `assets/` | 插件与提供商图标（png） | 大文件 |
| `licenses/` | 参考 MIT 代码的第三方版权声明 | 自有许可证（根 `LICENSE`） |
| `scripts/` | `pack.sh`（构建打包 ZIP，含构建路径 remap 与泄漏自检）、`import-txt.mjs`（单个大 TXT 批量导入辅助脚本） | 临时输出产物 |
| `tests/` | 离线契约与差分测试脚本（如 `txt_differential.mjs`，零 npm 依赖、不访问上游） | 真实账号凭据、联网生图测试 |
| `dist/`（gitignore） | `pack.sh` 生成的 ZIP 与 `.sha256` | 提交进 git |
| `.github/workflows/` | CI 构建与 `v*` tag 自动发布 Release | 密钥硬编码 |
| `_tools/`（gitignore） | 本地隔离 agent2api-server、便携 Rust、参考克隆、测试 cookie/DB 副本 | 提交进 git 的内容 |
| `_scratch/`（gitignore，用完即删） | 一次性临时验证脚本与产物 | 正式源码 |

# agent2api-gpt-free

面向 **Agent2API** 的第三方网页提供商插件（`provider_category: "web"`，provider id：`gpt-free`）。
专门把 **ChatGPT 免费号（网页通道）** 的**图片生成**、**图片编辑**和**生图额度查询**接入 Agent2API，支持 `magpie-gptpool` 兼容的 TXT 卡密批量导入号池。

> 只保留生图相关能力：不做文本对话、不做语音、不做工具调用模拟、不做本地图片历史库或任务状态表。
> 号池负载均衡、故障切换/冷却、账号代理出网、凭证加密存储全部由 **Agent2API 宿主**负责，插件不修改 Agent2API 本体。

---

## 1. 功能一览

| 能力 | 对外接口（Agent2API 网关标准入口） | 说明 |
| --- | --- | --- |
| 模型列表 | `GET /v1/models` | 默认生图模型 ID：`gpt-image-2.6`（另兼容 `gpt-image-2` / `auto` 入参映射到网页 `auto` 模型） |
| 文生图 | `POST /v1/images/generations` | ChatGPT 网页 `/backend-api/f/conversation`（`picture_v2`）通道；支持 `prompt`、`n`(1–4)、`size`、`quality`、`response_format`(`b64_json`/`url`) |
| 图生图 / 改图 | `POST /v1/images/edits` | 支持 multipart 上传 `image` 文件（可多文件）或 JSON `images: [{"image_url": "..."}]`（内联 data URL 或公网 HTTPS 图）；不支持 mask 局部重绘参数 |
| 生图额度查询 | 账号卡片「查询额度」（`usage.query`） | 读取网页 `conversation/init` 中 `image_gen` 的 `remaining` 与 `reset_after`（重置时间） |
| Token 自动续期 | 宿主生命周期（`token.ensure` / `token.refresh` / `token.expiring`） | 优先用 `refresh_token` 走 `https://auth.openai.com/oauth/token` 续期并 CAS 写回；RT 失效且存了密码+TOTP 时自动密码重登一次 |
| 账号身份去重 | `account.identity` | 以账号邮箱作为稳定身份，重复导入同一邮箱会更新原账号而不是新增重复卡片 |

技术实现为纯 Rust 编译到 `wasm32-unknown-unknown`（零 WASI 导入、无 `ui/` 目录、无原生进程/Python 依赖）。
已在 **Agent2API v3.7.7** 配合真实免费号完成端到端验证：密码+TOTP 登录、Token 导入、RT 续期写回、生图额度查询、文生图（`b64_json`）、图生图（`response_format: "url"`）。

---

## 2. 安装方式

### 方式 A：直接从 GitHub 安装（最简单）

在 Agent2API 面板中打开：

**插件（Plugins） → 更多操作（More actions） → Install from GitHub（从 GitHub 安装）**

输入仓库：

```text
superiorzoo/agent2api-gpt-free
```

宿主会读取正式 Release 的 ZIP 包并弹出权限预览（`origins` 与 `requires`），确认后即可安装。

### 方式 B：下载 Release ZIP 本地安装

1. 到本仓库 [Releases](https://github.com/superiorzoo/agent2api-gpt-free/releases) 下载正式版本的
   `agent2api-gpt-free-<version>-wasm32-unknown-unknown.zip`（也可核对同名 `.sha256`）。
2. 在 **插件 → 更多操作 → 从文件安装（Install from file）** 选择该 ZIP。
3. 安装后在「插件」页确认插件包和其中的提供商 `ChatGPT 免费生图`（`gpt-free`）均已启用。

### 方式 C：社区目录收录

本仓库已按 Agent2API 第三方插件规范放置根目录 `pack.json` + `wasm.json`，并将 GitHub 仓库设为公开且带有 topic **`agent2api-plugin`**。官方社区目录索引器收录后，可直接在社区插件列表里查找安装。

---

## 3. 代理要求（务必先看）

ChatGPT 网页端和 OpenAI 登录接口对 IP 质量敏感，**强烈建议为插件账号配置代理，不要使用本机宽带直连做密码登录**。

本插件的出网代理**完全跟随 Agent2API 宿主**（代码里不私传代理参数、不自建代理池）：

- **添加账号时**：在添加账号表单的代理/网络面板里选择系统代理、直连或指定一条已保存代理（宿主会把该代理用于登录阶段的请求并绑定到账号上）。
- **已入库账号**：在宿主「账号」列表里给账号绑定代理（账号行右键或批量修改代理）。
- **导入脚本**：加 `--proxy http://127.0.0.1:7890` 会把该代理作为宿主账号代理对象绑定到每个导入的账号上，登录生图与后续额度刷新都会自动走它。
- 宿主未绑定代理时默认跟随宿主的系统/全局代理出口。

---

## 4. 添加账号与批量导入号池

插件在「添加账号」里提供两个登录方式（都走宿主原生表单渲染）：

### 4.1 单账号添加（方式一）

字段（按需填写）：

- **邮箱 + 密码 + 2FA 密钥（Base32 TOTP）**：插件纯 HTTP 执行 OAuth `password/verify` + `mfa/verify` + `oauth/token`（PKCE S256 + 登录 Sentinel PoW），拿到 `access_token` / `refresh_token`（`rt.1...` 格式）/ `id_token` 三件套入库；密码和 2FA 也会加密存进宿主凭证中用于以后自动恢复。
- **邮箱框直接粘贴一整行卡密 TXT**：只粘贴单行（`邮箱----密码----2FA...`）时也会自动识别。
- **Access Token / Refresh Token**：粘贴 AT 会直接验证 `/backend-api/me` 后导入；若同时提供 RT，会先用 RT 续期一次验证 RT 有效性并写回轮换后的新 AT/RT（AT 已过期则直接用 RT 续期）。

> **关于邮箱验证码风控（`email_otp_verification`）**：OpenAI 对部分陌生设备/新出口 IP 的密码登录会强制要求收邮箱验证码。本插件**不绕过任何上游人机或邮箱验证**，遇到这种情况会明确报错提示；请换更干净稳定的代理出口重试，或改用该号的 AT/RT 直接导入。

### 4.2 TXT 卡密导入（方式二）——全量兼容 magpie 5 种格式

与 `magpie-gptpool` 的 `parseAccounts` 规则逐条对齐（已用 magpie 原版 JS 解析器做差分对拍，0 差异）：

| 布局 | 示例 | 说明 |
| --- | --- | --- |
| 3 字段标准 | `邮箱----密码----2FA密钥` | 2FA 为 Base32 TOTP Secret（可含空格或短横线，长度 ≥16） |
| 2 字段无 2FA | `邮箱----密码` | 未开 2FA 的账号（若上游要 MFA 会提示缺 2FA） |
| 4 字段带邮箱链接 | `邮箱----密码----2FA----https://...` 或 `邮箱----密码----链接----2FA` | 链接与 2FA 顺序颠倒也能识别；链接只作为元数据保存，**不访问、不收码** |
| 4 字段带 AT | `邮箱----密码----2FA----eyJ...` | 可带 `Bearer ` 前缀；自动识别 AT 是否本地过期 |
| 5 字段带 RT | `邮箱----密码----2FA----eyJ...----rt_...`（或 `rt.1...`） | 第 5 列保存为 `refresh_token`；也兼容反序 `RT----AT` 以及第 5 列为邮箱链接 |

分隔符与切分细节（和 magpie 一致）：

- 支持 `----`、`---`、`--` 以及混合使用（如 `邮箱----密码--2FA`）。
- 行首 `#`、`//` 注释行、空行、UTF-8 BOM 均自动处理；同一文件内重复邮箱只取第一条并计数去重。
- **5 字段强烈建议用 `----` 分隔**：JWT 签名段本身可能包含 `--`，所以用 `--` 分隔且含 `--` 的 token 会被拒绝并提示改用 3 个以上连字符（不会把签名切断粘连）。
- 单次解析上限 **100 个有效账号**，最大文件 **1 MiB**（插件表单文件读取上限为宿主规定的 256 KiB）。

#### 如何在 Agent2API 里把「一个多行 TXT」批量导入号池？

**原因说明**：在 Agent2API 原生账号模型里，添加账号弹窗单次提交（`account.normalize`）只会落库 **1 个账号**；宿主的「文件批量导入」循环单位是**多个文件**。插件严格遵守这一点，**不静默只导第一行、不造「号池套号池」的假账号卡片、也不对宿主做任何修改**。你有两种原生方式批量进池：

1. **方式一：界面内原生多选文件（零命令行）**
   - 准备每个文件放 **1 行**账号的 `.txt` 文件（或把大 TXT 按行拆成若干小文件）。
   - 在「TXT 卡密导入」方式下，点击文件选择框，**一次多选多个 `.txt` 文件**。
   - Agent2API 宿主会显示原生进度条（`第 x / 共 y 个文件`），逐个调用本插件登录，并按邮箱自动去重更新，最后弹出原生汇总（`新增 X 个、更新 Y 个、失败 Z 个`）。
   - 如果往单个文本框/单个文件里一次性塞了多行，插件会中止本次写入并给出明确操作提示，保证不会漏号。

2. **方式二：用随附脚本一键导入单个多行大 TXT（推荐处理整份卡密文件）**
   - 零 npm 依赖，只需要本机装有 **Node.js ≥ 18**（自带 `node`）。
   - 确保目标 Agent2API 里已安装并启用本插件。

   ```bash
   # 1) 先预览解析结果（不登录、不写库，随便用）：
   node scripts/import-txt.mjs ./accounts.txt --dry-run

   # 2) 正式一键导入全部有效行（建议加 --skip-invalid 跳过个别坏行，加 --proxy 绑定代理）：
   node scripts/import-txt.mjs ./accounts.txt \
     --server http://127.0.0.1:3065 \
     --token <面板 accessToken> \
     --proxy http://127.0.0.1:7890 \
     --skip-invalid
   ```

   - **鉴权参数**：
     - 最简便：传 `--token <面板 accessToken>`（或环境变量 `AGENT2API_TOKEN`）；也可以在面板登录后从请求 `Authorization: Bearer ...` 拿到。
     - 或者直接传管理员 `--username <用户名> --password <密码>`（脚本会自动计算面板 Altcha PoW 验证并完成 `/api/panel/login` 获取 token）。
   - **行为与 magpie 对齐**：默认如果存在格式错误行会整批拒绝导入（提示先用 `--dry-run` 查看）；加 `--skip-invalid` 才会跳过坏行继续导入其余有效行。
   - **并发与风控**：默认 `--concurrency 1` 串行登录（最稳），可调 `1~5`；脚本退出码 `0`=全部成功、`1`=有部分账号登录失败（会打印失败行号与原因明细）、`2`=参数或格式检查未通过。
   - **去重**：重复运行同一文件不会堆重复卡片，已经存在的账号会显示为「已存在·更新凭据」。

---

## 5. 调用示例

以下示例假设 Agent2API 网关运行在 `http://127.0.0.1:3065`，网关 API Key 为 `$AGENT2API_KEY`。
模型 ID 使用 `gpt-image-2.6`（原来调 `chatgpt2api` 的客户端把 `base_url` 和 `api_key` 换成 Agent2API 的即可）。

### 5.1 文生图（base64）

```bash
curl http://127.0.0.1:3065/v1/images/generations \
  -H "Authorization: Bearer $AGENT2API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-image-2.6",
    "prompt": "A cute panda holding a green bamboo, flat illustration, white background",
    "size": "1024x1024",
    "quality": "auto",
    "n": 1,
    "response_format": "b64_json"
  }'
```

### 5.2 文生图（返回宿主图片 URL）

```bash
curl http://127.0.0.1:3065/v1/images/generations \
  -H "Authorization: Bearer $AGENT2API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-image-2.6","prompt":"一只在月球上喝茶的柴犬，扁平插画","size":"1024x1024","response_format":"url"}'
```

返回的 `url` 指向网关自身的 `/v1/images/files/{id}`（下载时按网关配置携带 API Key）。

### 5.3 图片编辑（multipart 文件上传）

```bash
curl http://127.0.0.1:3065/v1/images/edits \
  -H "Authorization: Bearer $AGENT2API_KEY" \
  -F "model=gpt-image-2.6" \
  -F "prompt=把背景换成阳光明媚的花园，保持主体不变" \
  -F "image=@./input.png" \
  -F "size=1024x1024" \
  -F "n=1" \
  -F "response_format=b64_json"
```

### 5.4 图片编辑（JSON 参考图链接 / data URL）

```bash
curl http://127.0.0.1:3065/v1/images/edits \
  -H "Authorization: Bearer $AGENT2API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-image-2.6",
    "prompt": "把整体色调改成暖色水彩风",
    "images": [{ "image_url": "https://example.com/reference.png" }],
    "response_format": "b64_json"
  }'
```

### 参数映射与说明

- `model`：`gpt-image-2.6`（或 `gpt-image-2` / `auto`）都映射到网页端 `model: "auto"` + `system_hints: ["picture_v2"]`。
- `size`：解析 `宽x高` 后按 chatgpt2api 的规则就近映射到网页宽高比枚举 `1:1` / `4:3` / `3:4` / `16:9` / `9:16`（写入 `image_generation_settings.aspect_ratio`）；不传或 `auto` 默认 `1:1`。网页端并不承诺精确像素值，实际返回图尺寸由上游决定（常见约 1254×1254）。
- `quality`：`auto` 不附加质量提示；其他非空值（如 `low` / `medium` / `high`）会以提示词形式追加 `输出图片质量为 <quality>。`（与上游 chatgpt2api 一致）。
- `n`：支持 `1`–`4`，插件内串行生成并合并到 `data` 数组返回。
- `response_format`：`b64_json` 或 `url` 由 Agent2API 宿主统一转换输出。
- 超时与耗时：单张图正常约 20–90 秒；客户端请求超时建议设为 **≥ 300 秒**。

---

## 6. 权限与隐私说明

`wasm.json` 声明的 `origins`：

- `https://chatgpt.com`：网页会话、图片上传元数据、会话轮询与图片下载。
- `https://auth.openai.com`：OAuth 授权、密码/TOTP 校验、`oauth/token` 令牌刷新与换取。
- `https://platform.openai.com`：OAuth 回调来源（重定向白名单）。
- `https://sentinel.openai.com`：登录 Sentinel PoW token 获取。
- `https://*.oaiusercontent.com` 与 `https://oaiusercontent.com`：ChatGPT 参考图上传到签名对象存储域名（上传 PUT **只带签名与块存储请求头，绝不携带账号 Bearer Token 或 Cookie**）。

其他安全行为：

- 远程参考图 URL 通过宿主 `resources.fetch-public.v1` 拉取（不带账号 Cookie、禁止私网地址）；生成的图片下载 URL 只有在同域 `chatgpt.com` 时才附带 `Authorization: Bearer`。
- `public` 账号公开视图只包含邮箱、UID、`tokenTail`、`expiresAt` 等展示字段；密码、TOTP、AT/RT 只放在宿主加密保存的 `secret` 中。
- 遇到上游 Cloudflare 拦截或 `email_otp_verification` 会返回明确错误，绝不尝试破解或绕过验证。

---

## 7. 从源码构建

环境要求：Rust stable，目标 `wasm32-unknown-unknown`。

```bash
rustup target add wasm32-unknown-unknown

# 运行纯逻辑单元测试（TXT 解析、TOTP、PoW 模板、尺寸与时间解析等）
cargo test --lib

# 编译 release WASM
cargo build --release --target wasm32-unknown-unknown

# 一键打包（输出在 dist/ 目录，文件平铺在 ZIP 根目录）
bash scripts/pack.sh
```

### 目录结构

```text
pack.json / wasm.json       插件与能力清单
Cargo.toml / Cargo.lock     Rust 构建配置（SDK 固定 commit）
src/
  lib.rs                    ABI 入口与路由分发、provider.info / error_semantics / classify
  txt.rs                    magpie 全量兼容 TXT / JSON 卡密解析
  auth.rs                   PKCE、TOTP、登录 Sentinel、密码+MFA OAuth 登录、RT 续期
  account.rs                凭证归一化、公开视图、身份去重、token.ensure/refresh/expiring（CAS 写回）
  webapi.rs                 网页 bootstrap、requirements、conduit prepare、SSE、图片轮询/上传/下载
  image_gen.rs              images.generate / images.edit 入口与参数/参考图处理
  quota.rs                  usage.query 生图额度查询
  pow.rs / turnstile.rs     网页 SHA3-512 PoW、登录 FNV PoW、Turnstile dx 求解
  http.rs / util.rs         宿主 http.v1 封装（Cookie 罐、安全重定向、错误脱敏）与纯函数工具
  login.rs                  auth.methods 登录表单声明
scripts/
  pack.sh                   本地构建打包脚本
  import-txt.mjs            单个大 TXT 一键批量导入号池脚本（零 npm 依赖）
assets/                     插件图标
licenses/                   第三方 MIT 来源与版权声明
.github/workflows/          tag 自动构建并发布 GitHub Release 的 CI
```

---

## 8. 发布为社区插件（维护者）

1. 修改 `Cargo.toml` 与 `pack.json` 中的 `version`（保持一致），提交代码。
2. 打并推送对应标签：`git tag v0.1.0 && git push origin v0.1.0`。
3. `.github/workflows/release.yml` 会自动在 Ubuntu 上编译 WASM、校验版本与包结构、打平 ZIP、生成 `.sha256`，并创建正式 GitHub Release（非 Draft、非 Pre-release）。
4. 确保仓库为 **Public** 且带有 topic **`agent2api-plugin`**，即可被社区自动发现机制收录；也可通过 `owner/repo` 直接 GitHub 安装。

---

## 9. 许可证与免责说明

- 本插件本体采用 **AGPL-3.0-only** 开源协议（与官方 `agent2api-wasm-sdk` 一致）。
- 部分上游协议算法参考了 `basketikun/chatgpt2api` 与 `puaicg/magpie-gptpool`（均为 MIT），详见 [`licenses/THIRD_PARTY.md`](licenses/THIRD_PARTY.md)。
- 本项目是第三方社区插件，与 OpenAI 或 Agent2API 官方无隶属关系。请仅将你拥有或获授权使用的账号用于本插件，并遵守上游服务条款；免费账号的生图额度、风控策略与网页协议随时可能调整。

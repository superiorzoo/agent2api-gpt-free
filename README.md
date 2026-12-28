# agent2api-gpt-free

面向 **Agent2API** 的第三方网页提供商插件（`provider_category: "web"`，provider id：`gpt-free`）。
专门把 **ChatGPT 免费号（网页通道）** 的**图片生成**、**图片编辑**和**生图额度查询**接入 Agent2API，支持 `magpie-gptpool` 兼容的 TXT 卡密批量导入号池。

> 只保留生图相关能力：不做文本对话、不做语音、不做工具调用模拟、不做本地图片历史库或任务状态表。
> 号池负载均衡、故障切换/冷却、账号代理出网、凭证加密存储全部由 **Agent2API 宿主**负责，插件不修改 Agent2API 本体。

---

## 1. 功能一览

| 能力 | 对外接口（Agent2API 网关标准入口） | 说明 |
| --- | --- | --- |
| 模型列表 | `GET /v1/models` | 生图模型 ID：`gpt-image-2.6`（`kind: "image"`，支持生图与改图；网关请求请用该 ID 或省略 `model` 由宿主选默认模型） |
| 文生图 | `POST /v1/images/generations` | ChatGPT 网页 `/backend-api/f/conversation`（上游 `model: "auto"` + `picture_v2`）通道；支持 `prompt`、`n`(1–4)、`size`、`quality`、`response_format`(`b64_json`/`url`) |
| 图生图 / 改图 | `POST /v1/images/edits` | 支持 multipart 上传 `image` 文件（1–10 张，单张 ≤10 MiB、解码累计 ≤24 MiB）或 JSON `images: [{"image_url": "..."}]`（data URL 或公网 HTTPS 图，外链支持 PNG/JPEG/WebP）；不支持 `mask` 局部重绘参数 |
| 生图额度查询 | 账号卡片「查询额度」（`usage.query`） | 读取网页 `conversation/init` 中 `image_gen` 的 `remaining` 与 `reset_after`，输出剩余次数与重置倒计时（`resetsAt`/`windows`） |
| Token 自动续期 | 宿主生命周期（`token.ensure` / `token.refresh` / `token.expiring`） | 优先用 `refresh_token` 走 `https://auth.openai.com/oauth/token` 续期并 CAS 写回；RT 失效且存了密码+TOTP 时自动密码重登一次 |
| 账号身份去重 | `account.identity` | 以账号邮箱作为稳定身份，重复导入同一邮箱会更新原账号而不是新增重复卡片 |

技术实现为纯 Rust 编译到 `wasm32-unknown-unknown`（零 WASI 导入、无 `ui/` 目录、无原生进程/Python 依赖）。
已在 **Agent2API v3.7.7** 配合真实免费号完成 v0.1.1 端到端验证：密码+TOTP 登录与上游邮箱验证码风控（`email_otp_required` HTTP 403）结构化返回、单行 `authFileContent` 导入与多行 400 零部分写入、`import-txt.mjs` 批量/单行导入及代理核验兜底与重导去重、AT Token 导入、RT 续期 CAS 写回、生图额度查询（剩余次数与毫秒级重置时间）、文生图（`b64_json`）与参考图改图（multipart 上传出图）、`mask` 参数 HTTP 400 拒绝。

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
- **导入脚本**：加 `--proxy http://127.0.0.1:7890` 会把该代理作为宿主账号代理对象绑定到每个导入的账号上，登录生图与后续额度刷新都会自动走它。脚本 `parseProxyObject` **仅支持 `http://` 与 `socks5://`（或 `socks5h://`，会归一为 `socks5`）**；不支持 `https://` 类型的代理 URL（宿主自定义账号代理只接受 `http` / `socks5` 协议，传了会明确报错而不是静默按 http 去连）。脚本会显式提交 `protocol`、`host`、`port`、`username`、`password`；不带 `--proxy` 时请求体**省略 `proxy` 字段**（保留账号原有出口；宿主里显式传 `proxy: null` 表示“系统代理”而不是无代理）。
- **代理持久化核验**：`POST /api/accounts` 同次返回 `proxySaved: true` 或经脚本检查确认后完成绑定；当返回 `proxySaved` 非 `true` 时，脚本会自动对该账号执行 `PATCH /api/accounts/<id>` 补写代理并再次从 `GET /api/accounts` 核对 `proxy` 的 `protocol`/`host`/`port`。若最终核对仍未绑定成功，脚本会计入“代理绑定失败”并以**非 0 退出码**结束，避免用户误以为已绑代理实际直连。
- **未绑定代理时的行为**：本插件声明了 `"system_proxy_when_unset": false`，宿主在账号未设置代理时不会回落到系统代理，而是直连出网。因此使用代理时请务必在添加账号或导入脚本 `--proxy` 中显式指定代理，并确认代理绑定核验通过。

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

TXT 解析规则对齐 `magpie-gptpool` 的 `parseAccounts`（5 种布局与分隔符规则），仓库内附离线差分测试脚本 `tests/txt_differential.mjs`（支持用 `MAGPIE_CREDENTIALS_MJS` 指定 magpie `lib/credentials.mjs` 路径做原版函数对拍，也可不指定路径独立运行内部断言）：

| 布局 | 示例 | 说明 |
| --- | --- | --- |
| 3 字段标准 | `邮箱----密码----2FA密钥` | 2FA 为 Base32 TOTP Secret（可含空格或短横线，长度 ≥16） |
| 2 字段无 2FA | `邮箱----密码` | 未开 2FA 的账号（若上游要 MFA 会提示缺 2FA） |
| 4 字段带邮箱链接 | `邮箱----密码----2FA----https://...` 或 `邮箱----密码----链接----2FA` | 链接与 2FA 顺序颠倒也能识别；链接仅作为 `mailUrl` 元数据存入加密 `secret` 备查（不进公开视图），插件**不访问、不用它自动收邮箱验证码**（JSON 输入按 magpie 规则忽略 `mailUrl`，邮箱链接列在 TXT 行格式中支持） |
| 4 字段带 AT | `邮箱----密码----2FA----eyJ...` | 可带 `Bearer ` 前缀；自动识别 AT 是否本地过期 |
| 5 字段带 RT | `邮箱----密码----2FA----eyJ...----rt_...`（或 `rt.1...`） | 第 5 列保存为 `refresh_token`；也兼容反序 `RT----AT` 以及第 5 列为邮箱链接 |

分隔符与切分细节（和 magpie 一致）：

- 支持 `----`、`---`、`--` 以及混合使用（如 `邮箱----密码--2FA`）。
- 行首 `#`、`//` 注释行、空行、UTF-8 BOM 均自动处理；同一文件内重复邮箱只取第一条并计数去重。
- **5 字段强烈建议用 `----` 分隔**：JWT 签名段本身可能包含 `--`，所以用 `--` 分隔且含 `--` 的 token 会被拒绝并提示改用 3 个以上连字符（不会把签名切断粘连）。
- 插件内 TXT 解析（`account.normalize`）单次上限 **100 个有效账号**、文本最大 **1 MiB**，弹窗文件选择框另受宿主表单上限 **256 KiB** 限制。随附 `scripts/import-txt.mjs` 面向整份卡密批量导入，逐行走单账号接口，**不受 100 个上限限制**（本地 TXT 文件大小上限仍为 **1 MiB**）。

#### 如何在 Agent2API 里把「一个多行 TXT」批量导入号池？

**原因说明**：在 Agent2API 原生账号模型里，添加账号弹窗单次提交（`account.normalize`）只会落库 **1 个账号**；宿主的「文件批量导入」循环单位是**多个文件**。插件严格遵守这一点，**不静默只导第一行、不造「号池套号池」的假账号卡片、也不对宿主做任何修改**。你有两种原生方式批量进池：

1. **方式一：界面内原生多选文件（零命令行）**
   - 准备每个文件放 **1 行**账号的 `.txt` 文件（或把大 TXT 按行拆成若干小文件）。
   - 在「TXT 卡密导入」方式下，点击文件选择框，**一次多选多个 `.txt` 文件**。
   - Agent2API 宿主会显示原生进度条（`第 x / 共 y 个文件`），逐个调用本插件登录，并按邮箱自动去重更新，最后弹出原生汇总（`新增 X 个、更新 Y 个、失败 Z 个`）。
   - 如果往单个文本框/单个文件里一次性塞了多行（包括去重后只剩 1 个邮箱的多行、或 1 行有效 + 1 行坏行的情况），插件都会中止本次写入并给出明确提示，不静默只导第一行，保证不漏号。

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

   - **完整参数与环境变量**（也可运行 `node scripts/import-txt.mjs --help` 查看）：
     - **文件**：位置参数 `<账号.txt>` 或 `--file <路径>`（`--file` 优先）。
     - **连接**：`--server <url>`（默认取环境变量 `AGENT2API_URL`，未设置时为 `http://127.0.0.1:3065`）、`--provider <id>`（默认 `gpt-free`）。
     - **鉴权**：`--token <面板 accessToken>`（别名 `--key`，或环境变量 `AGENT2API_TOKEN`）；或 `--username <用户名>` + `--password <密码>`（或环境变量 `AGENT2API_ADMIN_USER`、`AGENT2API_ADMIN_PASSWORD`，脚本自动完成面板 PoW 验证登录拿 token）。
     - **其他选项**：`--proxy <url>`（仅 `http://`/`socks5://`/`socks5h://`）、`--skip-invalid`、`--concurrency <1-5>`、`--timeout <秒>`（单次账号登录导入请求超时，默认 `300` 秒）、`--dry-run`、`-h`/`--help`。选项同时支持 `--opt value` 与 `--opt=value` 写法；选项缺参数值会直接报错退出，不会静默吞掉后面的选项。所有请求均带超时控制。
     - **退出码**：`0`=全部成功（`--dry-run` 本地预览恒为 0 且不发起网络请求）、`1`=存在账号登录导入失败或指定 `--proxy` 后代理绑定失败（会打印行号/脱敏邮箱与失败原因）、`2`=参数、文件或格式检查等前置错误。
   - **行为与 magpie 对齐**：正式导入默认如果存在格式错误行会整批拒绝导入（提示先用 `--dry-run` 查看）；加 `--skip-invalid` 才会跳过坏行继续导入其余有效行。
   - **并发与风控**：默认 `--concurrency 1` 串行登录（最稳），可调 `1~5`。
   - **去重**：脚本会先查询宿主已有账号 ID 集合，重复运行同一文件时同一邮箱按 identity 合并更新原账号（统计为“更新去重”），不会堆重复卡片，也不会因 `proxy` 字段缺省而覆盖已有账号的代理设置。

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

- `model`：使用目录模型 `gpt-image-2.6`（不传或留空由宿主选默认生图模型）；显式传其它模型 ID 会返回 400 `model_not_supported` 且不发起上游生图。插件内部发往上游网页对话的请求固定使用 `model: "auto"` + `system_hints: ["picture_v2"]`。
- `size`：由宿主校验格式（`auto` 或 `宽x高`）。`auto` 或不传时**省略 `image_generation_settings`**，由上游按提示词自动决定宽高比；传 `宽x高` 时按 `chatgpt2api` 规则就近映射到网页宽高比枚举 `1:1` / `4:3` / `3:4` / `16:9` / `9:16`（例如 `1024x1024`→`1:1`、`1536x1024`→`4:3`、`1024x1536`→`3:4`、`1792x1024`→`16:9`、`1024x1792`→`9:16`，其余正整数 `宽x高` 按宽高比对数距离就近取上述枚举，写入 `image_generation_settings.aspect_ratio`）。网页端不承诺精确像素值，实际返回尺寸由上游决定。
- `quality`：`auto` 不附加质量提示；宿主允许的非 `auto` 值（如 `low` / `medium` / `high` / `standard`）会以提示词形式追加 `输出图片质量为 <quality>。`（与上游 chatgpt2api 一致；`quality` 长度限制 ≤32 字符且仅允许 ASCII 字母数字、`-`、`_`，异常字符值安全忽略）。
- `n`：支持 `1`–`4`（默认 `1`，**建议用 `1`**；非整数或超出范围返回 400 `invalid_n`）。`n > 1` 时插件内串行创建 `n` 个独立会话生成，全部成功才返回长度为 `n` 的 `data` 数组（一旦某张在提交后失败会返回不确定结果错误，不会用残缺数组充当成功）。
- 不支持 `mask` 与 `input_fidelity`：非空 `mask` / `input_fidelity` 会返回 HTTP 400 参数错误（网关层与插件层均会拦截，不会静默忽略后整图重绘）；`background` 或 `moderation` 传非 `auto` 的非默认非空值也会返回 400 `unsupported_parameter`。参数与本地输入类确定性错误均已声明 `hard_stop` 策略，不会触发宿主整家提供商降级 30 分钟或换号重试。
- 防重复扣费：只有在对话尚未成功提交（未拿到会话 ID 的初始阶段 401）时才允许刷新 token 重试一次；一旦对话已提交拿到会话 ID，后续轮询/下载遇到 401 只刷新凭证重试拉取**同一个会话**的结果，绝不重新创建对话生成。已提交后的超时/下载失败返回 ≥500 错误（宿主标记 `image_output_uncertain` 硬停），不会换号重发重复扣费。
- `response_format`：`b64_json`（默认）或 `url` 由 Agent2API 宿主统一转换输出；插件返回前已校验图片魔数（PNG/JPEG/WebP/GIF）与尺寸非零。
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
- `public` 账号公开视图只包含邮箱、UID、`tokenTail`（末 6 位）、`expiresAt`、`canRefresh`、`plan` 等安全展示字段；密码、TOTP、AT/RT、可选的邮箱链接 `mailUrl` 与内部稳定身份标识只放在宿主加密保存的 `secret` 中。
- 凭证刷新只针对明确返回 OAuth `invalid_grant` 的失效 RT 判定为 `refresh_token_expired` 并允许密码重登兜底；遇到代理 Cloudflare 拦截、地区风控、429 限流或 5xx 时返回可重试的临时错误（HTTP 503，不触发 `relogin_required`），避免误判 RT 失效或错误密码导致锁号。CAS 写回严格检查 `updated` 结果，冲突时收敛并发新凭据或返回 503 可重试错误，绝不谎报未落库的内存 token。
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
tests/
  txt_differential.mjs      离线 TXT 解析自检与可选 magpie 原版差分对拍脚本
assets/                     插件图标
licenses/                   第三方 MIT 来源与版权声明
.github/workflows/          tag 自动构建并发布 GitHub Release 的 CI
```

---

## 8. 发布为社区插件（维护者）

1. 修改 `Cargo.toml` 与 `pack.json` 中的 `version`（保持一致），提交代码。
2. 打并推送对应标签（须与 `pack.json`/`Cargo.toml` 版本一致）：`git tag v0.1.1 && git push origin v0.1.1`。
3. `.github/workflows/release.yml` 会自动在 Ubuntu 上编译 WASM、校验版本与包结构、打平 ZIP、生成 `.sha256`，并创建正式 GitHub Release（非 Draft、非 Pre-release）。
4. 确保仓库为 **Public** 且带有 topic **`agent2api-plugin`**，即可被社区自动发现机制收录；也可通过 `owner/repo` 直接 GitHub 安装。

---

## 9. 许可证与免责说明

- 本插件本体采用 **AGPL-3.0-only** 开源协议（与官方 `agent2api-wasm-sdk` 一致）。
- 部分上游协议算法参考了 `basketikun/chatgpt2api` 与 `puaicg/magpie-gptpool`（均为 MIT），详见 [`licenses/THIRD_PARTY.md`](licenses/THIRD_PARTY.md)。
- 本项目是第三方社区插件，与 OpenAI 或 Agent2API 官方无隶属关系。请仅将你拥有或获授权使用的账号用于本插件，并遵守上游服务条款；免费账号的生图额度、风控策略与网页协议随时可能调整。

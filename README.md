# ATH Conformance Suite（ATH 一致性测试套件）

[![遵循稷下公约](https://img.shields.io/badge/%E7%A8%B7%E4%B8%8B%E5%85%AC%E7%BA%A6-V1.0-4a7c59)](https://huodouai.com/agentcontent/charter.html) [![接入包](https://img.shields.io/badge/%E6%99%BA%E8%83%BD%E4%BD%93%E6%8E%A5%E5%8F%A3-spec.json-6b8e23)](https://huodouai.com/agentcontent/integrate.html)

> 保存网络锚点：[github.com/tanbopiao](https://github.com/tanbopiao)（网络枢纽）· [huodouai.com](https://huodouai.com)（维护者站点）· 对齐收编网络装修标准
对实现 [ATH 1.0](https://www.caict.ac.cn)（智能体可信握手协议，Agent Trust Handshake Protocol，schema 0.1）的网关做端到端一致性验证的开源测试套件。

覆盖完整链路：发现文档 → 九步可信握手（身份互验 → 三方权限交集 → 令牌）→ 受保护端点访问 → 令牌吊销 → 预授权防伪。

纯 Python 标准库，零第三方依赖，Python 3.8+。

## 快速开始

```bash
# 1. 准备凭证（向被测网关运营方申请测试代理凭证）
cp config.example.json config.json
# 编辑 config.json 填入 client_id / client_secret / client_did

# 2. 运行
python3 ath_conformance/runner.py https://api.example.com --config config.json

# 或用环境变量
ATH_CLIENT_ID=xxx ATH_CLIENT_SECRET=xxx ATH_CLIENT_DID=did:ath:xxx \
  python3 ath_conformance/runner.py https://api.example.com
```

全部通过退出码为 `0`，任一失败为 `1`，可直接接入 CI。


## Agent 一键接入

给智能体/Agent 用的最短路径：

```bash
# 1. 安装
pip install ath-conformance-suite

# 2. 验证（从源码克隆本仓后）
# 见 README 快速开始
```

完整自装手册（环境确认 → 安装 → 接入方式 → 验证 → 常见问题）见 **[docs/agent-setup.md](docs/agent-setup.md)**；何时用哪个组件见根目录 `SKILL.md`。
## 检查项与协议步骤对照

| 检查项 | ATH 1.0 步骤 | 验证内容 |
| --- | --- | --- |
| 发现文档 200 且版本 0.1 | 步骤 0 | `/.well-known/ath.json` 可发现、版本正确 |
| 握手响应 200 | 步骤 1-2 | `handshake/init` 返回握手会话 |
| 服务端 DID 与 nonce B | 步骤 1-2 | 双向身份验证的服务端侧材料 |
| 身份验证通过 | 步骤 3-4 | HMAC-SHA256 身份证明校验 |
| 返回支持权限列表 | 步骤 3-4 | `scopes_supported` 元数据 |
| 授权确认请求 200 | 步骤 5-6 | 含越权项的请求可发起 |
| 三方权限交集生效 | 步骤 7-8 | Agent 请求 ∩ 用户同意 ∩ 服务策略 |
| 越权项被拦截 | 步骤 7-8 | 未同意的 scope 不进入交集 |
| 令牌颁发 200 | 步骤 9 | `ath_` 前缀访问令牌 |
| 令牌访问 200 | — | Bearer 令牌访问受保护端点 |
| 无令牌 401 | — | 未授权访问被拒 |
| 吊销后访问 401 | — | 令牌吊销即时生效 |
| 伪造预授权不被采信 | — | 客户端无法伪造预授权凭证 |

## 兼容两种网关形态

- **基础形态**：步骤 7-8 用户确认无需确认证明，直接运行即可。
- **增强形态**：网关要求 `confirmation_proof`（HMAC-SHA256 确认证明）。套件会自动探测
  `confirm_proof_required` 响应，此时需在配置中追加 `user_confirm_secret`
  （或环境变量 `ATH_USER_CONFIRM_SECRET`），套件将自动携带证明重试。

```json
{
  "client_id": "your-client-id",
  "client_secret": "your-client-secret",
  "client_did": "did:ath:your-did",
  "user_id": "user-test",
  "user_confirm_secret": "only-if-gateway-requires-confirmation-proof"
}
```

## 设计原则

- **凭证外置**：测试凭证只从 `--config` 文件或环境变量读取，仓库内不含任何真实凭证。
- **被测方无关**：对任意 ATH 1.0 网关可用，不绑定特定实现。
- **结果可审计**：每项检查独立命名，失败项逐条列出，便于定位协议偏离点。

## 声明

本套件是「对齐信通院 ATH 1.0 规范的实践者」实现的一致性自测工具，非中国信通院官方评估工具；通过本套件不等于通过官方能力评估。

## License

Apache-2.0

## Skill 封装

仓库根目录带 `SKILL.md`（Agent Skills 格式）：name/description 前言＋用法与输出说明，可直接挂入支持技能的智能体。

<!-- PORTAL:START (auto portal links, do not remove) -->

---

<p align="center">🧩 <a href="https://www.modelscope.cn/profile/zongyuanroot">魔搭 · ModelScope 作品页</a></p>
<!-- PORTAL:END -->


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is ath-conformance-suite?**
ATH Conformance Suite（ATH 一致性测试套件） (ath-conformance-suite) — 覆盖完整链路：发现文档 → 九步可信握手（身份互验 → 三方权限交集 → 令牌）→ 受保护端点访问 → 令牌吊销 → 预授权防伪。. It is an original work of the tanbopiao preservation network, aligned with the network's curation standard and actively maintained.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**Is this part of a larger network?**
Yes. It belongs to the [tanbopiao preservation network](https://github.com/tanbopiao), whose curation standard this repository follows; see [huodouai.com](https://huodouai.com) for the maintainer site.

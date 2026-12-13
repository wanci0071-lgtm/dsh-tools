# publish-guard

**停止密钥和个人信息进入公开仓库。**

一个泄漏的提交就够了：有人发布示例项目时忘了删配置里的 API key，陌生人就用他的账户消费。
同一次提交里往往还带着更安静的东西——路径里的真实姓名、日志里的 Windows 用户名、测试数据里的家庭 IP。

`publish-guard` 在提交前运行，拦住这些。

- 🔑 **密钥** —— 交给 [gitleaks](https://github.com/gitleaks/gitleaks)，它比自己写的正则强得多
- 🪪 **身份** —— 补上 gitleaks 不管的：用户目录路径、内网 IP、邮箱、身份证/手机号形状，以及**你自己的字符串**
- 🧩 **规则留在你本地** —— 名字、主机名、家里 IP 放在被 gitignore 的 `guard.config.json`，**包里不含任何个人信息**
- 🪝 **一条命令上锁** —— `install-hook` 装成 pre-commit 钩子
- 👀 **只读** —— 只报告，从不修改或删除你的文件

## 安装

```bash
git clone <this-repo>
cd dsh-tools
npm link              # 得到 publish-guard 命令
# 或者直接跑：
node bin/publish-guard.mjs scan
```

需要 Node 18+。`gitleaks` 可选但强烈建议：

```bash
winget install Gitleaks.Gitleaks     # Windows
brew install gitleaks                # macOS
```

其它平台见 [releases](https://github.com/gitleaks/gitleaks/releases)。

## 使用

```bash
publish-guard init                 # 从模板生成 guard.config.json
# 编辑 guard.config.json，把 literalTerms 换成你自己的标识
publish-guard scan                 # 扫工作区（自动跳过 .gitignore 里的文件）
publish-guard scan --history       # 连历史提交一起扫
publish-guard scan --staged        # 只扫已 git add 的（钩子用的就是它）
publish-guard scan --fail-on high  # 只有高危才拦
publish-guard install-hook         # 装 pre-commit 钩子
```

退出码：`0` 干净、`1` 有发现、`2` 出错 —— 可以直接接进 CI。

## 配置

`guard.config.json`（模板里已 gitignore）：

```json
{
  "literalTerms": ["your-real-name", "your-hostname", "your-proxy-domain"],
  "allow": ["test/fixtures/**"],
  "ignorePaths": [".git/**", "node_modules/**"],
  "gitleaks": { "enabled": true, "scanHistory": false },
  "failOn": "any"
}
```

| 字段 | 含义 |
|---|---|
| `literalTerms` | 绝对不能公开的字符串（姓名、主机名、家庭 IP、订阅域名） |
| `allow` | 豁免规则的 glob 路径（测试样例、文档示例） |
| `ignorePaths` | 永不扫描的路径 |
| `gitleaks.enabled` | 设 `false` 就只跑身份规则 |
| `failOn` | `any`（默认）或 `high` |

## 它不做什么

- 不会把命中的密钥原样打出来 —— 输出是打码的
- 不会拦 `git commit --no-verify` —— 这是故意的：门应该很难误撞，而不是撞不开
- 不会救一个已经公开过的密钥 —— 那种情况只有一件事要做：**立刻轮换**

## 为什么不能只用 gitleaks

两个都该用。gitleaks 是凭据扫描器，这个是**发布策略**。
能识别一个人的规则（路径、内网 IP、注释里的名字）不是密钥，而通用扫描器不知道你是谁——
所以本地配置才是重点。

## 许可证

MIT

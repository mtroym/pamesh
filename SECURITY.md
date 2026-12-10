# 安全问题报告 / Security Policy

## 中文

### 支持的版本

| 版本 | 是否修复安全问题 |
|---|---|
| 最新的 0.0.x | 修，在下一个版本里发 |
| 更早的 0.0.x | 不修，不回补；请升级到最新版本 |

0.x 期间线上协议和接口都可能不兼容地改，修复只进最新版本。

### 怎么报告

发现安全问题（比如能绕过名册认证、解出别人的消息、让 Hub 越权、让节点在本机越界）时，**请不要开带细节的公开 issue**。

- **首选：GitHub 私密漏洞报告**（仓库页面的 Security → Report a vulnerability）。这个入口要等仓库公开以后才能开启，
  仓库还是私有的时候用不了。
- **备用渠道**：私密漏洞报告用不了时，开一个**不含任何漏洞细节**的 issue，标题写「请求安全联系方式」，
  请维护者给一个私下联系的方式。细节等私下联系上以后再给。

报告里尽量写清：影响哪个 crate 和版本（或提交）、怎么复现、可能的影响。我们会私下回复，商量修复和披露时间。

本项目还没有经过外部安全审计，信任模型和已知限制见 README「信任模型和已知限制」。

## English

### Supported versions

| Version | Security fixes |
|---|---|
| Latest 0.0.x | Yes, shipped in the next release |
| Older 0.0.x | No backports; please upgrade to the latest release |

During 0.x wire protocols and APIs may change incompatibly, and fixes only go into the latest release.

### Reporting

If you find a security issue (for example bypassing roster authentication, decrypting someone else's messages, making
a Hub exceed its authority, or letting a node escape its local boundaries), **please do not open a public issue with
details**.

- **Preferred: GitHub private vulnerability reporting** (Security → Report a vulnerability on the repository page). This can
  only be enabled once the repository is public; it is not available while the repository is private.
- **Fallback**: if private reporting is unavailable, open an issue **without any vulnerability details**,
  titled "Request for security contact", and ask the maintainers for a private way to reach them.
  Share the details only after a private channel is set up.

Please include the affected crate and version (or commit), reproduction steps and the possible impact. We will reply
privately and agree on a fix and disclosure timeline.

The project has not been externally audited yet; see "Trust model and known limitations" in the README.

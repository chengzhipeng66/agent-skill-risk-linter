# agent-skill-risk-linter

[English](README.md)

一个面向 AI Agent Skill、插件和指令包的本地静态风险检查与版本差异工具。

Agent 扩展可能影响 Shell、文件系统、网络请求、凭证和依赖安装。本项目在安装
或更新扩展之前，把常见高风险模式转换为可定位、可解释、可供人工复核的结果。

> **当前为 Alpha 版本：** 检查结果只是复核信号，不代表文件一定恶意；没有
> 发现也不代表绝对安全。本工具不能替代沙箱、最小权限、依赖审查和人工判断。

## 首版能力

- 扫描 Markdown、JSON、YAML、Shell、Python、JavaScript 等文本文件；
- 内置 13 条透明规则，覆盖破坏性命令、Prompt Injection、凭证访问、数据外传、
  网络、持久化和供应链风险；
- 比较两个版本，只针对新增风险决定 CI 是否失败；
- 输出终端文本、JSON 和 SARIF；
- 自动遮盖证据片段中常见的 Token 值；
- 本地运行，零运行时依赖，不需要 API Key；
- 不跟随符号链接，也不会执行任何被扫描内容。

## 快速开始

需要 Python 3.9 或更高版本：

```bash
python -m pip install -e .
skill-risk scan path/to/skill
```

扫描仓库中专门用于演示的危险样例：

```bash
skill-risk scan examples/unsafe-skill.md
```

比较新旧版本：

```bash
skill-risk compare old-skill/ new-skill/ --fail-on high
```

生成 JSON 或 SARIF：

```bash
skill-risk scan path/to/skill --format json --output risk-report.json
skill-risk scan path/to/skill --format sarif --output risk-report.sarif
```

默认在发现 `high` 或 `critical` 风险时返回退出码 1。使用
`--fail-on none` 可以只生成报告、不阻断流程。`compare` 只根据新增风险判断。

## 设计原则

1. 被扫描内容始终作为数据处理，绝不执行；
2. 默认完全在本地运行，不上传代码、不发送遥测；
3. 每项结果包含规则编号、位置、证据、等级和原因；
4. 重点比较更新带来的新增攻击面；
5. 不把正则匹配包装成“已经确认的漏洞”。

完整规则请查看 [docs/RULES.md](docs/RULES.md)，贡献说明见
[CONTRIBUTING.md](CONTRIBUTING.md)，安全问题请按照 [SECURITY.md](SECURITY.md)
提交。

## 开发与测试

```bash
python -m unittest discover -s tests -v
python -m skillrisk scan tests/fixtures/unsafe-skill --fail-on none
```

## 许可证

MIT

主要维护者：[Zhipeng Cheng](https://github.com/chengzhipeng66)。

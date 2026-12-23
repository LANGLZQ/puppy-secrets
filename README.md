# 小狗密钥库（puppy-secrets）v1.0.0

本地加密密钥管理：项目/环境分组、密钥增删改查、版本历史与回滚、.env 导入导出、访问审计日志、掩码显示。

## 功能
- 项目 → 环境（默认 dev/staging/prod，可自定义）→ 密钥三级组织；环境间 diff 对比（独有/值不同/相同）、跨环境复制
- 密钥增删改查：更新自动留版本历史、可回滚到任意历史版（回滚本身也可再回滚）、删除需确认；弱值警告（太短/常见弱值/占位符）
- 引用插值：`${KEY}` 同环境、`${env.KEY}` 跨环境，循环引用与缺失引用明确报错
- .env 导入导出：解析 export 前缀/单双引号/注释/行内注释，坏行单独报告，已存在默认跳过；导出明文（文件权限 600）或掩码版，引用默认展开
- 访问审计日志：创建/读取/更新/删除/导入/导出全记录，**永不记录密钥值**；可导出 CSV/JSON
- 搜索（按名/注释，不搜值）、轮换提醒（超过 N 天未更新清单）、改主口令
- 掩码显示：列表/读取默认掩码，`--show` 才明文；CLI 设值可用 `--from-env` 避免明文进 shell 历史

## 加密（诚实说明）
- 装有 `cryptography` 库时优先 **AES-256-GCM**；否则纯标准库：PBKDF2-HMAC-SHA256（20 万轮）派生密钥 + HMAC-SHA256 计数器流加密 + Encrypt-then-MAC 认证。**后者是自研组合、非 AES**，文件里 algorithm 字段会如实标注当前后端（`puppy_secrets.py backend` 可查）。
- 主口令忘记无法恢复（没有后门）；口令强度直接决定安全性，请用长口令并备份密钥库文件。
- 这是单机本地工具：没有团队权限/RBAC、没有云同步、没有动态密钥与自动轮换。高敏感/团队场景请评估 Infisical、HashiCorp Vault/OpenBao、1Password 等专业工具。
- 导出明文 .env 后请妥善保管并及时删除；不要把密钥库文件与主口令放在同一处。

## 运行
```bash
python puppy_secrets.py                 # 图形界面
python puppy_secrets.py --version
export PUPPY_SECRETS_PASSWORD='你的长主口令'   # 或交互输入（不建议 --password 写命令行）
python puppy_secrets.py init
python puppy_secrets.py project-add myapp
MY_KEY='sk-...' python puppy_secrets.py set myapp prod API_KEY --from-env MY_KEY
python puppy_secrets.py list myapp prod          # 掩码
python puppy_secrets.py get myapp prod API_KEY --show
python puppy_secrets.py import-env myapp dev .env
python puppy_secrets.py export-env myapp prod -o .env.prod
python puppy_secrets.py history myapp prod API_KEY && python puppy_secrets.py rollback myapp prod API_KEY 1
python puppy_secrets.py audit --export audit.csv
python -m unittest discover -s tests -v
```

纯标准库 + tkinter（cryptography 可选），无广告、无会员、无捆绑弹窗。打包：`pip install pyinstaller && python build.py`。

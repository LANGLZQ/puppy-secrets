# 更新日志

## v1.0.0
- 首版：项目/环境/密钥三级管理、增删改查与掩码、版本历史与回滚、引用插值 ${KEY}/${env.KEY}（循环检测）、.env 导入导出（明文/掩码）、环境 diff/跨环境复制、搜索、轮换提醒、审计日志（不记值）与导出、改主口令
- 加密：cryptography 可用时 AES-256-GCM，否则标准库 PBKDF2-HMAC-SHA256 + HMAC 流加密 + Encrypt-then-MAC（诚实标注非 AES）；错口令/篡改认证失败拒绝打开
- 中文界面、命令行、14 个单元测试、PyInstaller 打包与 GitHub Actions 三平台工作流

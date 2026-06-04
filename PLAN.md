# 项目框架搭建计划

## Context

本项目是一个**多用户加密方案**的实现，用于保护**多元高次多项式函数**。加密对象：
- **自变量 (x) 和系数**: 同态数据封装加密
- **幂指数**: CTR-SS 加密

数据格式已选定方案 C（嵌套分离结构）。

## 第一步：创建目录结构

```
yuandaima/
├── flaskProject/                    # 后端 Flask API
│   ├── manage.py                    # 主入口（空文件占位）
│   ├── config.py                    # 配置文件（空文件占位）
│   ├── requirements.txt            # Python 依赖
│   └── app/
│       ├── __init__.py
│       ├── api/
│       │   └── __init__.py
│       └── crypto/
│           └── __init__.py
├── desk/                            # 桌面客户端（空）
│   └── .gitkeep
├── vue/                             # 前端 Web（空）
│   └── .gitkeep
├── CLAUDE.md                        # 已有
├── progress.txt                     # 已有
└── feature_list.json                # 已有
```

## 后续实施计划表

| 序号 | 模块 | 文件 | 说明 | 状态 |
|------|------|------|------|------|
| 1 | 配置 | config.py | 数据库连接、密钥、Token配置 | 待实施 |
| 2 | 工厂函数 | app/__init__.py | Flask create_app()，注册蓝图 | 待实施 |
| 3 | 数据模型 | app/models.py | User/Project/DataRecord/Result 表 | 待实施 |
| 4 | 认证模块 | app/api/auth.py | 注册/登录/改密/Token鉴权装饰器 | 待实施 |
| 5 | 用户管理 | app/api/user.py | 管理员对用户的CRUD | 待实施 |
| 6 | 项目管理 | app/api/project.py | 项目的CRUD（含多项式定义） | 待实施 |
| 7 | 计算模块 | app/api/compute.py | 加密数据上传/评估/结果查询 | 待实施 |
| 8 | 同态加密 | app/crypto/homomorphic.py | 系数和变量的同态数据封装 | 待实施 |
| 9 | CTR-SS | app/crypto/ctr_ss.py | 幂指数的CTR-SS加密 | 待实施 |
| 10 | 评估逻辑 | app/crypto/evaluate.py | 对加密数据执行多项式求值 | 待实施 |
| 11 | 基础工具 | app/crypto/SM3.py | SM3哈希算法 — 已审查，5项待修复 | 🔍 已审查 |
| 12 | 主入口 | manage.py | 创建app + 注册全部路由 | 待实施 |
| 13 | 依赖 | requirements.txt | Flask/SQLAlchemy/psycopg2等 | 待实施 |

## 验证

- 目录结构创建完成，所有占位文件就位
- requirements.txt 包含所需依赖

## 已确定项

| 事项 | 决定 |
|------|------|
| 技术栈 | Flask + PostgreSQL + Token 鉴权 |
| 架构分层 | flaskProject/ + desk/ + vue/ 三层 |
| 多项式数据格式 | 方案 C: 嵌套分离结构（系数/指数分数组） |
| 加密对象 | 自变量(x) + 系数 → 同态封装；幂指数 → CTR-SS |
| 当前阶段 | 先搭后端框架，前端/桌面端留空 |

## 待定项

| 序号 | 事项 | 说明 | 状态 |
|------|------|------|------|
| 1 | 具体业务流程 | 需与团队成员讨论确定 | ⚠️ 待讨论 |
| 2 | 加密算法具体实现 | 用户后续提供自定义方案细节 | ⚠️ 待定 |
| 3 | 邮件验证功能 | 是否需要邮箱验证等额外功能 | ⚠️ 待定 |
| 4 | Admin 角色设计 | 管理员是独立表还是用 role 字段区分 | ⚠️ 待定 |
| 5 | Token 刷新机制 | 是否需要 refresh_token | ⚠️ 待定 |

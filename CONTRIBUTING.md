# 参与开发

## 分支与提交

- `main` 是 Disposition 正式主分支，接收通过检查并经 Pull Request 合入的改动。
- `disposition-dev` 是日常开发分支；完成并通过检查后，通过 Pull Request 合入 `main`。
- `disposition-native-backup` 为代码备份分支，不承接日常开发。
- 提交信息使用 `<type>(<scope>): <简体中文主题>`，类型和范围遵循仓库 [CLAUDE.md](CLAUDE.md)。
- 不提交本地配置、凭据、运行数据或构建产物。

## 本地检查

提交 Pull Request 前，按改动范围运行：

```bash
gofmt -w <changed-go-files>
go build ./...
go vet ./...

# 涉及数据库的 Go 测试：先将 DISPOSITION_PG_DSN 指向隔离临时测试库，测完删除
# 不要连接正在使用的业务库
go test ./server -run '<相关测试>' -count=1

cd web
npm ci
npx tsc --noEmit --pretty false
npm run build:static
npx playwright install chromium
npm run test:e2e
```

- 需要 `embedui` 构建验证时：`rm -rf server/webui/dist && cp -r web/out server/webui/dist && CGO_ENABLED=0 go build -tags embedui -trimpath -o disposition ./cmd/disposition`。
- 浏览器回归默认以 mock API 数据运行，不会连接真实目标。
- 部署相关改动（Dockerfile、Compose、安装/更新脚本、启动脚本）需同时检查 [docs/部署指南.md](docs/部署指南.md) 与实际构建/启动命令是否一致。

## 文档

- 面向使用者的文档放在 `docs/`，入口为 [docs/README.md](docs/README.md)；开发计划/评审/实现记录放在 `dev_docs/`，命名遵循 `CLAUDE.md`。
- 功能、架构、配置项、页面或部署流程变化时，同步更新 README、使用指南、部署指南及相关专题文档。
- 文档使用简体中文，不使用 emoji，命令与配置示例应可直接执行。

## Pull Request

- 说明问题背景、实现方式和用户可见影响。
- 列出已运行的检查及结果；未运行的检查要明确标注。
- UI 改动附桌面与窄屏截图，或说明为什么不适用。
- 涉及授权、扫描边界、凭据或外部通信的改动，单独说明安全影响与测试范围。
- 保持改动聚焦，不在同一 Pull Request 中混入无关重构。

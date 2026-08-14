# 云端与本地 Windows 工作流

## 结论

云端容器与本地目录不是同一块磁盘。使用 Git 仓库作为唯一同步源：

```mermaid
flowchart LR
    C["Codex云端工作副本"] <-->|push / pull| G["GitHub远程仓库"]
    G <-->|clone / pull / push| W["本地Windows工作副本"]
```

GitHub 账号授权让 Codex 云端可以访问指定仓库；本地仍使用你的 Git 凭据。不要把 ETW 日志、样本、密钥或个人数据提交到公开仓库。

## 第一次建立远程仓库

在 GitHub 创建空仓库，例如 `agent-edr`，不要预先生成 README。然后在当前项目目录执行：

```bash
git init
git add .
git commit -m "chore: bootstrap agent-edr architecture"
git branch -M main
git remote add origin https://github.com/<owner>/agent-edr.git
git push -u origin main
```

如果通过 ChatGPT/Codex 云端使用，需要在 Codex 环境设置中连接 GitHub，并只授权该仓库。

## 本地 Windows 获取项目

```powershell
git clone https://github.com/<owner>/agent-edr.git
cd agent-edr
./scripts/build.ps1
```

日常同步：

```powershell
git pull --rebase
# 修改与测试
git add .
git commit -m "实现内核进程 ETW 采集"
git push
```

## Handoff 与普通 Git 的区别

- ChatGPT 桌面端的 Local/Worktree 模式可以使用 Handoff，由 Codex协助在两个 checkout 之间移动工作。
- 当前这种独立云端容器到本地电脑，最通用、可审计的方式是提交到远程分支后在本地拉取。
- 不提交到 Git 的临时文件、构建产物和 `.gitignore` 文件不会自动出现在另一端。

## 推荐分支

```text
main                       可运行主线
feature/etw-process        进程ETW
feature/etw-file-network   文件与网络ETW
feature/execution-broker   Tool Call根进程绑定
feature/ocsf-extension     EADR扩展Schema
```

当前仓库是公开仓库。每次提交前必须检查终端路径、命令行、样本名、IP、调试日志、运行时数据库和密钥；
这些本机证据只留在受控环境中，不进入 Git 历史。

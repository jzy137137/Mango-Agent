# fwmap 更新与版本跟踪（2026-12-15）

## 现状

以前使用的是下载的 snapshot：

```text
D:\chatgpt\fwmap\fwmap-main
```

它不是 git 仓库，无法 `git pull`，同门更新后这边不会跟着变。

现在改为：

```text
D:\chatgpt\fwmap\fwmap-upstream
```

这是一个完整 git clone，当前 HEAD：

```text
0b254eb docs: 整理 R13 界面预览、独立复核和项目导航，停止跟踪本机缓存
```

旧的 `fwmap-main` 暂时保留，作为 Ghidra/JDK 和回退来源。

## 插件如何找到 fwmap

`plugins/fwmap/plugin.py` 的优先级：

```text
1. FWMAP_SOURCE 环境变量
2. <chatgpt>/fwmap/fwmap-upstream（git clone，优先）
3. <chatgpt>/fwmap/fwmap-main（旧 snapshot，fallback）
4. D:\chatgpt\fwmap\fwmap-upstream / fwmap-main
```

JDK：

```text
FWMAP_JAVA_HOME
JAVA_HOME
PATH 中的 java
```

Ghidra：

```text
FWMAP_GHIDRA / GHIDRA_HOME / GHIDRA_INSTALL_DIR
否则找 fwmap 包内或旧 snapshot 的 tools/ghidra*
当前找到：D:\chatgpt\fwmap\fwmap-main\tools\ghidra_12.2_PUBLIC
```

注意：上游 Git 仓库不跟踪 `tools/`，Ghidra 是机器本地资源。
新机器需要自己安装 Ghidra 并设置 `GHIDRA_HOME`，或保留旧 snapshot 的 Ghidra。

## 更新命令

### 只检查

```powershell
python -X utf8 tools/update_fwmap.py --check
```

### 真正更新

```powershell
python -X utf8 tools/update_fwmap.py
```

脚本会：

```text
1. 确认 fwmap 是 git clone
2. 工作区不干净时拒绝更新
3. git fetch --prune --tags
4. 显示落后的 commit
5. git pull --ff-only
6. 跑 fwmap doctor
7. 跑 agent.py plugin test
8. 可选跑 routes smoke
```

### 带 routes smoke

```powershell
python -X utf8 tools/update_fwmap.py `
  --smoke-binary D:\chatgpt\ac20-reference\squashfs-root\bin\httpd `
  --smoke-rootfs D:\chatgpt\ac20-reference\squashfs-root
```

### 离线检查

```powershell
python -X utf8 tools/update_fwmap.py --check --no-fetch
```

## 更新后验证

```text
tools/update_fwmap.py 已自动跑：
  fwmap doctor
  agent.py plugin test
  routes smoke（可选）

这次额外人工验证了：
  plugin.fwmap.m2 / m3 / auth 在上游 clone 上运行成功
  （使用旧 snapshot 的 Ghidra + 系统 JDK 25）
```

注意：`fwmap doctor` 可能因为缺离线 NVD 返回非零，这是环境提示，
不代表插件不可用；`plugin test` 和 routes/m2/m3/auth 是更直接的兼容性检查。

## 回退

```powershell
git -C D:\chatgpt\fwmap\fwmap-upstream log --oneline
git -C D:\chatgpt\fwmap\fwmap-upstream checkout <旧commit>
```

更推荐：

```powershell
git -C D:\chatgpt\fwmap\fwmap-upstream checkout 0b254eb
```

## 插件兼容性注意

当前插件包装的命令接口：

```text
doctor / scan / check / knowledge
routes / m2 / m3 / auth
```

上游若修改 CLI 参数或输出格式，插件可能需要小幅适配。  
更新流程中的 `plugin test` 和 smoke 就是为了提前发现这种变化。

目前没有静默自动更新；更新后先验证，再用于分析。

## 本次验证

```text
upstream clone：0b254eb
plugin.fwmap.routes / m2 / m3 / auth：在 upstream clone 上运行成功
update_fwmap.py --check --no-fetch：通过
update_fwmap.py --check（含 git fetch）：通过
模拟上游 v1 -> v2：ff-only pull 成功（临时本地 bare remote 测试，已清理）
```

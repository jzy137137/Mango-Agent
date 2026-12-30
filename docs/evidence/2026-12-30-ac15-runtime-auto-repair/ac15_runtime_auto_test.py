import json, os, sys, time
from pathlib import Path
sys.path.insert(0, '/home/vboxuser/mango-agent')
from mango.dynamic import adapter_executor, init_runtime, new_firmware_runner, runtime_env
from mango.dynamic.repair_loop import AutoRepairLoop

rootfs='/home/vboxuser/ac15-runtime-auto/rootfs'
adapter=json.loads(Path('/tmp/ac15-v4-final-adapter.json').read_text(encoding='utf-8-sig'))
os.environ['MANGO_PROBE_ASSET_ROOTS']='/home/vboxuser/ac15-shim-assets'
summary={'schema':'mango-ac15-runtime-auto-repair/1','rootfs':rootfs,
         'asset_roots':os.environ['MANGO_PROBE_ASSET_ROOTS'],
         'assistance':'runtime-assisted NVRAM shim/data via MANGO_PROBE_ASSET_ROOTS'}
last={'exe':None}
calls=[]
def attempt(a):
    exe=adapter_executor.AdapterExecutor(rootfs, timeout=20.0, http_host='192.168.0.1', http_port=80)
    run=exe.run(a)
    accepted=exe.finalize_acceptance(a, run)
    calls.append({'status':accepted.get('status'), 'history':accepted.get('history',[])})
    if accepted.get('status') not in ('accepted','executed'):
        exe.terminate_children(); exe.cleanup_interfaces()
    else:
        last['exe']=exe
    return accepted
def chat(*args, **kwargs):
    raise AssertionError('LLM repair must not be called for deterministic runtime assets')
summary['llm_called']=False
try:
    runtime_env.ensure_proc_mounts(rootfs, log=print)
    loop=AutoRepairLoop(rootfs, {'facts':{}, 'briefing':{}, 'service_script':'etc_ro/init.d/rcS'},
                        adapter, chat, max_rounds=2, max_tokens=10,
                        attempt_fn=attempt, init_runtime_probe=False)
    result=loop.run()
    summary['loop_status']=result.get('status')
    summary['rounds']=result.get('rounds')
    summary['elapsed_s']=result.get('elapsed_s')
    summary['repair_history']=result.get('repair_history')
    summary['attempt_statuses']=[c['status'] for c in calls]
    if result.get('status')=='accepted':
        accepted=result.get('adapter') or adapter
        Path('/tmp/ac15-runtime-auto-accepted.json').write_text(json.dumps(accepted,ensure_ascii=False,indent=2),encoding='utf-8')
        ident=init_runtime.verify_listener_identity(rootfs, host='192.168.0.1', port=80, expected_binaries=['/bin/httpd'])
        summary['service_identity']={'verified':ident.get('verified'),'expected_binaries':ident.get('expected_binaries'),'expected_binary_sha256':ident.get('expected_binary_sha256'),'matched_count':len(ident.get('matched') or [])}
        summary['accepted_has_runtime_assets']=any(
            s.get('kind')=='copy_host_file' and (s.get('args') or {}).get('dst') in ('/lib/libnvram_shim.so','/dev/nvram')
            for a in (accepted.get('actions') or []) for s in (a.get('steps') or []))
except Exception as exc:
    summary['exception']=f'{type(exc).__name__}: {exc}'
finally:
    try:
        if last['exe'] is not None:
            last['exe'].terminate_children(); last['exe'].cleanup_interfaces()
    except Exception as exc:
        summary['cleanup_error']=f'{type(exc).__name__}: {exc}'
    try: new_firmware_runner._terminate_rootfs_processes(rootfs)
    except Exception as exc: summary['kill_error']=f'{type(exc).__name__}: {exc}'
    try: runtime_env.release_proc_mounts(rootfs, log=print)
    except Exception as exc: summary['umount_error']=f'{type(exc).__name__}: {exc}'
    summary['generated_at']=time.strftime('%Y-%m-%dT%H:%M:%S%z')
    Path('/tmp/ac15-runtime-auto-summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(summary,ensure_ascii=True,indent=2))

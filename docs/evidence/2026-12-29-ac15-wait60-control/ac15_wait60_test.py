import json, sys, time
from pathlib import Path
sys.path.insert(0, '/home/vboxuser/mango-agent')
from mango.dynamic import adapter_executor, init_runtime, new_firmware_runner, runtime_env
rootfs='/home/vboxuser/ac15-wait60-test/rootfs'
adapter=json.loads(Path('/tmp/ac15-v4-final-adapter.json').read_text(encoding='utf-8-sig'))
summary={'schema':'mango-ac15-wait60-control/1','rootfs':rootfs,'host':'192.168.0.1','port':80,'expected':['/bin/httpd'],'adapter_name':adapter.get('name'),'wait_timeout_s':60.0}
exe=None
def tail(path, limit=4000):
    try:
        data=Path(path).read_bytes()
        return data[-limit:].decode('utf-8','replace')
    except OSError as exc:
        return f'{type(exc).__name__}: {exc}'
started=time.time()
try:
    runtime_env.ensure_proc_mounts(rootfs, log=print)
    exe=adapter_executor.AdapterExecutor(rootfs, timeout=60.0, http_host='192.168.0.1', http_port=80, allowed_host_source_prefixes=('/usr/bin/qemu-',))
    summary['preflight_warnings']=exe.preflight(adapter)
    run=exe.run(adapter)
    accepted=exe.finalize_acceptance(adapter, run)
    summary['adapter_status']=accepted.get('status')
    summary['elapsed_s']=round(time.time()-started,2)
    steps=[]
    for item in accepted.get('history',[]):
        r=item.get('result') or {}
        steps.append({'action':item.get('action'),'kind':(item.get('step') or {}).get('kind'),'ok':bool(r.get('ok')),'status':r.get('status'),'host':r.get('host'),'port':r.get('port'),'pid':r.get('pid')})
    summary['adapter_steps']=steps
    summary['process_log_tails']=[{'pid':item.get('proc').pid,'log':item.get('log'),'tail':tail(item.get('log'))} for item in (exe._processes or [])]
    snap=init_runtime.scan_process_tree(rootfs)
    summary['scan_summary']=snap.get('summary')
    summary['listeners']=[{'protocol':i.get('protocol'),'address':i.get('address'),'port':i.get('port'),'owners':[{'pid':o.get('pid'),'target_binary':o.get('target_binary'),'binary_sha256':o.get('binary_sha256'),'cmdline':o.get('cmdline')} for o in (i.get('owners') or [])]} for i in (snap.get('listeners') or []) if int(i.get('port') or 0)==80]
    if accepted.get('status') in ('accepted','executed'):
        ident=init_runtime.verify_listener_identity(rootfs, host='192.168.0.1', port=80, expected_binaries=['/bin/httpd'])
        summary['service_identity']={'verified':ident.get('verified'),'expected_binaries':ident.get('expected_binaries'),'expected_binary_sha256':ident.get('expected_binary_sha256'),'matched_count':len(ident.get('matched') or [])}
    else:
        summary['error']='adapter did not accept'
except Exception as exc:
    summary['exception']=f'{type(exc).__name__}: {exc}'
finally:
    try:
        if exe is not None:
            exe.terminate_children(); exe.cleanup_interfaces()
    except Exception as exc:
        summary['cleanup_error']=f'{type(exc).__name__}: {exc}'
    try:
        new_firmware_runner._terminate_rootfs_processes(rootfs)
    except Exception as exc:
        summary['kill_error']=f'{type(exc).__name__}: {exc}'
    try:
        runtime_env.release_proc_mounts(rootfs, log=print)
    except Exception as exc:
        summary['umount_error']=f'{type(exc).__name__}: {exc}'
    summary['generated_at']=time.strftime('%Y-%m-%dT%H:%M:%S%z')
    Path('/tmp/ac15-wait60-summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(summary,ensure_ascii=True,indent=2))

import json, os, sys, time
from pathlib import Path
sys.path.insert(0, '/home/vboxuser/mango-agent')
from mango.dynamic import adapter_executor, dynamic_runner, init_runtime, runtime_env
from mango.dynamic import new_firmware_runner

rootfs = '/home/vboxuser/identity-gate-dir615/rootfs'
adapter_path = '/tmp/identity_gate_dir615_adapter.json'
adapter = json.loads(Path(adapter_path).read_text(encoding='utf-8-sig'))
summary = {'schema': 'mango-identity-gate-dir615-control/1', 'rootfs': rootfs,
           'host': '192.168.0.1', 'port': 80, 'expected': ['/sbin/httpd']}
exe = None
try:
    runtime_env.ensure_proc_mounts(rootfs, log=print)
    exe = adapter_executor.AdapterExecutor(
        rootfs, timeout=8.0, http_host='192.168.0.1', http_port=80,
        allowed_host_source_prefixes=('/usr/bin/qemu-',))
    summary['preflight_warnings'] = exe.preflight(adapter)
    started = exe.run(adapter)
    accepted = exe.finalize_acceptance(adapter, started)
    summary['adapter_status'] = accepted.get('status')
    summary['adapter_history_tail'] = accepted.get('history', [])[-8:]
    if accepted.get('status') not in ('accepted', 'executed'):
        summary['error'] = 'adapter did not accept'
    else:
        snap = init_runtime.scan_process_tree(rootfs)
        listeners = [item for item in snap.get('listeners') or []
                     if int(item.get('port') or 0) == 80]
        summary['scan_summary'] = snap.get('summary')
        summary['scan_listeners'] = [
            {'protocol': item.get('protocol'), 'address': item.get('address'),
             'port': item.get('port'),
             'owners': [{'pid': o.get('pid'),
                         'target_binary': o.get('target_binary'),
                         'binary_sha256': o.get('binary_sha256'),
                         'cmdline': (o.get('cmdline') or [])[:6]}
                        for o in (item.get('owners') or [])]}
            for item in listeners
        ]
        direct = init_runtime.verify_listener_identity(
            rootfs, host='192.168.0.1', port=80,
            expected_binaries=['/sbin/httpd'])
        wrong = init_runtime.verify_listener_identity(
            rootfs, host='192.168.0.1', port=80,
            expected_binaries=['/bin/false'])
        summary['direct_verify'] = {
            'verified': direct.get('verified'),
            'expected_binaries': direct.get('expected_binaries'),
            'expected_binary_sha256': direct.get('expected_binary_sha256'),
            'matched': len(direct.get('matched') or [])}
        summary['wrong_expected_verify'] = {
            'verified': wrong.get('verified'),
            'expected_binaries': wrong.get('expected_binaries'),
            'matched': len(wrong.get('matched') or [])}

        def verifier():
            return init_runtime.verify_listener_identity(
                rootfs, host='192.168.0.1', port=80,
                expected_binaries=['/sbin/httpd'])

        runtime = {'label': 'dir615-existing-adapter', 'prefix': [], 'exe': '',
                   'args': [], 'cwd': '/'}
        request = {'method': 'GET', 'path': '/login.asp',
                   'host': '192.168.0.1', 'port': 80,
                   'headers': {'Host': '192.168.0.1:80', 'Connection': 'close'}}
        session = dynamic_runner.ServiceSession(
            runtime, port=80, host='192.168.0.1', external_service=True,
            identity_verifier=verifier, identity_gate=True)
        if session.start():
            result = session.request(request, timeout=5.0)
            summary['gate_request'] = {
                'status': result.get('status'),
                'http_status': result.get('http_status'),
                'resp_len': result.get('resp_len'),
                'service_identity': result.get('service_identity')}
            session.stop()
        else:
            summary['gate_request'] = {'start_error': session.error}

        def wrong_verifier():
            return init_runtime.verify_listener_identity(
                rootfs, host='192.168.0.1', port=80,
                expected_binaries=['/bin/false'])

        blocked = dynamic_runner.ServiceSession(
            runtime, port=80, host='192.168.0.1', external_service=True,
            identity_verifier=wrong_verifier, identity_gate=True)
        if blocked.start():
            result = blocked.request(request, timeout=5.0)
            summary['gate_mismatch_request'] = {
                'status': result.get('status'),
                'detail': result.get('detail'),
                'service_identity': result.get('service_identity')}
            blocked.stop()
        else:
            summary['gate_mismatch_request'] = {'start_error': blocked.error}
finally:
    try:
        if exe is not None:
            exe.terminate_children()
            exe.cleanup_interfaces()
    except Exception as exc:
        summary['cleanup_error'] = f'{type(exc).__name__}: {exc}'
    try:
        new_firmware_runner._terminate_rootfs_processes(rootfs)
    except Exception as exc:
        summary['kill_error'] = f'{type(exc).__name__}: {exc}'
    try:
        runtime_env.release_proc_mounts(rootfs, log=print)
    except Exception as exc:
        summary['umount_error'] = f'{type(exc).__name__}: {exc}'
    summary['generated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    Path('/tmp/identity-gate-dir615-summary.json').write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=True, indent=2))

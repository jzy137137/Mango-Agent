import json, shutil
from pathlib import Path
from mango.dynamic import auto_loop
from mango.dynamic import new_firmware_runner as runner
root=Path('/home/vboxuser/m32-rootfs-clean-20261228e')
src=Path('/home/vboxuser/m32-auto-batch/reports/sub_419930')
ad=json.load(open('/home/vboxuser/m32-v15-accepted.json'))
pre=runner._accepted_auth_pre_requests(ad)
base=Path('/tmp/m32-marker-ab'); shutil.rmtree(base,ignore_errors=True); base.mkdir(parents=True)
conditions=[
 ('loop_echo','127.0.0.1','echo x>mabi0000001','mabi0000001'),
 ('host_echo','192.168.123.254','echo x>mabi0000002','mabi0000002'),
 ('loop_touch','127.0.0.1','touch mabi0000003','mabi0000003'),
 ('host_touch','192.168.123.254','touch mabi0000004','mabi0000004'),
]
out={}
for name,host,cmd,marker in conditions:
    reps=base/name/'reports'; shutil.copytree(src,reps/'sub_419930')
    dk={'binary':str(root/'usr/bin/httpd'),'arch':'aarch64','external_service':True,'one_shot':False,'child_signal_monitor':True,'timeout':4.0,'max_payloads':6,'cmd':cmd,'check':marker,'check_search':True}
    if pre: dk['pre_requests']=pre
    try:
        res=auto_loop.run_for_folder(reps/'sub_419930',rootfs=str(root),host=host,port=80,run_dynamic=True,auto_endpoint=True,dynamic_kwargs=dk,log=lambda *a,**k:None)
        d=json.load(open(reps/'sub_419930'/'dynamic.json'))
        rows=[]
        for r in d.get('results') or []:
            rows.append({'verdict':r.get('verdict'),'first_status':(r.get('rows') or [{}])[0].get('result',{}).get('status') if r.get('rows') else None,'first_value':(r.get('rows') or [{}])[0].get('req',{}).get('value') if r.get('rows') else None})
        out[name]={'host':host,'cmd':cmd,'status':res.get('status'),'verdicts':d.get('verdicts'),'rows':rows}
        print(name,host,cmd,'->',d.get('verdicts'))
    except Exception as e:
        out[name]={'host':host,'cmd':cmd,'error':repr(e)}
        print(name,'ERROR',repr(e))
    marker_path=root/marker
    print(' marker exists',marker_path.exists())
    if marker_path.exists(): marker_path.unlink()
Path('/tmp/m32-marker-ab-summary.json').write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding='utf-8')

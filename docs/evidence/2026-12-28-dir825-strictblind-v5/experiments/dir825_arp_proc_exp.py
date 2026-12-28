import base64,http.client,json,urllib.parse
from pathlib import Path
from mango.dynamic import dir825_scenarios as sc
res=json.load(open('/tmp/dir825-arp-adapter-result.json'))
pid=None
for h in res.get('history') or []:
    if (h.get('step') or {}).get('kind')=='start_process': pid=(h.get('result') or {}).get('pid')
print('pid',pid)
def key():
    try:
        bias=sc._qemu_bias(pid)
        with open(f'/proc/{pid}/mem','rb',0) as f:
            f.seek(bias+sc.AUTH_KEY_ADDRESS); b=f.read(17)
        return b.decode('ascii','replace')
    except Exception as e: return 'ERR '+repr(e)
def req(host,src,method,path,body=None,timeout=4):
    c=http.client.HTTPConnection(host,80,timeout=timeout,source_address=(src,0)); h={}
    if body is not None:
        h['Content-Type']='application/x-www-form-urlencoded'; h['Content-Length']=str(len(body))
    c.request(method,path,body=body,headers=h); r=c.getresponse(); data=r.read(); c.close()
    return r.status,len(data),data[:200].decode('latin-1','replace')
def login(host,src):
    form={'html_response_page':'login.asp','login_name':base64.b64encode(b'admin').decode(),'login_pass':'','graph_id':'','alert_id':'0','graph_code':'','login':''}
    return req(host,src,'POST','/login.cgi',urllib.parse.urlencode(form))
out={}
for name,host,src in [('loop','127.0.0.1','127.0.0.1'),('br0','192.168.0.1','192.168.0.2'),('enp_src','192.168.0.1','192.168.56.101'),('enp_self','192.168.56.101','192.168.56.101')]:
    try:
        out[name+'_login']=login(host,src)
        out[name+'_index']=req(host,src,'GET','/index.asp')
        out[name+'_key']=key()
        print(name,'login',out[name+'_login'][:2],'index',out[name+'_index'][:2],'key',repr(out[name+'_key']))
    except Exception as e:
        print(name,'ERROR',repr(e)); out[name+'_error']=repr(e)
Path('/tmp/dir825-arp-proc-experiment.json').write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding='utf-8')

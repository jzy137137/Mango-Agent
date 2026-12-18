import unittest
from mango.analysis.flow_analysis import Extractor
from mango.core.memory_model import describe
class ReviewRegression(unittest.TestCase):
 def test_constant_overwrite(self):
  e=Extractor(lambda n:None);e.analyze({'address':'0x1','evidence_id':'E1','code':'void f(){ char *s=getenv("X"); s="fixed"; system(s); }'})
  self.assertEqual(e.result()['chains'],[])
 def test_condition_source(self):
  e=Extractor(lambda n:None);e.analyze({'address':'0x1','evidence_id':'E1','code':'void f(){ char b[64]; if(recv(0,b,64,0)>0){ system(b); } }'})
  self.assertTrue(e.result()['chains'])
 def test_width_not_overflow_proof(self):
  for width,expected in [(7,'maximum_fits_object'),(8,'requires_input_length_and_path_evidence')]:
   r=describe('sscanf',['s','"%'+str(width)+'s"','b'],{'b':{'capacity_bytes':8,'declaration':{}}})
   self.assertEqual(r['outputs'][0]['capacity_comparison'],expected)

import unittest,os,time,dataclasses
from unittest.mock import patch
from compare import Lab,s,Native,ClassicalBackend
class Checks:
 def setUp(self):
  self.b=self.backend();l=self.l=Lab(self.b,b'patient');self.a=l.agents[0]
  self.r=s.Request('r1','dr','R01',int(time.time()*1000),os.urandom(16),self.b.kem_keygen()[0])
 def release(self,r,signature=None,approval=None):
  l=self.l;m,h=l.log.append(r.leaf())
  return self.a.release(r,m,h,l.log.inclusion_proof(m,h.size),l.log.consistency_proof(self.a.last_size,h.size),l.rec,clinician_sig=self.b.sign(l.cs,s.clinician_message(r)) if signature is None else signature,officer_sig=l.approve(1,r,h) if approval is None else approval)
 def test_round_trip(self):self.assertEqual(self.l.request(),b'patient')
 def test_missing_proof(self):
  l=self.l.log;_,a=l.append(b'a');_,b=l.append(b'b')
  self.assertFalse(s.equivocation_evidence(self.b,l.vk,a,b));self.assertEqual(s.compare_heads(self.b,l.vk,a,b),'inconclusive')
 def test_invalid_proof(self):
  l=self.l.log;_,a=l.append(b'a');_,b=l.append(b'b')
  self.assertEqual(s.compare_heads(self.b,l.vk,a,b,[bytes(32)]),'inconclusive')
 def test_valid_proof(self):
  l=self.l.log;_,a=l.append(b'a');_,b=l.append(b'b')
  self.assertEqual(s.compare_heads(self.b,l.vk,b,a,l.consistency_proof(1,2)),'consistent')
 def test_fork(self):
  l=self.l.log;_,a=l.append(b'a')
  self.assertTrue(s.equivocation_evidence(self.b,l.vk,a,l.sign_head(1,bytes(32))))
 def test_invalid_head(self):
  l=self.l.log;_,a=l.append(b'a')
  self.assertEqual(s.compare_heads(self.b,l.vk,a,dataclasses.replace(a,sig=b'')),'invalid')
 def test_unknown_clinician(self):self.assertRaises(s.Reject,self.release,dataclasses.replace(self.r,clinician='other'))
 def test_changed_workstation_key(self):
  sig=self.b.sign(self.l.cs,s.clinician_message(self.r))
  self.assertRaises(s.Reject,self.release,dataclasses.replace(self.r,ek_d=self.b.kem_keygen()[0]),sig)
 def test_no_clinician_signature(self):self.assertRaises(s.Reject,self.release,self.r,b'')
 def test_no_officer_signature(self):self.assertRaises(s.Reject,self.release,self.r,None,b'')
 def test_officer_decline(self):self.assertRaises(s.Reject,self.l.request,authorize=lambda *args:None)
 def test_wrong_officer(self):self.assertRaises(s.Reject,self.l.request,authorize=lambda i,r,h:self.l.approve(1,r,h))
 def test_wrong_head(self):self.assertRaises(s.Reject,self.l.request,authorize=lambda i,r,h:self.l.approve(i,r,self.l.log.sth(0)))
 def test_stale(self):self.assertRaises(s.Reject,self.release,dataclasses.replace(self.r,ts_ms=0))
 def test_replay(self):self.release(self.r);self.assertRaises(s.Reject,self.release,self.r)
 def test_duplicate(self):
  self.l.agents=[self.a]*3;self.assertRaises(s.Reject,self.l.request)
 def test_wrong_threshold(self):
  self.l.rec.t=1;self.assertRaises(s.Reject,self.l.request)
 def test_signature(self):self.check_response(False)
 def test_ciphertext(self):self.check_response(True)
 def check_response(self,change):
  orig=self.a.release
  def corrupt(*args,**kwargs):
   f,sig=orig(*args,**kwargs)
   if change:f.ct=f.ct[:-1]+bytes([f.ct[-1]^1])
   else:sig=b''
   return f,sig
  self.a.release=corrupt;self.l.agents=self.l.agents[:3]
  with patch.object(s.shamir,'reconstruct',side_effect=AssertionError('premature reconstruction')):
   self.assertRaises(s.Reject,self.l.request)
class NativeChecks(Checks,unittest.TestCase):backend=Native
class ClassicalChecks(Checks,unittest.TestCase):backend=ClassicalBackend
if __name__=='__main__':unittest.main(verbosity=2)

import sys,platform,time,os,csv,cryptography,statistics
from cryptography.hazmat.primitives.asymmetric import mlkem,mldsa
from cryptography.exceptions import InvalidSignature
from tbg.backend import Backend,ClassicalBackend
from tbg.scheme import Deployment,break_glass,TrusteeAgent
from tbg.baselines import EscrowService,escrow_protect,escrow_break_glass
class Native(Backend):
 name='pq-native'
 def kem_keygen(self):
  k=mlkem.MLKEM768PrivateKey.generate()
  return k.public_key().public_bytes_raw(),k
 def kem_encaps(self,ek):
  a,b=mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
  return (a,b) if len(a)==1088 else (b,a)
 def kem_decaps(self,dk,ct):return dk.decapsulate(ct)
 def sig_keygen(self):
  k=mldsa.MLDSA65PrivateKey.generate()
  return k.public_key().public_bytes_raw(),k
 def sign(self,sk,msg):return sk.sign(msg)
 def verify(self,vk,msg,sig):
  try:mldsa.MLDSA65PublicKey.from_public_bytes(vk).verify(sig,msg);return True
  except InvalidSignature:return False

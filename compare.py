"""Reference fixture only: in-process synthetic authorizers simulate explicit approval."""
import time,sys,os,csv,platform,cryptography
from enhanced import scheme as s
from tbg import scheme as v1
from native import Native,ClassicalBackend
class Lab:
 def __init__(self,b,data):
  self.b=b; self.data=data
  self.log=s.LogMaintainer(b)
  cv,self.cs=b.sig_keygen()
  self.off=[b.sig_keygen() for _ in range(5)]
  self.agents=[s.TrusteeAgent(b,i+1,self.log.vk,clinicians={'dr':cv},officer_vk=o[0]) for i,o in enumerate(self.off)]
  self.policy=s.Policy(self.log.vk,3,tuple((a.vk,self.off[a.idx-1][0]) for a in self.agents))
  users={str(i):b.kem_keygen()[0] for i in range(3)}
  self.rec=s.protect(b,data,'r1',users,{a.idx:a.ek for a in self.agents},3)
 def approve(self,i,r,h):
  return self.b.sign(self.off[i-1][1],s.decision(r,h,i))
 def request(self,**kw):
  args=dict(policy=self.policy,sign_request=lambda m:self.b.sign(self.cs,m),authorize=self.approve)
  args.update(kw)
  return s.break_glass(self.b,self.rec,'dr','R01',self.log,self.agents,**args)
def bench(n):
 print(n,platform.platform(),sys.version.split()[0],cryptography.__version__,flush=True)
 with open(f'extension/run{n:02}.csv','x') as f:
  w=csv.writer(f);w.writerow(['process','backend','pair','version','ms'])
  for b in [Native(),ClassicalBackend()][::1 if n%2 else -1]:
   data=os.urandom(1024);lab=Lab(b,data)
   old=v1.Deployment(b,3,5);old.add_users(['0','1','2']);rec=old.protect(data,'r1')
   for log in [old.log,lab.log]:
    for j in range(1000):log.append_unsigned(j.to_bytes(4,'big'))
   for i in range(-2,50):
    for ver in ['original','revised'][::1 if (i+n)%2 else -1]:
     start=time.perf_counter_ns()
     if ver=='original':out=v1.break_glass(b,rec,'dr','R01',old.log,old.agents)[0]
     else:out=lab.request()
     ms=(time.perf_counter_ns()-start)/1e6
     if out!=data:raise ValueError('mismatched recovery')
     if i>=0:w.writerow([n,b.name,i,ver,ms])
if __name__=='__main__':bench(int(sys.argv[1]))

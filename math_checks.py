"""Independent finite-field reference checks and an audit API semantics check."""
from tbg import shamir as s
from tbg.scheme import LogMaintainer, equivocation_evidence
from tbg.backend import ClassicalBackend
from itertools import combinations
from math import comb
if not __debug__:raise ValueError('Run with Python assertions enabled.')
def mult(a,b):
 v=0
 for j in range(8):
  if (b>>j)&1:v^=a<<j
 for j in range(14,7,-1):
  if (v>>j)&1:v^=0x11b<<(j-8)
 return v
for a in range(256):
 for b in range(256):assert mult(a,b)==s.gf_mul(a,b)
 if a:assert mult(a,s.gf_inv(a))==1
print('Reference polynomial reduction: 65536 products and 255 inverses passed')
def rank(A):
 A=[r[:] for r in A];i=0
 for j in range(len(A[0])):
  pivot=next((k for k in range(i,len(A)) if A[k][j]),None)
  if pivot is None:continue
  A[i],A[pivot]=A[pivot],A[i]
  u=s.gf_inv(A[i][j]);A[i]=[mult(u,v) for v in A[i]]
  for k in range(i+1,len(A)):
   q=A[k][j];A[k]=[v^mult(q,y) for v,y in zip(A[k],A[i])]
  i+=1
 return i
def row(x,t):
 r=[x]
 for j in range(2,t):r.append(mult(r[-1],x))
 return r
for t,n in [(2,3),(3,5),(4,7),(5,10)]:
 key=bytes(range(32));shares=s.split(key,t,n);ct=0
 for m in range(1,t):
  for sub in combinations(range(1,n+1),m):
   assert rank([row(i,t) for i in sub])==m;ct+=1
 for sub in combinations(shares,t):assert s.reconstruct(list(sub))==key
 print((t,n),ct,'nonempty subthreshold sets full rank;',comb(n,t),'threshold reconstructions passed')
b=ClassicalBackend();l=LogMaintainer(b)
_,x=l.append(b'first');_,y=l.append(b'second')
pr=l.consistency_proof(x.size,y.size)
assert not equivocation_evidence(b,l.vk,x,y,pr)
assert equivocation_evidence(b,l.vk,x,y,None)
print('Two consistent signed heads, sizes 1 and 2: equivocation_evidence returns False with valid proof, True without proof. Missing evidence must be classified as inconclusive.')

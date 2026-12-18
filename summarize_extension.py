from pathlib import Path
import csv,statistics as st,random
data={}
for f in sorted(Path('extension').glob('run*.csv')):
 r=list(csv.DictReader(f.open()));assert len(r)==200
 for x in r:
  key=(int(x['process']),x['backend'],int(x['pair']),x['version'])
  assert key not in data
  data[key]=float(x['ms'])
assert len(data)==2000
with open('extension/paired_summary.csv','w') as f:
 w=csv.writer(f);w.writerow(['backend','process','original_median_ms','revised_median_ms','median_pair_difference_ms'])
 for b in ['pq-native','classical']:
  runs=[]
  for i in range(1,11):
   pairs=[(data[i,b,j,'original'],data[i,b,j,'revised']) for j in range(50)]
   z=[st.median(y) for y in zip(*pairs)]+[st.median(v-u for u,v in pairs)]
   runs.append(z);w.writerow([b,i]+z)
  dif=[x[2] for x in runs]
  rng=random.Random(12345);boots=sorted(st.median(rng.choices(dif,k=10)) for _ in range(10000))
  print(b,[round(st.median(z),5) for z in zip(*runs)],'ci',boots[250],boots[9749],'range',min(dif),max(dif))

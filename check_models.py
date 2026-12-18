"""Capture complete ProVerif output in a new directory and compare each verdict."""
import shutil,subprocess,datetime,re,sys
from pathlib import Path
exe=shutil.which('proverif')
if not exe:sys.exit('Install ProVerif 2.05 and add it to PATH. No proof was run.')
base=Path(__file__).resolve().parent/'proverif'
out=base/datetime.datetime.now().strftime('run-%Y%m%d-%H%M%S')
out.mkdir()
expected=['1110','0100','0110','1000']
bad=False
for stem,ref in zip(['tbg_threshold','mutant_M1_two_corrupt','mutant_M2_no_rid_check','mutant_M3_signing_key_leak'],expected):
 r=subprocess.run([exe,str(base/(stem+'.pv'))],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 (out/(stem+'.txt')).write_bytes(r.stdout)
 lines=r.stdout.decode(errors='replace')
 results=re.findall(r'(?m)^RESULT .*? is (true|false)\.',lines)
 actual=''.join('1' if x=='true' else '0' for x in results)
 ok=actual==ref and r.returncode==0
 print(stem,actual,ref,ok);bad |= not ok
sys.exit(int(bad))

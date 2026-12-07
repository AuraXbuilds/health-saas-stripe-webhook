import argparse,os,time,hmac,hashlib,urllib.request,urllib.error
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument('fixture'); p.add_argument('--offset',type=int,default=0); p.add_argument('--bad-signature',action='store_true'); p.add_argument('--unsigned',action='store_true'); a=p.parse_args()
raw=Path(a.fixture).read_bytes(); stamp=int(time.time())+a.offset
sig=hmac.new(os.environ['WEBHOOK_SECRET'].encode(),str(stamp).encode()+b'.'+raw,hashlib.sha256).hexdigest()
headers={'Content-Type':'application/json'}
if not a.unsigned: headers['Stripe-Signature']=f't={stamp},v1='+('0'*64 if a.bad_signature else sig)
req=urllib.request.Request('http://127.0.0.1:8090/webhook',data=raw,headers=headers)
try:
 with urllib.request.urlopen(req,timeout=10) as r: print(stamp,r.status,r.read().decode())
except urllib.error.HTTPError as e: print(stamp,e.code,e.read().decode())

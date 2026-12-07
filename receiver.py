import os,json,hmac,time
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
class Receiver(BaseHTTPRequestHandler):
 def reply(self,code,obj):
  data=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
 def do_POST(self):
  if self.path!='/notifications': return self.reply(404,{ 'error':'not found'})
  if not hmac.compare_digest(self.headers.get('Authorization',''),'Bearer '+os.environ['RECEIVER_TOKEN']): return self.reply(401,{'error':'unauthorized'})
  try:
   n=int(self.headers.get('Content-Length','0')); assert 0<n<=65536
   data=json.loads(self.rfile.read(n)); assert isinstance(data,dict) and set(data)=={'session_id','customer_email','amount_total','currency'}
   assert isinstance(data['session_id'],str) and isinstance(data['customer_email'],str) and type(data['amount_total']) is int and isinstance(data['currency'],str)
  except (ValueError,AssertionError,TypeError): return self.reply(400,{'error':'invalid payload'})
  mode=os.environ.get('RECEIVER_MODE','normal')
  if mode=='fail': return self.reply(503,{'error':'temporary failure'})
  if mode=='slow': time.sleep(4); return self.reply(503,{'error':'timeout simulation'})
  with Path('notifications.jsonl').open('a',encoding='utf8') as f: f.write(json.dumps(data)+'\n')
  return self.reply(200,{'accepted':True})
if __name__=='__main__':
 if not os.environ.get('RECEIVER_TOKEN'): raise SystemExit('Set RECEIVER_TOKEN first')
 HTTPServer(('127.0.0.1',8091),Receiver).serve_forever()

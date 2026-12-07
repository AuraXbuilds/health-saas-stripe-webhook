"""Secure local Stripe-format webhook; no live payment processing."""
import os,json,csv,hashlib,hmac,re,time,threading,socket
import urllib.request,urllib.error
from pathlib import Path
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler,HTTPServer

COMPLETED = set()
DELIVERY_LOCK = threading.Lock()

def verify_signature(raw, header, secret, now=None):
    """Verify the original bytes before JSON parsing; tolerate rotated v1 keys."""
    if not isinstance(header,str) or len(header)>4096: return False
    parts=[part.strip().partition('=') for part in header.split(',')]
    if any(not sep or not key or not value for key,sep,value in parts): return False
    stamps=[v for k,_,v in parts if k=='t']
    signatures=[v for k,_,v in parts if k=='v1']
    if len(stamps)!=1 or not re.fullmatch(r'[0-9]{1,12}',stamps[0]): return False
    if not signatures or any(not re.fullmatch(r'[a-fA-F0-9]{64}',v) for v in signatures): return False
    if abs((time.time() if now is None else now)-int(stamps[0]))>300: return False
    expected=hmac.new(secret.encode(),stamps[0].encode()+b'.'+raw,hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected,v.lower()) for v in signatures)

def strict_object(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('duplicate JSON key')
        result[key]=value
    return result

def reject_constant(value):
    raise ValueError('non-finite JSON number')

def transaction_payload(event):
    """Whitelist four fields, enforce types and match the supplied CSV exactly."""
    if not isinstance(event.get('id'),str) or not event['id'].strip(): raise ValueError()
    data=event.get('data')
    session=data.get('object') if isinstance(data,dict) else None
    if not isinstance(session,dict) or session.get('payment_status')!='paid': raise ValueError()
    customer=session.get('customer_details')
    payload={'session_id':session.get('id'),
             'customer_email':customer.get('email') if isinstance(customer,dict) else None,
             'amount_total':session.get('amount_total'),'currency':session.get('currency')}
    if type(payload['amount_total']) is not int or payload['amount_total']<0: raise ValueError()
    if any(not isinstance(payload[k],str) or not payload[k].strip() for k in ('session_id','customer_email','currency')): raise ValueError()
    with Path(__file__).with_name('checkout_transactions.csv').open(newline='',encoding='utf-8-sig') as stream:
        for row in csv.DictReader(stream):
            if row['session_id']==payload['session_id']:
                row['amount_total']=int(row['amount_total'])
                if row==payload: return payload
                raise ValueError()
    raise ValueError()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl): return None

def forward(payload):
    # Keep the configured bearer on loopback; never follow redirects or proxies.
    url=os.environ['RECEIVER_URL']; parsed=urlsplit(url)
    if parsed.scheme!='http' or parsed.hostname not in ('127.0.0.1','localhost','::1') or parsed.username or parsed.password: raise ValueError()
    request=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={
        'Content-Type':'application/json','Authorization':'Bearer '+os.environ['RECEIVER_TOKEN']},method='POST')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:
        with opener.open(request,timeout=2) as response:
            return 200 if response.status==200 else 502
    except (TimeoutError,socket.timeout): return 504
    except urllib.error.URLError as exc:
        return 504 if isinstance(exc.reason,(TimeoutError,socket.timeout)) else 502
    except OSError: return 502

def process_event(raw_body, signature_header):
    if not verify_signature(raw_body,signature_header,os.environ['WEBHOOK_SECRET']):
        return 401,{'error':'invalid signature or timestamp'}
    try:
        event=json.loads(raw_body,object_pairs_hook=strict_object,parse_constant=reject_constant)
    except (ValueError,UnicodeError,RecursionError): return 400,{'error':'malformed JSON'}
    if not isinstance(event,dict): return 400,{'error':'JSON object required'}
    if event.get('type')!='checkout.session.completed': return 200,{'ignored':True}
    try: payload=transaction_payload(event)
    except ValueError: return 422,{'error':'invalid payment or transaction'}
    except (OSError,KeyError,csv.Error): return 500,{'error':'transaction reference unavailable'}
    # Serialize check/deliver/commit; failed deliveries remain retryable.
    with DELIVERY_LOCK:
        if event['id'] in COMPLETED: return 200,{'duplicate':True}
        try: status=forward(payload)
        except (ValueError,KeyError): return 500,{'error':'invalid receiver configuration'}
        if status!=200: return status,{'error':'receiver timeout' if status==504 else 'receiver failure'}
        COMPLETED.add(event['id'])
    return 200,{'delivered':True}

class Webhook(BaseHTTPRequestHandler):
    def log_message(self,format,*args): pass  # Do not log bodies or headers.
    def reply(self,status,result):
        body=json.dumps(result).encode()
        self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path != '/webhook':
            return self.reply(404,{'error':'not found'})
        try:
            self.connection.settimeout(5)
            lengths=self.headers.get_all('Content-Length',[])
            if len(lengths)!=1 or self.headers.get('Transfer-Encoding'): raise ValueError()
            length = int(lengths[0])
            if not 0 < length <= 65536: raise ValueError()
            raw=self.rfile.read(length)
            if len(raw)!=length: raise ValueError()
        except (ValueError,OSError): return self.reply(400,{'error':'invalid request body'})
        signatures=self.headers.get_all('Stripe-Signature',[])
        status,result=process_event(raw,signatures[0] if len(signatures)==1 else '')
        self.reply(status,result)

if __name__ == '__main__':
    for key in ('WEBHOOK_SECRET','RECEIVER_TOKEN','RECEIVER_URL'):
        if not os.environ.get(key): raise SystemExit('Set '+key)
    HTTPServer(('127.0.0.1',8090),Webhook).serve_forever()

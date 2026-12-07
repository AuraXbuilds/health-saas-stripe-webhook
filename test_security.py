"""Focused security tests; receiver calls mocked where stated."""
import copy,hashlib,hmac,json,os,secrets,threading,time,unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import webhook

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.secret=secrets.token_hex(32)
        self.env=patch.dict(os.environ,{'WEBHOOK_SECRET':self.secret})
        self.env.start(); self.addCleanup(self.env.stop)
        webhook.COMPLETED.clear()
        self.event=json.loads(Path(__file__).with_name('fixtures').joinpath('paid.json').read_text())

    def header(self,raw,stamp=None):
        stamp=int(time.time()) if stamp is None else stamp
        sig=hmac.new(self.secret.encode(),str(stamp).encode()+b'.'+raw,hashlib.sha256).hexdigest()
        return f't={stamp},v1={sig}'

    def process(self,event):
        raw=json.dumps(event).encode()
        return webhook.process_event(raw,self.header(raw))

    def test_timestamp_boundaries_and_future(self):
        raw=b'{}'
        for delta,valid in [(300,True),(-300,True),(301,False),(-301,False)]:
            self.assertEqual(webhook.verify_signature(raw,self.header(raw,10000+delta),self.secret,10000),valid)

    def test_raw_bytes_and_rotation(self):
        raw=b'{ "a": 1 }'; header=self.header(raw)
        self.assertFalse(webhook.verify_signature(b'{"a":1}',header,self.secret))
        self.assertTrue(webhook.verify_signature(raw,header+',v1='+'0'*64,self.secret))

    def test_malformed_headers(self):
        raw=b'{}'; good=self.header(raw)
        for header in ['',good+',t=1','t=x,v1='+'0'*64,'t=1,v1=no',good+',bad']:
            self.assertFalse(webhook.verify_signature(raw,header,self.secret))

    def test_signature_precedes_parse(self):
        self.assertEqual(webhook.process_event(b'{','')[0],401)

    def test_strict_json(self):
        for raw in [b'[]',b'{"id":1,"id":2}',b'{"value":NaN}',b'\xff']:
            self.assertEqual(webhook.process_event(raw,self.header(raw))[0],400)

    def test_unknown_session(self):
        event=json.loads(Path(__file__).with_name('fixtures').joinpath('unknown.json').read_text())
        with patch('webhook.forward') as forward:
            self.assertEqual(self.process(event)[0],422); forward.assert_not_called()

    def test_strict_transaction_types_and_match(self):
        for field,value in [('amount_total',True),('amount_total','129900'),('amount_total',129900.0),
                            ('currency','INR'),('id',[]),('customer_details',[]),
                            ('customer_details',{'email':'other@example.invalid'})]:
            event=copy.deepcopy(self.event); event['data']['object'][field]=value
            self.assertEqual(self.process(event)[0],422)
        self.event.pop('id'); self.assertEqual(self.process(self.event)[0],422)

    def test_exact_mapping(self):
        payload=webhook.transaction_payload(self.event)
        self.assertEqual(payload,{'session_id':'cs_health_001','customer_email':'member001@example.invalid',
                                  'amount_total':129900,'currency':'inr'})

    def test_failed_delivery_is_retryable(self):
        for status in [502,504]:
            webhook.COMPLETED.clear()
            with patch('webhook.forward',side_effect=[status,200]) as forward:
                self.assertEqual(self.process(self.event)[0],status)
                self.assertEqual(self.process(self.event),(200,{'delivered':True}))
                self.assertEqual(self.process(self.event),(200,{'duplicate':True}))
                self.assertEqual(forward.call_count,2)

    def test_concurrent_duplicate(self):
        def deliver(payload): time.sleep(.03); return 200
        with patch('webhook.forward',side_effect=deliver) as forward:
            with ThreadPoolExecutor(max_workers=4) as pool:
                results=list(pool.map(self.process,[self.event]*4))
            self.assertTrue(all(status==200 for status,_ in results))
            self.assertEqual(forward.call_count,1)

    def test_local_receiver_only(self):
        with patch.dict(os.environ,{'RECEIVER_URL':'https://example.invalid/notifications'}):
            with self.assertRaises(ValueError): webhook.forward({})

if __name__=='__main__': unittest.main(verbosity=2)

"""Execute the supplied sender against real loopback servers; preserve evidence."""
import csv,json,os,secrets,socket,subprocess,sys,tempfile,time
from datetime import datetime,timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parent

def utc(): return datetime.now(timezone.utc).isoformat()

def wait_port(port,process):
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        if process.poll() is not None: raise RuntimeError('server exited')
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.3): return
        except OSError: time.sleep(.1)
    raise RuntimeError('server not ready')

def main():
    # Refuse to disturb an existing listener or use somebody else's services.
    for port in (8090,8091):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',port))
    env=dict(os.environ,WEBHOOK_SECRET=secrets.token_hex(32),RECEIVER_TOKEN=secrets.token_hex(32),
             RECEIVER_URL='http://127.0.0.1:8091/notifications',RECEIVER_MODE='normal')
    records=[]; services=[]; segments=[]
    with tempfile.TemporaryDirectory(prefix='health-webhook-') as temp:
        log=Path(temp)/'notifications.jsonl'
        def notifications():
            return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        def start(script,mode='normal'):
            process=subprocess.Popen([sys.executable,str(ROOT/script)],cwd=temp,
                env=dict(env,RECEIVER_MODE=mode),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            services.append(process); wait_port(8090 if script=='webhook.py' else 8091,process)
            return process
        def stop(process):
            process.terminate(); process.wait(timeout=8)
        def send(case,fixture,expected,delta,options=(),mode='normal'):
            before=notifications(); started=utc(); timer=time.monotonic()
            result=subprocess.run([sys.executable,str(ROOT/'sign_and_send.py'),str(ROOT/'fixtures'/fixture),*options],
                env=env,cwd=temp,capture_output=True,text=True,timeout=15,check=True)
            elapsed=time.monotonic()-timer
            stamp,status,body=result.stdout.strip().split(' ',2)
            after=notifications(); added=after[len(before):]
            row={'case':case,'fixture':fixture,'mode':mode,'options':list(options),'started_utc':started,
                 'finished_utc':utc(),'sender_epoch':int(stamp),'http':int(status),'response':json.loads(body),
                 'elapsed_seconds':round(elapsed,3),'before':len(before),'after':len(after),
                 'notification_delta':len(added),'notifications':added,'expected_http':expected,'expected_delta':delta}
            row['pass']=row['http']==expected and len(added)==delta
            if added:
                source=json.loads((ROOT/'fixtures'/fixture).read_text())['data']['object']
                target={'session_id':source['id'],'customer_email':source['customer_details']['email'],
                        'amount_total':source['amount_total'],'currency':source['currency']}
                row['pass']=row['pass'] and added==[target]
            records.append(row)
            print(case,status,'delta',len(added),'PASS' if row['pass'] else 'FAIL',flush=True)
        try:
            receiver=start('receiver.py'); webhook=start('webhook.py')
            cases=[('01','paid.json',200,1,()),('02','paid.json',200,0,()),
                   ('03','paid.json',401,0,('--bad-signature',)),('04','paid.json',401,0,('--offset','-301')),
                   ('05','paid.json',401,0,('--unsigned',)),('06','malformed.json',400,0,()),
                   ('07','other.json',200,0,()),('08','unpaid.json',422,0,()),
                   ('09','mismatch.json',422,0,()),('10','missing.json',422,0,())]
            for args in cases: send(*args)
            stop(receiver); receiver=start('receiver.py','fail')
            send('11a','paid_retry.json',502,0,mode='fail')
            stop(receiver); receiver=start('receiver.py')
            send('11b','paid_retry.json',200,1)
            segments.append({'segment':'01-11','notifications':notifications()})
            # Save evidence before resetting as required by the supplied setup.
            stop(webhook); stop(receiver); log.write_text('')
            webhook=start('webhook.py'); receiver=start('receiver.py','slow')
            send('12a','paid_retry.json',504,0,mode='slow')
            time.sleep(4.2)  # Let the supplied receiver finish its non-persisting delay.
            assert notifications()==[], 'slow mode must not persist a notification'
            stop(receiver); receiver=start('receiver.py')
            send('12b','paid_retry.json',200,1)
            segments.append({'segment':'12 reset state','notifications':notifications()})
        finally:
            for process in services:
                if process.poll() is None: stop(process)
    result={'executed_at_utc':utc(),'python':sys.version,'local_only':True,
            'all_passed':len(records)==14 and all(row['pass'] for row in records),'requests':records,
            'notification_segments':segments}
    (ROOT/'TEST_RESULTS.json').write_text(json.dumps(result,indent=2)+'\n')
    lines=['Health SaaS local HTTP acceptance evidence','Started/finished timestamps are UTC; sender_epoch is Unix time.',
           'All requests use the unmodified supplied sign_and_send.py. Secrets are generated in memory.',
           'Receiver modes and retries are genuine local HTTP. No live Stripe payments.','']
    for row in records:
        lines.extend([json.dumps(row,sort_keys=True),''])
    lines.extend(['Receiver evidence saved before state reset:',json.dumps(segments,indent=2),
                  'Sanitized sample notification (synthetic example.invalid fixture):',
                  json.dumps(segments[0]['notifications'][0]),'All 12 scenarios passed: '+str(result['all_passed'])])
    (ROOT/'testing_logs.txt').write_text('\n'.join(lines)+'\n')
    with (ROOT/'Test_Case_Matrix.csv').open(newline='',encoding='utf-8-sig') as stream: matrix=list(csv.DictReader(stream))
    for row in matrix:
        matching=[record for record in records if record['case'].startswith(row['Case'])]
        row.update(Actual_HTTP=' then '.join(str(r['http']) for r in matching),
                   Actual_notification_delta=' then '.join(str(r['notification_delta']) for r in matching),
                   Timestamp='; '.join(r['started_utc'] for r in matching),
                   Evidence='testing_logs.txt / TEST_RESULTS.json case '+row['Case'],
                   Result='PASS' if matching and all(r['pass'] for r in matching) else 'FAIL')
    with (ROOT/'Test_Case_Matrix.csv').open('w',newline='',encoding='utf-8') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(matrix[0])); writer.writeheader(); writer.writerows(matrix)
    if not result['all_passed']: raise SystemExit('acceptance failed')

if __name__=='__main__': main()

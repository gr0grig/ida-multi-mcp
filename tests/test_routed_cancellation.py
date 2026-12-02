"""Client stdio -> central tools/call -> HTTP IDA cancellation integration."""
import io,json,os,queue,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

import pytest

from ida_multi_mcp.server import IdaMultiMcpServer
from ida_multi_mcp.vendor.zeromcp.jsonrpc import _pending_requests

FINGERPRINT={'algorithm':'sha256','digest':'a'*64}


class Stdin:
    def __init__(self):self.lines=queue.Queue()
    def readline(self,_limit):return self.lines.get(timeout=10)
    def send(self,message):self.lines.put(json.dumps(message).encode()+b'\n')
    def eof(self):self.lines.put(b'')


class Stdout(io.BytesIO):
    def __init__(self):super().__init__();self.lock=threading.Lock()
    def write(self,data):
        with self.lock:return super().write(data)
    def responses(self):
        with self.lock:return [json.loads(line) for line in self.getvalue().splitlines()]


def wait_until(predicate,timeout=5):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if predicate():return
        time.sleep(0.01)
    pytest.fail('Condition did not become true before deadline')


@pytest.fixture
def endpoint():
    jobs={};received=[];notifications=[];release=threading.Event()
    state={'registration_delay':0.0}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            method=request['method'];rid=request.get('id')
            if method=='resources/read':
                result={'contents':[{'type':'text','text':json.dumps({'module':'test.exe','input_fingerprint':FINGERPRINT})}]}
            elif method=='notifications/cancelled':
                target=request['params']['requestId'];notifications.append(target)
                if target in jobs:jobs[target].set()
                self.send_response(202);self.end_headers();return
            else:
                received.append(rid)
                time.sleep(state['registration_delay'])
                event=jobs.setdefault(rid,threading.Event())
                end=time.monotonic()+8
                while not release.is_set() and not event.wait(0.01) and time.monotonic()<end:pass
                if event.is_set():
                    response={'jsonrpc':'2.0','id':rid,'error':{'code':-32800,'message':'IDA operation cancelled'}}
                else:
                    response={'jsonrpc':'2.0','id':rid,'result':{'content':[{'type':'text','text':'{}'}],'structuredContent':{'completed':True},'isError':False}}
                self.reply(response);return
            self.reply({'jsonrpc':'2.0','id':rid,'result':result})
        def reply(self,value):
            data=json.dumps(value).encode()
            self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers()
            self.wfile.write(data)
    http=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=http.serve_forever,daemon=True).start()
    try:yield http,received,notifications,jobs,release,state
    finally:release.set();http.shutdown();http.server_close()


def start_server(tmp_path,endpoint,workers=4):
    http,*_=endpoint
    server=IdaMultiMcpServer(str(tmp_path/'registry.json'))
    target=server.registry.register(pid=os.getpid(),port=http.server_port,idb_path='test.i64',
                                    binary_name='test.exe',input_fingerprint=FINGERPRINT)
    stdin=Stdin();stdout=Stdout()
    thread=threading.Thread(target=server.server.stdio,args=(stdin,stdout),kwargs={'max_workers':workers},daemon=True)
    thread.start()
    return server,target,stdin,stdout,thread


def request(stdin,rid,target):
    stdin.send({'jsonrpc':'2.0','id':rid,'method':'tools/call','params':{'name':'long_read','arguments':{'instance_id':target}}})


def test_cancel_is_forwarded_to_exact_unique_downstream_request(tmp_path,endpoint):
    server,target,stdin,stdout,thread=start_server(tmp_path,endpoint)
    _,received,notifications,jobs,release,_=endpoint
    try:
        request(stdin,1,target);request(stdin,2,target)
        wait_until(lambda:len(jobs)==2)
        assert len(set(received))==2
        assert all(isinstance(rid,str) and rid.startswith('ida-multi-') for rid in received)
        stdin.send({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':1}})
        wait_until(lambda:any(r.get('id')==1 for r in stdout.responses()))
        reply=next(r for r in stdout.responses() if r.get('id')==1)
        assert reply['error']['code']==-32800
        assert not any(r.get('id')==2 for r in stdout.responses())
        assert len({rid for rid,event in jobs.items() if event.is_set()})==1
        assert set(notifications).issubset(set(received))
        release.set()
        wait_until(lambda:any(r.get('id')==2 for r in stdout.responses()))
        assert next(r for r in stdout.responses() if r.get('id')==2)['result']['isError'] is False
        assert 1 not in _pending_requests and 2 not in _pending_requests
    finally:release.set();stdin.eof();thread.join(5)


def test_cancellation_retries_until_ida_registers_operation(tmp_path,endpoint):
    endpoint[-1]['registration_delay']=0.2
    server,target,stdin,stdout,thread=start_server(tmp_path,endpoint)
    try:
        request(stdin,'delayed',target)
        wait_until(lambda:len(endpoint[1])==1)
        stdin.send({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':'delayed'}})
        wait_until(lambda:len(stdout.responses())==1)
        assert stdout.responses()[0]['error']['code']==-32800
        assert len(endpoint[2])>=2
        assert len(set(endpoint[2]))==1
    finally:endpoint[4].set();stdin.eof();thread.join(5)


def test_cancel_queued_request_never_starts_an_ida_operation(tmp_path,endpoint):
    server,target,stdin,stdout,thread=start_server(tmp_path,endpoint,workers=1)
    try:
        request(stdin,101,target)
        wait_until(lambda:len(endpoint[3])==1)
        request(stdin,102,target)
        stdin.send({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':102}})
        wait_until(lambda:102 in _pending_requests and _pending_requests[102].is_set())
        endpoint[4].set()
        wait_until(lambda:len(stdout.responses())==2)
        reply=next(r for r in stdout.responses() if r['id']==102)
        assert reply['error']['code']==-32800
        assert len(endpoint[1])==1
        assert 101 not in _pending_requests and 102 not in _pending_requests
    finally:endpoint[4].set();stdin.eof();thread.join(5)

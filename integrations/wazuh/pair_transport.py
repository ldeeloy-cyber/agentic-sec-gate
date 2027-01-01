"""One synthetic manager batch, one deliberately lost ACK, one exact retry."""
import hashlib
import json
from pathlib import Path
import socket
import ssl
import sys
import time

from integrations.wazuh.relay import validate


def context(server, root):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(root/'peer.crt'))
    ctx.load_cert_chain(str(root/'node.crt'),str(root/'node.key'))
    return ctx


def read_exact(conn,n):
    data=bytearray()
    while len(data)<n:
        block=conn.recv(n-len(data))
        if not block:
            raise EOFError('connection closed')
        data.extend(block)
    return bytes(data)


def receiver(bind,source,root,path,port=9200):
    ctx=context(True,root)
    with socket.socket() as sock:
        sock.settimeout(300)
        sock.bind((bind,port))
        sock.listen(2)
        for attempt in (1,2):
            raw,peer=sock.accept()
            with raw:
                raw.settimeout(15)
                if peer[0]!=source:
                    raise ValueError('unexpected peer')
                with ctx.wrap_socket(raw,server_side=True) as conn:
                    size=int.from_bytes(read_exact(conn,4),'big')
                    if not 1<=size<=16384:
                        raise ValueError('invalid frame')
                    data=read_exact(conn,size)
                    validate(json.loads(data))
                    if attempt==1:
                        with path.open('xb') as out:
                            out.write(data)
                        continue
                    if path.read_bytes()!=data:
                        raise ValueError('conflicting retry')
                    digest=hashlib.sha256(data).digest()
                    conn.sendall(digest)
    return digest.hex()


def sender(target,root,path,port=9200):
    data=path.read_bytes()
    if len(data)>16384:
        raise ValueError('batch too large')
    validate(json.loads(data))
    digest=hashlib.sha256(data).digest()
    ctx=context(False,root)
    deadline=time.monotonic()+270
    for attempt in (1,2):
        while True:
            try:
                raw=socket.create_connection((target,port),timeout=5)
                break
            except (ConnectionRefusedError,TimeoutError):
                if time.monotonic()>=deadline:
                    raise
                time.sleep(2)
        with raw,ctx.wrap_socket(raw,server_hostname=target) as conn:
            conn.settimeout(15)
            conn.sendall(len(data).to_bytes(4,'big')+data)
            if attempt==1:
                if conn.recv(1):
                    raise ValueError('expected missing ack')
            elif read_exact(conn,32)!=digest:
                raise ValueError('bad receipt')
    return digest.hex()


if __name__=='__main__':
    role,server,client=sys.argv[1:]
    tls=Path('tls')
    path=Path('pilot-alerts.json')
    if role=='indexer':
        print(receiver(server,client,tls,path))
    elif role=='manager':
        print(sender(server,tls,path))
    else:
        raise ValueError('role')

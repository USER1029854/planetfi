import json, urllib.request, sys
from Crypto.Hash import keccak
RPCS = ["https://bsc-dataseed.bnbchain.org","https://bsc.publicnode.com",
        "https://bsc-dataseed1.defibit.io","https://bsc-dataseed1.binance.org"]
def kec(b):
    h=keccak.new(digest_bits=256); h.update(b); return h.digest()
def selector(sig): return kec(sig.encode())[:4]
def enc_addr(a): return bytes(12)+bytes.fromhex(a.lower().replace('0x','').rjust(40,'0')[-40:])
def enc_uint(x): return int(x).to_bytes(32,'big')
def encode_call(sig, *args):
    data = selector(sig)
    # crude: infer from sig arg types
    argtypes = sig[sig.index('(')+1:sig.rindex(')')].split(',') if '(' in sig else []
    argtypes = [t for t in argtypes if t]
    for t,a in zip(argtypes,args):
        if 'address' in t: data += enc_addr(a)
        elif 'uint' in t or 'int' in t: data += enc_uint(a)
        elif 'bytes32' in t: data += bytes.fromhex(a.replace('0x','').rjust(64,'0'))
        else: raise Exception('unsupported '+t)
    return '0x'+data.hex()
def rpc(method, params):
    payload=json.dumps({"jsonrpc":"2.0","method":method,"params":params,"id":1}).encode()
    last=None
    for url in RPCS:
        try:
            req=urllib.request.Request(url,data=payload,headers={'Content-Type':'application/json'})
            r=json.load(urllib.request.urlopen(req,timeout=25))
            if 'result' in r: return r['result']
            last=r
        except Exception as e:
            last=str(e)
    raise Exception('rpc fail: '+str(last))
def call(to, data, block='latest'):
    return rpc('eth_call',[{"to":to,"data":data},block])
def call_sig(to, sig, *args, block='latest'):
    return call(to, encode_call(sig,*args), block)
def dec_uint(hexstr, i=0):
    b=bytes.fromhex(hexstr.replace('0x','')); return int.from_bytes(b[i*32:(i+1)*32],'big')
def dec_addr(hexstr, i=0):
    b=bytes.fromhex(hexstr.replace('0x','')); return '0x'+b[i*32+12:(i+1)*32].hex()
if __name__=='__main__':
    print('comptroller() selector', selector('comptroller()').hex())

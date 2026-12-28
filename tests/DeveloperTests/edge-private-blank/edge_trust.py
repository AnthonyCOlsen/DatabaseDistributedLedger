"""Read-only, in-process Windows x64 publisher check on locked file handles."""
import ctypes as c
from edge_proof import need
H,D,W,P=c.c_void_p,c.c_uint32,c.c_wchar_p,c.byref

class Info(c.Structure):
    _fields_=[('size',D),('path',W),('handle',H),('subject',H)]
class Trust(c.Structure):
    _fields_=[('size',D),('callback',H),('client',H),('ui',D),('revoke',D),('choice',D),
              ('file',H),('action',D),('state',H),('url',H),('flags',D),('context',D),('settings',H)]
class Signer(c.Structure):
    _fields_=[('size',D),('low',D),('high',D),('count',D),('chain',H),('kind',D),
              ('signer',H),('error',D),('counters',D),('counter',H),('context',H)]
class Policy(c.Structure):
    _fields_=[('size',D),('flags',D),('extra',H)]
class Status(c.Structure):
    _fields_=[('size',D),('error',D),('chain',D),('element',D),('extra',H)]

def publisher(path,handle):
    need(c.sizeof(H)==8 and c.sizeof(Info)==32 and c.sizeof(Trust)==88
         and Signer.context.offset==56,'ABI')
    win=c.WinDLL('wintrust',winmode=0x800)
    cry=c.WinDLL('crypt32',winmode=0x800)
    def func(lib,name,result,*args):
        fn=getattr(lib,name)
        fn.argtypes=args
        fn.restype=result
        return fn
    verify=func(win,'WinVerifyTrust',c.c_int,H,H,H)
    provider=func(win,'WTHelperProvDataFromStateData',H,H)
    signer=func(win,'WTHelperGetProvSignerFromChain',H,H,D,D,D)
    leaf=func(win,'WTHelperGetProvCertFromChain',H,H,D)
    policy=func(cry,'CertVerifyCertificateChainPolicy',D,H,H,H,H)
    name=func(cry,'CertGetNameStringW',D,H,D,D,H,W,D)
    guid=c.create_string_buffer(bytes.fromhex('6bc5aa0044cdd0118cc200c04fc295ee'))
    info=Info(c.sizeof(Info),str(path),handle,None)
    t=Trust(size=88,ui=2,revoke=1,choice=1,file=c.addressof(info),action=1,flags=0x1000)
    try:
        need(verify(H(-1),guid,P(t))==0 and t.state,'TRUST')
        provider_ptr=provider(t.state)
        need(provider_ptr,'PROVIDER')
        s=signer(provider_ptr,0,0,0)
        need(s and D.from_address(s).value>=64,'SIGNER')
        meta=Signer.from_address(s)
        need(meta.count>=2 and meta.error==0 and meta.context,'CHAIN')
        # CERT_CHAIN_POLICY_MICROSOFT_ROOT, no test-root or flight-root opt-in.
        params=Policy(c.sizeof(Policy),0,None)
        out=Status(size=c.sizeof(Status))
        need(policy(7,meta.context,P(params),P(out)) and out.error==0,'MS_ROOT')
        cert=leaf(s,0)
        need(cert and D.from_address(cert).value>=16,'CERT')
        ctx=H.from_address(cert+8).value
        need(ctx,'CONTEXT')
        for oid in (b'2.5.4.3',b'2.5.4.10'):
            buf=c.create_unicode_buffer(128)
            attr=c.create_string_buffer(oid)
            length=name(ctx,3,0,attr,buf,len(buf))
            need(length==len('Microsoft Corporation')+1 and buf.value=='Microsoft Corporation','SUBJECT')
    finally:
        if t.state:
            t.action=2
            need(verify(H(-1),guid,P(t))==0,'TRUST_CLOSE')

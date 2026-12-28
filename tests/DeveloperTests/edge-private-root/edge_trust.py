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

def resolve():
    win=c.WinDLL('wintrust',winmode=0x800)
    cry=c.WinDLL('crypt32',winmode=0x800)
    def func(lib,name,result,*args):
        fn=getattr(lib,name)
        fn.argtypes=args
        fn.restype=result
        return fn
    return (func(win,'WinVerifyTrust',c.c_int,H,H,H),
            func(win,'WTHelperProvDataFromStateData',H,H),
            func(win,'WTHelperGetProvSignerFromChain',H,H,D,D,D),
            func(win,'WTHelperGetProvCertFromChain',H,H,D),
            func(cry,'CertVerifyCertificateChainPolicy',D,H,H,H,H),
            func(cry,'CertGetNameStringW',D,H,D,D,H,W,D))


# Microsoft Windows SDK winerror.h and wincrypt.h. Evidence only.
CERT_E_UNTRUSTEDROOT=0x800B0109
APPLICATION_ROOT=0x00020000


def comparison(policy,chain):
    try:
        params=Policy(c.sizeof(Policy),APPLICATION_ROOT,None)
        out=Status(size=c.sizeof(Status))
        if not policy(7,chain,P(params),P(out)):
            return 'API_ERROR'
        return 'MATCH' if out.error==0 else 'NO_MATCH'
    except BaseException:
        return 'API_ERROR'


def publisher(path,handle):
    stage='ABI'
    try:
        need(c.sizeof(H)==8 and c.sizeof(Info)==32 and c.sizeof(Trust)==88
             and Signer.context.offset==56,'ABI')
        stage='API'
        verify,provider,signer,leaf,policy,name=resolve()
        stage='SETUP'
        guid=c.create_string_buffer(bytes.fromhex('6bc5aa0044cdd0118cc200c04fc295ee'))
        info=Info(c.sizeof(Info),str(path),handle,None)
        t=Trust(size=88,ui=2,revoke=1,choice=1,file=c.addressof(info),action=1,flags=0x1000)
        args=(H(-1),guid,P(t))
    except BaseException:
        return stage,'NOT_STARTED'

    first=''
    closure='UNCONFIRMED'
    stage='VERIFY_CALL'
    try:
        result=verify(*args)
        stage='VERIFY_RESULT'
        need(result==0,stage)
        stage='STATE'
        need(t.state,stage)
        stage='PROVIDER'
        provider_ptr=provider(t.state)
        need(provider_ptr,stage)
        stage='SIGNER'
        s=signer(provider_ptr,0,0,0)
        need(s and D.from_address(s).value>=64,stage)
        meta=Signer.from_address(s)
        stage='CHAIN_COUNT'
        need(meta.count>=2,stage)
        stage='CHAIN_ERROR'
        need(meta.error==0,stage)
        stage='CHAIN_CONTEXT'
        need(meta.context,stage)
        # CERT_CHAIN_POLICY_MICROSOFT_ROOT without test-root or flight-root flags.
        stage='ROOT_API'
        params=Policy(c.sizeof(Policy),0,None)
        out=Status(size=c.sizeof(Status))
        chain=meta.context
        need(policy(7,chain,P(params),P(out)),stage)
        if out.error!=0:
            # The mandatory product-root check has already failed. A comparison
            # on the retained chain cannot restore eligibility or replace it.
            reason='ROOT_UNTRUSTED' if out.error==CERT_E_UNTRUSTEDROOT else 'ROOT_OTHER'
            stage=reason+' API_ERROR'
            stage=reason+' '+comparison(policy,chain)
            need(False,stage)
        stage='LEAF'
        cert=leaf(s,0)
        need(cert and D.from_address(cert).value>=16,stage)
        stage='LEAF_CONTEXT'
        ctx=H.from_address(cert+8).value
        need(ctx,stage)
        for stage,oid in (('CN',b'2.5.4.3'),('ORG',b'2.5.4.10')):
            buf=c.create_unicode_buffer(128)
            attr=c.create_string_buffer(oid)
            length=name(ctx,3,0,attr,buf,len(buf))
            need(length==len('Microsoft Corporation')+1 and buf.value=='Microsoft Corporation',stage)
    except BaseException:
        first=stage
    finally:
        # WINTRUST_DATA requires CLOSE for every VERIFY, including a null state.
        try:
            t.action=2
            if verify(*args)==0:
                closure='CLOSED'
        except BaseException:
            pass
    if not first and closure!='CLOSED':
        first='CLOSE'
    return first,closure

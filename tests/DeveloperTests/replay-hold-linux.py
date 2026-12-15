#!/usr/bin/env python3
"""Offline §19.3 controls. Only the no-service Developer boundary driver is executed."""
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time
import uuid

DLL = sys.argv[1]
VALID = b'{"version":1,"enabled_hooks":["REPLAY_HOLD"]}'

def check(label, condition):
    if not condition:
        raise AssertionError(label)
    print("PASS", label, flush=True)

class Driver:
    def __init__(self, work, config=VALID, name="uddl.test.config.json", chmod=0o600, descriptor=True, backpressure=False):
        self.path = Path(work) / name
        if config is not None:
            self.path.write_bytes(config)
            self.path.chmod(chmod)
        self.peer, host = socket.socketpair()
        self.peer.settimeout(4)
        self.padding = 0
        if backpressure:
            host.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            host.setblocking(False)
            try:
                while True: self.padding += host.send(b"p"*1024)
            except BlockingIOError: pass
            finally: host.setblocking(True)
        env = dict(os.environ, UDDL_TEST_CONFIG=str(self.path), UDDL_TEST_CONTROL=str(host.fileno()) if descriptor else "999999")
        try:
            self.p = subprocess.Popen(["dotnet", DLL, "--replay-hold-control"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, pass_fds=(host.fileno(),) if descriptor else ())
        finally:
            host.close()
        self.run, self.replay = str(uuid.uuid4()), str(uuid.uuid4())

    def line(self):
        assert select.select([self.p.stdout], [], [], 5)[0], "driver output timed out"
        return self.p.stdout.readline().decode().strip()

    def cmd(self, msg, want):
        self.p.stdin.write((msg+"\n").encode())
        self.p.stdin.flush()
        actual = self.line()
        assert actual == want, (msg, actual, want)

    def reply(self, verb):
        line = b""
        while not line.endswith(b"\n"):
            b = self.peer.recv(128)
            assert b and len(line)+len(b) <= 128, line
            line += b
        assert line == (verb+" "+self.run+"\n").encode(), line

    def send(self, verb):
        self.peer.sendall((verb+" "+self.run+"\n").encode())

    def arm(self):
        assert self.line() == "READY"
        raw = ("ARM "+self.run+" "+self.replay+"\n").encode()
        self.peer.sendall(raw[:9]); self.peer.sendall(raw[9:])
        self.reply("ARMED")

    def held(self):
        self.cmd("ADMIT "+self.replay,"OK")
        self.cmd("HOLD "+self.replay,"WAITING")
        self.reply("HELD")

    def eof(self):
        assert self.peer.recv(1)==b"", "control connection still live"

    def close(self):
        self.peer.close()
        if not self.p.stdin.closed: self.p.stdin.close()
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill(); self.p.wait()
            raise AssertionError("owned Developer driver did not terminate")
        finally:
            self.p.stdout.close()
            self.p.stderr.close()

@contextlib.contextmanager
def driver(**kw):
    with tempfile.TemporaryDirectory(prefix="uddl-hold-") as work:
        d = Driver(work, **kw)
        try: yield d
        finally: d.close()

def config_tests():
    for name,data,file,mode,descriptor,status in [
        ("missing",None,"uddl.test.config.json",0o600,False,0),
        ("disabled",b'{"enabled_hooks":[],"version":1}',"uddl.test.config.json",0o600,False,0),
        ("incorrect filename",VALID,"wrong",0o600,True,2),
        ("duplicate key",b'{"version":1,"version":1,"enabled_hooks":[]}',"uddl.test.config.json",0o600,True,2),
        ("unknown key",b'{"version":1,"extra":0,"enabled_hooks":[]}',"uddl.test.config.json",0o600,True,2),
        ("wrong version",VALID.replace(b':1',b':2'),"uddl.test.config.json",0o600,True,2),
        ("wrong number type",VALID.replace(b':1',b':1.0'),"uddl.test.config.json",0o600,True,2),
        ("wrong array type",VALID.replace(b'["REPLAY_HOLD"]',b'{}'),"uddl.test.config.json",0o600,True,2),
        ("unknown hook",VALID.replace(b'REPLAY_HOLD',b'OTHER'),"uddl.test.config.json",0o600,True,2),
        ("duplicate hook",VALID.replace(b'"]',b'","REPLAY_HOLD"]'),"uddl.test.config.json",0o600,True,2),
        ("invalid JSON",b'{"version":',"uddl.test.config.json",0o600,True,2),
        ("group writable",VALID,"uddl.test.config.json",0o660,True,2),
        ("invalid descriptor",VALID,"uddl.test.config.json",0o600,False,2),
    ]:
        with driver(config=data,name=file,chmod=mode,descriptor=descriptor) as d:
            rc=d.p.wait(timeout=5)
            check("launch "+name, rc==status and (status!=0 or d.line()=="DISABLED"))

def successes():
    with driver() as d:
        d.arm()
        d.path.write_bytes(b'{"version":1,"enabled_hooks":[]}')
        d.cmd("HOLD "+d.replay, "FREE")  # not a newly admitted request
        d.cmd("ADMIT "+str(uuid.uuid4()), "OK")
        d.cmd("HOLD "+d.replay, "FREE")
        d.cmd("ADMIT "+d.replay,"OK")
        d.cmd("BEFORE_STAT "+d.replay,"FREE")
        d.cmd("OTHER "+d.replay,"FREE")
        d.cmd("HOLD "+d.replay,"WAITING"); d.reply("HELD")
        d.cmd("GATE","REPLAY_IN_PROGRESS"); d.cmd("PHASE","rebuilding")
        d.send("RELEASE");d.reply("RELEASED");d.eof()
        d.cmd("WAIT","FREE"); d.cmd("HOLD "+d.replay,"FREE")
        check("fragmented ARM; startup snapshot; exact new admission and target; held and released once",True)
    for at in ("armed","held"):
        with driver() as d:
            d.arm()
            if at=="held": d.held()
            d.send("CANCEL");d.reply("CANCELED");d.eof();d.cmd("WAIT","FREE")
            d.cmd("HOLD "+d.replay,"FREE")
            check("cancel while "+at,True)
    for event in ("eof","owner","failure"):
        with driver() as d:
            d.arm();d.held()
            if event=="eof": d.peer.shutdown(socket.SHUT_WR)
            elif event=="owner": d.cmd("LOST","OK")
            else: d.cmd("FAIL "+d.replay,"OK")
            d.eof();d.cmd("WAIT","FREE")
            check("release on "+event,True)

def invalid():
    for name,make in [
        ("repeated ARM",lambda d: f"ARM {d.run} {d.replay}\n".encode()),
        ("RELEASE before HELD",lambda d: f"RELEASE {d.run}\n".encode()),
        ("wrong RUN",lambda d: f"CANCEL {d.replay}\n".encode()),
        ("CRLF",lambda d: f"CANCEL {d.run}\r\n".encode()),
        ("extra space",lambda d: f"CANCEL  {d.run}\n".encode()),
        ("non-ASCII",lambda d: b'\xff'),
        ("oversize",lambda d: b'X'*128)
    ]:
        with driver() as d:
            d.arm();d.peer.sendall(make(d));d.eof()
            d.cmd("ADMIT "+d.replay,"OK");d.cmd("HOLD "+d.replay,"FREE")
            check("reject "+name,True)
    for name,replay in [("equal IDs",None),("zero ID","00000000-0000-0000-0000-000000000000"),
                          ("uppercase ID","AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")]:
        with driver() as d:
            assert d.line()=="READY"
            d.peer.sendall(f"ARM {d.run} {replay or d.run}\n".encode());d.eof()
            check("reject "+name,True)
    with driver() as d:
        d.arm();d.held()
        d.peer.sendall(f"RELEASE {d.replay}\n".encode())
        d.eof();d.cmd("WAIT","FREE")
        check("invalid frame while held releases without RELEASED",True)

def stalled_writer():
    with driver(backpressure=True) as d:
        assert d.line()=="READY"
        d.peer.sendall(f"ARM {d.run} {d.replay}\n".encode())
        limit=time.monotonic()+4
        while time.monotonic()<limit:
            d.p.stdin.write(("ARMED? "+d.replay+"\n").encode());d.p.stdin.flush()
            if d.line()=="ARMED": break
        else: raise AssertionError("arm not accepted under output backpressure")
        d.cmd("ADMIT "+d.replay,"OK");d.cmd("HOLD "+d.replay,"WAITING")
        d.send("CANCEL");d.cmd("WAIT","FREE")
        # Only now permit outgoing protocol progress.
        left=d.padding
        while left:
            data=d.peer.recv(min(4096,left))
            assert data and data==b"p"*len(data)
            left-=len(data)
        with d.peer.makefile("rb") as incoming:
            for verb in ("ARMED","HELD","CANCELED"):
                assert incoming.readline(129)==f"{verb} {d.run}\n".encode()
            assert incoming.read(1)==b""
        check("cancel releases owner while controller output is already full", True)

def descriptor_and_path_tests():
    with tempfile.TemporaryDirectory(prefix="uddl-hold-") as temp:
        base=Path(temp)
        cfg=base/"uddl.test.config.json"; cfg.write_bytes(VALID);cfg.chmod(0o600)
        def launch(fd,config=cfg):
            env=dict(os.environ,UDDL_TEST_CONFIG=str(config),UDDL_TEST_CONTROL=str(fd))
            return subprocess.run(["dotnet",DLL,"--replay-hold-control"],input=b"",capture_output=True,
                env=env,pass_fds=(fd,),timeout=5).returncode
        left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
        with left,right:
            check("connected datagram descriptor refused", launch(left.fileno())==2)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(str(base/"listen")); listener.listen(1)
            check("listening descriptor refused",launch(listener.fileno())==2)
        one,two=socket.socketpair()
        with one,two:
            f=os.open(cfg,os.O_RDWR)
            try: check("regular descriptor refused",launch(f)==2)
            finally: os.close(f)
            sub=base/"child";sub.mkdir();link=sub/cfg.name;link.symlink_to(cfg)
            check("redirected configuration refused",launch(one.fileno(),link)==2)
            link.unlink();os.link(cfg,link)
            check("multiply linked configuration refused",launch(one.fileno(),link)==2)
        env=dict(os.environ,UDDL_TEST_CONTROL="invalid");env.pop("UDDL_TEST_CONFIG",None)
        off=subprocess.run(["dotnet",DLL,"--replay-hold-control"],input=b"",capture_output=True,env=env,timeout=5)
        check("unset path disables hook and ignores control",off.returncode==0 and off.stdout==b"DISABLED\n")

def deadline_held():
    with driver() as d:
        d.arm();start=time.monotonic()
        # Spend part of the same budget armed. Joining HELD must not reset it.
        time.sleep(6); d.held()
        d.peer.settimeout(120);d.eof()
        elapsed=time.monotonic()-start
        d.cmd("WAIT","FREE")
        check(f"single 120s arm-to-expiry deadline including hold: {elapsed:.3f}s",118<=elapsed<125)

def deadline_armed():
    with driver() as d:
        d.arm();start=time.monotonic();d.peer.settimeout(125);d.eof()
        elapsed=time.monotonic()-start
        d.cmd("ADMIT "+d.replay,"OK");d.cmd("HOLD "+d.replay,"FREE")
        check(f"unused arm expired and channel closed: {elapsed:.3f}s",118<=elapsed<125)

if __name__=="__main__":
    if sys.argv[2:]==["--deadline"]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(f) for f in (deadline_armed,deadline_held)]
            for job in jobs: job.result()
    else: config_tests();descriptor_and_path_tests();successes();invalid();stalled_writer()

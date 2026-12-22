#!/usr/bin/env python3
"""Ephemeral cgroup-v2 PoC: independent sibling guardian survives coordinator SIGKILL."""
from __future__ import annotations
import json, os, platform, select, signal, subprocess, sys, tempfile, time, uuid
from pathlib import Path

WORKER = r"""
import json, os, subprocess, sys, time
from pathlib import Path
ready, fixture, marker = sys.argv[1:]
if sys.stdin.readline().strip() != "START": raise SystemExit("start gate failed")
desc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
tmp = ready + ".tmp"
with open(tmp, "w") as f: json.dump({"worker": os.getpid(), "descendant": desc.pid}, f)
os.replace(tmp, ready)
with open(fixture, "rb") as f: f.read(1)
Path(marker).write_text("SOURCE_OPENED_AFTER_MEMBERSHIP_VERIFICATION")
time.sleep(600)
"""

def unescape(s):
    return s.replace(r"\040", " ").replace(r"\011", "\t").replace(r"\012", "\n").replace(r"\134", "\\")

def locate():
    cg = next((x[3:] for x in Path("/proc/self/cgroup").read_text().splitlines() if x.startswith("0::")), None)
    if cg is None: raise RuntimeError("unified cgroup membership missing")
    mount = None
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f = line.split()
        if "-" in f and f[f.index("-")+1] == "cgroup2":
            mount = (unescape(f[3]), unescape(f[4])); break
    if mount is None: raise RuntimeError("cgroup2 mount missing")
    root, point = mount
    rel = "" if cg == root else (cg[len(root):].lstrip("/") if cg.startswith(root.rstrip("/")+"/") else None)
    if rel is None: raise RuntimeError("current cgroup outside visible mount")
    parent, point = os.path.realpath(os.path.join(point, rel)), os.path.realpath(point)
    if os.path.commonpath([point, parent]) != point or not os.path.isdir(parent):
        raise RuntimeError("unsafe current cgroup path")
    return cg, parent

def pcg(pid):
    return next(x[3:] for x in Path(f"/proc/{pid}/cgroup").read_text().splitlines() if x.startswith("0::"))

def starttime(pid):
    s = Path(f"/proc/{pid}/stat").read_text()
    return int(s[s.rfind(")")+2:].split()[19])

def events(path):
    return {k:int(v) for k,v in (x.split() for x in Path(path,"cgroup.events").read_text().splitlines())}

def coordinator(manifest, parent, parent_cg, boot, nonce, fixture, marker, gate):
    child_name = "guardian-crash-poc-" + nonce[:16]
    child = os.path.join(parent, child_name)
    try:
        deadline = time.monotonic()+10
        while not Path(gate).exists() and time.monotonic()<deadline: time.sleep(.02)
        if not Path(gate).exists(): raise TimeoutError("harness start gate missing")
        os.mkdir(child)
        if not Path(child,"cgroup.kill").is_file(): raise RuntimeError("cgroup.kill unavailable")
        ready = manifest+".worker-ready"
        worker = subprocess.Popen([sys.executable,"-c",WORKER,ready,fixture,marker],
                                  stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
        if pcg(worker.pid) != parent_cg: raise RuntimeError("worker not in parent before move")
        Path(child,"cgroup.procs").write_text(str(worker.pid))
        target_cg = parent_cg.rstrip("/")+"/"+child_name
        if pcg(worker.pid) != target_cg: raise RuntimeError("worker placement failed")
        worker.stdin.write("START\n"); worker.stdin.flush()
        deadline = time.monotonic()+5
        while time.monotonic()<deadline and not Path(ready).is_file():
            if worker.poll() is not None: raise RuntimeError("worker exited early")
            time.sleep(.02)
        if not Path(ready).is_file(): raise TimeoutError("worker readiness timeout")
        pids=json.loads(Path(ready).read_text())
        membership={str(p):pcg(int(p)) for p in (pids["worker"],pids["descendant"])}
        if any(v != target_cg for v in membership.values()): raise RuntimeError("descendant membership mismatch")
        deadline=time.monotonic()+3
        while time.monotonic()<deadline and not Path(marker).is_file(): time.sleep(.02)
        if not Path(marker).is_file() or Path(marker).read_text()!="SOURCE_OPENED_AFTER_MEMBERSHIP_VERIFICATION":
            raise RuntimeError("source-open marker missing")
        data={"nonce":nonce,"boot_id":boot,"parent_cgroup":parent_cg,"child_cgroup":target_cg,
              "child_path":child,"coordinator_pid":os.getpid(),"coordinator_starttime":starttime(os.getpid()),"coordinator_cgroup":pcg(os.getpid()),
              "worker_pids":[pids["worker"],pids["descendant"]],"membership":membership,
              "source_open_marker":Path(marker).read_text()}
        tmp=manifest+".tmp"
        with open(tmp,"w") as f: json.dump(data,f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,manifest)
        print("READY_TO_CRASH",flush=True)
        while True: time.sleep(60)
    except Exception as e:
        print("COORDINATOR_ERROR:"+type(e).__name__+":"+str(e),flush=True); return 2

def open_coordinator_pidfd(pid, expected):
    """Pin the coordinator identity before the harness is allowed to SIGKILL it."""
    if not Path(f"/proc/{pid}").exists() or starttime(pid) != expected:
        raise RuntimeError("coordinator identity unavailable before guardian arm")
    if hasattr(os, "pidfd_open"):
        try:
            return os.pidfd_open(pid, 0)
        except OSError as exc:
            raise RuntimeError("pidfd_open failed; refusing an unpinned coordinator identity") from exc
    return None


def await_exit(pid, expected, timeout, pidfd):
    if pidfd is not None:
        try:
            ready,_,_=select.select([pidfd],[],[],timeout)
            if not ready: raise TimeoutError("pidfd wait timed out")
            return "PIDFD_CONFIRMED_COORDINATOR_EXIT"
        finally:
            os.close(pidfd)
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if not Path(f"/proc/{pid}").exists(): return "PROC_IDENTITY_POLL_CONFIRMED_EXIT"
        if starttime(pid)!=expected: raise RuntimeError("PID reuse detected")
        time.sleep(.02)
    raise TimeoutError("coordinator exit observation timed out")

def guardian(manifest,parent,parent_cg,boot,nonce,coord_pid,guardian_started,guardian_ready):
    coord_pid=int(coord_pid)
    proof={"role":"independent-guardian","guardian_pid":os.getpid(),"guardian_cgroup":pcg(os.getpid()),"nonce":nonce}
    try:
        if proof["guardian_cgroup"]!=parent_cg: raise RuntimeError("guardian not sibling in parent cgroup")
        Path(guardian_started).write_text("GUARDIAN_READY_BEFORE_COORDINATOR_START")
        deadline=time.monotonic()+12
        while time.monotonic()<deadline and not Path(manifest).is_file(): time.sleep(.02)
        if not Path(manifest).is_file(): raise TimeoutError("coordinator manifest missing")
        d=json.loads(Path(manifest).read_text())
        if d.get("nonce")!=nonce or d.get("boot_id")!=boot: raise RuntimeError("nonce/boot identity mismatch")
        if d.get("coordinator_pid")!=coord_pid or d.get("parent_cgroup")!=parent_cg:
            raise RuntimeError("coordinator or parent identity mismatch")
        if d.get("coordinator_cgroup")!=parent_cg: raise RuntimeError("manifest coordinator cgroup mismatch")
        if Path(f"/proc/{coord_pid}").exists() and pcg(coord_pid)!=parent_cg:
            raise RuntimeError("live coordinator is not a sibling in the expected parent cgroup")
        child=os.path.realpath(d["child_path"]); parent_real=os.path.realpath(parent)
        name="guardian-crash-poc-"+nonce[:16]
        if os.path.dirname(child)!=parent_real or os.path.basename(child)!=name:
            raise RuntimeError("target path is not the unique direct child")
        target_cg=parent_cg.rstrip("/")+"/"+name
        if d.get("child_cgroup")!=target_cg: raise RuntimeError("target cgroup identity mismatch")
        expected=int(d["coordinator_starttime"])
        if Path(f"/proc/{coord_pid}").exists() and starttime(coord_pid)!=expected:
            raise RuntimeError("coordinator starttime mismatch")
        for pid in d["worker_pids"]:
            if pcg(int(pid))!=target_cg: raise RuntimeError("worker tree not contained")
        if d.get("source_open_marker")!="SOURCE_OPENED_AFTER_MEMBERSHIP_VERIFICATION":
            raise RuntimeError("source-open ordering proof missing")
        proof.update({"target_child":child,"target_child_cgroup":target_cg,"coordinator_pid":coord_pid,
                      "coordinator_starttime":expected,"worker_pids":d["worker_pids"],"membership":d["membership"]})
        # Pin the exact coordinator process before the harness is permitted to kill it.
        pidfd = open_coordinator_pidfd(coord_pid, expected)
        Path(guardian_ready).write_text("GUARDIAN_ARMED")
        proof["exit_observation"]=await_exit(coord_pid,expected,12,pidfd)
        Path(child,"cgroup.kill").write_text("1")
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            if events(child).get("populated")==0:
                remaining=Path(child,"cgroup.procs").read_text().split()
                if remaining: raise RuntimeError("populated=0 but cgroup.procs not empty")
                proof["events_after_kill"]=events(child); proof["remaining_pids"]=remaining
                os.rmdir(child)
                proof["status"]="PASS_GUARDIAN_REAPED_TREE_AFTER_COORDINATOR_SIGKILL"
                print(json.dumps(proof,sort_keys=True),flush=True); return 0
            time.sleep(.05)
        raise TimeoutError("cgroup population did not reach zero")
    except Exception as e:
        proof["status"]="INCONCLUSIVE"; proof["error"]=type(e).__name__+": "+str(e)
        print(json.dumps(proof,sort_keys=True),flush=True); return 2

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--coordinator": return coordinator(*sys.argv[2:])
    if len(sys.argv)>1 and sys.argv[1]=="--guardian": return guardian(*sys.argv[2:])
    evidence={"status":"INCONCLUSIVE","host":platform.node(),"kernel":platform.release()}
    if os.geteuid()!=0:
        evidence["error"]="must run as root"; print(json.dumps(evidence)); return 2
    parent_cg,parent=locate()
    if not os.access(parent,os.W_OK|os.X_OK):
        evidence["error"]="current cgroup is not writable"; print(json.dumps(evidence)); return 2
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(); nonce=uuid.uuid4().hex
    evidence.update({"boot_id":boot,"parent_cgroup":parent_cg,"nonce":nonce,"harness_pid":os.getpid()})
    coord=guardian_proc=None; child=os.path.join(parent,"guardian-crash-poc-"+nonce[:16])
    with tempfile.TemporaryDirectory(prefix="guardian-crash-poc-") as tmp:
        manifest=os.path.join(tmp,"manifest.json"); fixture=os.path.join(tmp,"fixture.bin")
        marker=os.path.join(tmp,"source-open.marker"); gate=os.path.join(tmp,"start-coordinator")
        guardian_started=os.path.join(tmp,"guardian-started")
        guardian_ready=os.path.join(tmp,"guardian-ready")
        Path(fixture).write_bytes(b"disposable fixture")
        try:
            coord=subprocess.Popen([sys.executable,os.path.abspath(__file__),"--coordinator",
                manifest,parent,parent_cg,boot,nonce,fixture,marker,gate],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
            # Guardian is a sibling started before the coordinator creates its target cgroup.
            guardian_proc=subprocess.Popen([sys.executable,os.path.abspath(__file__),"--guardian",
                manifest,parent,parent_cg,boot,nonce,str(coord.pid),guardian_started,guardian_ready],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
            guardian_start_deadline=time.monotonic()+5
            while time.monotonic()<guardian_start_deadline and not Path(guardian_started).is_file():
                if guardian_proc.poll() is not None: raise RuntimeError("guardian exited before startup readiness")
                time.sleep(.02)
            if not Path(guardian_started).is_file() or Path(guardian_started).read_text()!="GUARDIAN_READY_BEFORE_COORDINATOR_START":
                raise TimeoutError("guardian did not confirm readiness before coordinator start")
            Path(gate).write_text("GO")
            ready,_,_=select.select([coord.stdout],[],[],15)
            if not ready: raise TimeoutError("coordinator did not become ready")
            line=coord.stdout.readline().strip()
            if line!="READY_TO_CRASH": raise RuntimeError("coordinator failed: "+line)
            d=json.loads(Path(manifest).read_text())
            if int(d["coordinator_pid"])!=coord.pid: raise RuntimeError("manifest PID mismatch")
            child=d["child_path"]
            arm_deadline=time.monotonic()+5
            while time.monotonic()<arm_deadline and not Path(guardian_ready).is_file():
                if guardian_proc.poll() is not None: raise RuntimeError("guardian exited before arming")
                time.sleep(.02)
            if not Path(guardian_ready).is_file() or Path(guardian_ready).read_text()!="GUARDIAN_ARMED":
                raise TimeoutError("guardian did not pin coordinator identity before crash")
            os.kill(coord.pid,signal.SIGKILL); coord.wait(timeout=3)
            if coord.returncode!=-signal.SIGKILL: raise RuntimeError("coordinator not SIGKILL-confirmed")
            out,err=guardian_proc.communicate(timeout=18)
            result=json.loads(out.strip().splitlines()[-1]); evidence["guardian"]=result
            evidence["coordinator_returncode"]=coord.returncode
            if guardian_proc.returncode!=0 or result.get("status")!="PASS_GUARDIAN_REAPED_TREE_AFTER_COORDINATOR_SIGKILL":
                raise RuntimeError("guardian failed to prove cleanup: "+err[-800:])
            if os.path.exists(child): raise RuntimeError("target child still exists after guardian success")
            evidence["status"]="PASS_GUARDIAN_REAPED_TREE_AFTER_COORDINATOR_SIGKILL"
            print(json.dumps(evidence,sort_keys=True,indent=2)); return 0
        except Exception as e:
            evidence["error"]=type(e).__name__+": "+str(e)
            if coord is not None and coord.poll() is None: coord.kill(); coord.wait(timeout=3)
            if guardian_proc is not None and guardian_proc.poll() is None: guardian_proc.kill(); guardian_proc.wait(timeout=3)
            if child and os.path.isdir(child):
                try:
                    Path(child,"cgroup.kill").write_text("1")
                    end=time.monotonic()+4
                    while time.monotonic()<end and events(child).get("populated")!=0: time.sleep(.05)
                    if events(child).get("populated")==0:
                        os.rmdir(child); evidence["harness_cleanup"]="OWNED_CHILD_EMPTY_AND_REMOVED"
                except Exception as ce: evidence["harness_cleanup"]="INCONCLUSIVE:"+str(ce)
            print(json.dumps(evidence,sort_keys=True,indent=2)); return 2

if __name__=="__main__": raise SystemExit(main())

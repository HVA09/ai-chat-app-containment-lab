#!/usr/bin/env python3
"""Disposable cgroup-v2 descendant-containment PoC.

This test is deliberately limited to one uniquely named child cgroup directly
beneath the cgroup occupied by this process. It never writes parent control
files, never moves unrelated processes, and uses only a disposable fixture.
A PASS is only basic behavior on this exact ephemeral runner/kernel.
"""
from __future__ import annotations

import json
import os
import platform
import select
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


WORKER = r"""
import os, subprocess, sys, time
python, fixture, marker, parent_control, drop_uid, drop_gid = sys.argv[1:]
def gate():
    line = sys.stdin.readline()
    if not line:
        raise SystemExit("gate closed")
    return line.strip()
if gate() != "DROP_PRIVILEGES":
    raise SystemExit("bad privilege-drop gate")
os.setgroups([])
os.setgid(int(drop_gid))
os.setuid(int(drop_uid))
if os.geteuid() == 0 or os.getegid() == 0:
    raise SystemExit("worker did not drop root privileges")
denied = []
unexpected = []
for control in ("cgroup.procs", "cgroup.subtree_control", "cgroup.kill"):
    try:
        fd = os.open(parent_control + "/" + control, os.O_WRONLY | os.O_CLOEXEC)
    except PermissionError:
        denied.append(control)
    else:
        os.close(fd)
        unexpected.append(control)
if unexpected:
    print("ESCAPE_WRITE_OPEN_ALLOWED:" + ",".join(unexpected), flush=True)
    raise SystemExit("unprivileged worker can open parent cgroup controls for writing")
print("ESCAPE_WRITES_DENIED:" + ",".join(denied), flush=True)
if len(denied) != 3:
    raise SystemExit("parent cgroup write-denial probe incomplete")
if gate() != "START_HELPER":
    raise SystemExit("bad helper gate")
helper_code = r'''
import subprocess, sys, time
fixture, marker = sys.argv[1:]
if sys.stdin.readline().strip() != "SPAWN_DESCENDANT":
    raise SystemExit("bad descendant gate")
desc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
print(desc.pid, flush=True)
if sys.stdin.readline().strip() != "OPEN_SOURCE":
    raise SystemExit("bad source gate")
with open(fixture, "rb") as source:
    source.read(1)
with open(marker, "w", encoding="utf-8") as out:
    out.write("SOURCE_OPEN_CONFIRMED_AFTER_MEMBERSHIP_CHECKS")
time.sleep(600)
'''
helper = subprocess.Popen([python, "-c", helper_code, fixture, marker],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, bufsize=1)
print(helper.pid, flush=True)
if gate() != "START_DESCENDANT":
    raise SystemExit("bad descendant start")
helper.stdin.write("SPAWN_DESCENDANT\n")
helper.stdin.flush()
desc_pid = helper.stdout.readline().strip()
if not desc_pid:
    raise SystemExit("descendant did not report pid")
print(desc_pid, flush=True)
if gate() != "OPEN_SOURCE":
    raise SystemExit("bad source open")
helper.stdin.write("OPEN_SOURCE\n")
helper.stdin.flush()
time.sleep(600)
"""


def unescape_mount_path(value: str) -> str:
    return (value.replace(r"\040", " ").replace(r"\011", "\t")
                 .replace(r"\012", "\n").replace(r"\134", "\\"))


def locate_current_cgroup() -> tuple[str, str, str]:
    cg_path = None
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            cg_path = line[3:]
            break
    if cg_path is None:
        raise RuntimeError("no unified cgroup-v2 membership entry")

    mount = None
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if "-" not in fields:
            continue
        sep = fields.index("-")
        if fields[sep + 1] == "cgroup2":
            mount_root = unescape_mount_path(fields[3])
            mount_point = unescape_mount_path(fields[4])
            mount = (mount_root, mount_point)
            break
    if mount is None:
        raise RuntimeError("no cgroup2 mount found")

    mount_root, mount_point = mount
    if cg_path == mount_root:
        relative = ""
    elif cg_path.startswith(mount_root.rstrip("/") + "/"):
        relative = cg_path[len(mount_root):].lstrip("/")
    else:
        raise RuntimeError("current cgroup is outside the visible cgroup2 mount root")

    parent = os.path.realpath(os.path.join(mount_point, relative))
    mount_real = os.path.realpath(mount_point)
    if os.path.commonpath([mount_real, parent]) != mount_real:
        raise RuntimeError("resolved cgroup parent escapes cgroup2 mount")
    if not os.path.isdir(parent):
        raise RuntimeError("current cgroup directory does not exist")
    return cg_path, parent, mount_root


def process_cgroup(pid: int) -> str:
    for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise RuntimeError(f"pid {pid} has no unified cgroup entry")


def read_events(path: str) -> dict[str, int]:
    values = {}
    for line in Path(path, "cgroup.events").read_text().splitlines():
        key, value = line.split()
        values[key] = int(value)
    return values


def read_line_timeout(stream, timeout: float) -> str:
    ready, _, _ = select.select([stream], [], [], timeout)
    if not ready:
        raise TimeoutError("timed out waiting for child process handshake")
    value = stream.readline()
    if not value:
        raise RuntimeError("child process closed its handshake stream")
    return value.strip()


def observer(parent: str, child: str, nonce: str, expected_parent_cgroup: str) -> int:
    evidence = {
        "role": "independent-observer-process",
        "nonce": nonce,
        "observer_pid": os.getpid(),
        "observer_cgroup": process_cgroup(os.getpid()),
        "target_child": child,
    }
    try:
        parent_real = os.path.realpath(parent)
        child_real = os.path.realpath(child)
        if os.path.dirname(child_real) != parent_real:
            raise RuntimeError("target is not a direct child of the current cgroup")
        if not os.path.basename(child_real).startswith("containment-poc-"):
            raise RuntimeError("target child name does not match PoC prefix")
        if evidence["observer_cgroup"] != expected_parent_cgroup:
            raise RuntimeError("observer is not in the original coordinator cgroup")
        expected_child_cgroup = expected_parent_cgroup.rstrip("/") + "/" + os.path.basename(child_real)
        evidence["expected_child_cgroup"] = expected_child_cgroup
        if not os.path.isfile(os.path.join(child, "cgroup.kill")):
            raise RuntimeError("cgroup.kill unavailable in target child")
        evidence["pids_before_kill"] = Path(child, "cgroup.procs").read_text().split()
        evidence["events_before_kill"] = read_events(child)
        Path(child, "cgroup.kill").write_text("1")
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            events = read_events(child)
            if events.get("populated") == 0:
                evidence["events_after_kill"] = events
                evidence["pids_after_kill"] = Path(child, "cgroup.procs").read_text().split()
                evidence["status"] = "OBSERVER_CONFIRMED_POPULATED_0"
                print(json.dumps(evidence, sort_keys=True), flush=True)
                return 0
            time.sleep(0.05)
        evidence["events_after_timeout"] = read_events(child)
        evidence["status"] = "INCONCLUSIVE_POPULATION_REMAINS"
    except Exception as exc:
        evidence["status"] = "INCONCLUSIVE_OBSERVER_ERROR"
        evidence["error"] = f"{type(exc).__name__}: {exc}"
    print(json.dumps(evidence, sort_keys=True), flush=True)
    return 2


def main() -> int:
    if len(sys.argv) == 6 and sys.argv[1] == "--observe":
        return observer(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    if len(sys.argv) == 6 and sys.argv[1] == "--observe-injected-loss":
        # Deterministic fault injection: the observer exits before reading or
        # changing the target cgroup. The coordinator must fail closed.
        print(json.dumps({
            "role": "independent-observer-process",
            "nonce": sys.argv[4],
            "observer_pid": os.getpid(),
            "observer_cgroup": process_cgroup(os.getpid()),
            "target_child": sys.argv[3],
            "status": "INCONCLUSIVE_INJECTED_OBSERVER_EXIT",
        }, sort_keys=True), flush=True)
        return 3

    inject_observer_loss = "--inject-observer-loss" in sys.argv[1:]

    evidence = {
        "status": "INCONCLUSIVE",
        "host": platform.node(),
        "kernel": platform.release(),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "euid": os.geteuid(),
        "nonce": uuid.uuid4().hex,
        "sequence": [],
    }
    child = None
    worker = None
    try:
        if os.geteuid() != 0:
            raise RuntimeError("probe must run as root inside the disposable hosted runner")
        cg_path, parent, mount_root = locate_current_cgroup()
        evidence.update({"current_cgroup": cg_path, "parent_dir": parent,
                         "mount_root": mount_root})
        try:
            drop_uid = int(os.environ["SUDO_UID"])
            drop_gid = int(os.environ["SUDO_GID"])
        except (KeyError, ValueError) as exc:
            raise RuntimeError("sudo runner UID/GID unavailable for unprivileged escape test") from exc
        if drop_uid == 0 or drop_gid == 0:
            raise RuntimeError("refusing to run escape test without a non-root runner identity")
        evidence["unprivileged_identity"] = {"uid": drop_uid, "gid": drop_gid}
        if not os.access(parent, os.W_OK | os.X_OK):
            raise RuntimeError("current cgroup is not writable; no fallback to parent/system cgroups")
        if not Path(parent, "cgroup.procs").is_file() or not Path(parent, "cgroup.events").is_file():
            raise RuntimeError("required cgroup-v2 control files are missing")

        child_name = "containment-poc-" + evidence["nonce"][:12]
        child = os.path.join(parent, child_name)
        os.mkdir(child)
        evidence["target_child"] = child
        if not os.path.isfile(os.path.join(child, "cgroup.kill")):
            raise RuntimeError("cgroup.kill is unavailable; fail closed")
        evidence["sequence"].append("created_private_child")

        with tempfile.TemporaryDirectory(prefix="cgroup-v2-poc-") as tmp:
            fixture = os.path.join(tmp, "disposable-fixture.bin")
            marker = os.path.join(tmp, "source-open.marker")
            os.chmod(tmp, 0o755)
            Path(fixture).write_bytes(b"disposable fixture only")
            os.chmod(fixture, 0o644)
            Path(marker).write_text("PENDING", encoding="utf-8")
            os.chmod(marker, 0o666)
            worker = subprocess.Popen(
                [sys.executable, "-c", WORKER, sys.executable, fixture, marker, parent,
                 str(drop_uid), str(drop_gid)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1,
            )
            if process_cgroup(worker.pid) != cg_path:
                raise RuntimeError("blocked supervisor did not start in the current parent cgroup")
            Path(child, "cgroup.procs").write_text(str(worker.pid))
            expected_child_cgroup = cg_path.rstrip("/") + "/" + child_name
            if process_cgroup(worker.pid) != expected_child_cgroup:
                raise RuntimeError("supervisor membership verification failed")
            evidence["supervisor_pid"] = worker.pid
            evidence["sequence"].append("supervisor_placed_and_verified")

            worker.stdin.write("DROP_PRIVILEGES\n")
            worker.stdin.flush()
            escape_result = read_line_timeout(worker.stdout, 4)
            evidence["parent_control_write_probe"] = escape_result
            if not escape_result.startswith("ESCAPE_WRITES_DENIED:"):
                raise RuntimeError("unprivileged parent-control write-denial probe failed: " + escape_result)
            evidence["sequence"].append("worker_dropped_privileges_parent_controls_write_denied")

            worker.stdin.write("START_HELPER\n")
            worker.stdin.flush()
            helper_pid = int(read_line_timeout(worker.stdout, 4))
            worker.stdin.write("START_DESCENDANT\n")
            worker.stdin.flush()
            descendant_pid = int(read_line_timeout(worker.stdout, 4))
            pids = {"supervisor": worker.pid, "helper": helper_pid, "descendant": descendant_pid}
            membership = {role: process_cgroup(pid) for role, pid in pids.items()}
            evidence["pids"] = pids
            evidence["membership"] = membership
            if any(value != expected_child_cgroup for value in membership.values()):
                raise RuntimeError("one or more processes are outside the target child cgroup")
            evidence["sequence"].append("helper_and_descendant_placed_and_verified")

            worker.stdin.write("OPEN_SOURCE\n")
            worker.stdin.flush()
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                try:
                    marker_value = Path(marker).read_text(encoding="utf-8")
                except FileNotFoundError:
                    marker_value = ""
                if marker_value == "SOURCE_OPEN_CONFIRMED_AFTER_MEMBERSHIP_CHECKS":
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError("source-open completion marker was not observed")
            evidence["source_open_marker"] = marker_value
            evidence["sequence"].append("source_opened_after_membership_checks")

            os.kill(worker.pid, signal.SIGKILL)
            worker.wait(timeout=3)
            evidence["sequence"].append("supervisor_killed_abruptly")
            observer_mode = "--observe-injected-loss" if inject_observer_loss else "--observe"
            observer_proc = subprocess.Popen(
                [sys.executable, os.path.abspath(__file__), observer_mode, parent, child, evidence["nonce"], cg_path],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            observer_output, observer_error = observer_proc.communicate(timeout=12)
            evidence["observer"] = json.loads(observer_output.strip().splitlines()[-1])
            if observer_proc.returncode != 0:
                evidence["sequence"].append("observer_failed_closed_no_release_proof")
                raise RuntimeError("independent observer did not confirm populated=0 (exit " + str(observer_proc.returncode) + "): " + observer_error[-1000:])
            evidence["sequence"].append("independent_observer_confirmed_populated_0")

        final_events = read_events(child)
        if final_events.get("populated") != 0:
            raise RuntimeError("target cgroup is not empty after observer result")
        os.rmdir(child)
        evidence["sequence"].append("empty_child_cgroup_removed")
        evidence["status"] = "PASS_BASIC_DESCENDANT_KILL_AND_PARENT_CONTROL_WRITE_DENIAL"
        print(json.dumps(evidence, sort_keys=True, indent=2), flush=True)
        return 0
    except Exception as exc:
        evidence["status"] = "INCONCLUSIVE"
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        if child and os.path.isdir(child):
            try:
                evidence["events_before_failure_cleanup"] = read_events(child)
                Path(child, "cgroup.kill").write_text("1")
                cleanup_deadline = time.monotonic() + 3
                while time.monotonic() < cleanup_deadline and read_events(child).get("populated") != 0:
                    time.sleep(0.05)
                cleanup_events = read_events(child)
                evidence["failure_cleanup_events"] = cleanup_events
                if cleanup_events.get("populated") == 0:
                    os.rmdir(child)
                    evidence["failure_cleanup"] = "OWNED_CHILD_KILLED_EMPTY_AND_REMOVED"
                else:
                    evidence["failure_cleanup"] = "INCONCLUSIVE_OWNED_CHILD_STILL_POPULATED"
            except Exception as cleanup_exc:
                evidence["failure_cleanup"] = f"INCONCLUSIVE_CLEANUP_ERROR: {type(cleanup_exc).__name__}: {cleanup_exc}"
        print(json.dumps(evidence, sort_keys=True, indent=2), flush=True)
        return 2
    finally:
        # Best-effort cleanup is confined to the uniquely named child created
        # by this run. Never write to the parent cgroup or any sibling.
        if child and os.path.isdir(child):
            try:
                kill_file = Path(child, "cgroup.kill")
                if kill_file.is_file():
                    kill_file.write_text("1")
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        if read_events(child).get("populated") == 0:
                            break
                        time.sleep(0.05)
                    if read_events(child).get("populated") == 0:
                        os.rmdir(child)
            except Exception:
                # The runner is ephemeral; retain the inconclusive evidence
                # rather than attempting cleanup outside this child cgroup.
                pass
        if worker is not None and worker.poll() is None:
            worker.kill()
            try:
                worker.wait(timeout=2)
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())

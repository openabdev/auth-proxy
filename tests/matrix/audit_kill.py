#!/usr/bin/env python3
"""SIGKILL harness of the durable audit, stage 1 (docs/design/durable-audit.md, section 10 test 8).

  audit_kill.py --bin DIR [--work DIR]

DIR holds an `auth-proxy` built with `--features matrix-upstream,audit-failpoints`. The proxy runs
on loopback with `audit.mode = "fail_closed"`, a real approval listener and the harness mock
upstream. For each failpoint of 7.1 the real binary is killed with SIGKILL at the point, and the
reader of 7.2 (below) applies the 7.1 conclusion to what the directory holds.

These rows prove ordering and the reader's logic, not durability: SIGKILL leaves the page cache
intact, so "written, not synced" cannot show a loss. Every row therefore accepts both the presence
and the absence of the unsynced record.

Nothing real is involved: every secret is random per run, the upstream is the harness mock, and
only loopback ports in the 18200 range are used.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import passthrough as pt  # noqa: E402
from harness import Env, wait_port  # noqa: E402

# Ports of this driver only. The other drivers use 18100 to 18204.
pt.PORT_D = 18232
pt.PORT_E = 18233

EXPECTED = ["AK-00", "AK-01", "AK-02", "AK-03", "AK-04", "AK-05"]


# ------------------------------------------------------------------ the reader of 7.2
def read_trail(audit_dir):
    """Every segment of the directory, boots ordered by their `start` record's `ts_ms`.

    Returns (records, unparsable, boots). A record is the parsed line plus `_file`. A boot is
    (boot id, [records]). An unparsable line is skipped and counted (a torn tail or corruption).
    """
    boots = {}
    unparsable = 0
    for name in sorted(os.listdir(audit_dir)):
        if not name.startswith("audit."):
            continue
        with open(os.path.join(audit_dir, name), "rb") as f:
            data = f.read()
        for raw in data.split(b"\n"):
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                unparsable += 1
                continue
            if not isinstance(rec, dict) or "boot" not in rec or "seq" not in rec:
                unparsable += 1
                continue
            rec["_file"] = name
            boots.setdefault(rec["boot"], []).append(rec)

    def started(item):
        starts = [r for r in item[1] if r.get("kind") == "start"]
        return min(r["ts_ms"] for r in starts) if starts else 0

    ordered = sorted(boots.items(), key=started)
    for _b, recs in ordered:
        recs.sort(key=lambda r: r["seq"])
    flat = [r for _b, recs in ordered for r in recs]
    return flat, unparsable, ordered


def seq_discontinuities(boots):
    """A `seq` jump inside a boot that no `gap` record covers is itself a gap (7.2)."""
    out = []
    for b, recs in boots:
        prev = None
        for r in recs:
            if prev is not None and r["seq"] != prev + 1:
                out.append((b, prev, r["seq"]))
            prev = r["seq"]
    return out


def kinds_of(records, rid):
    return [r["kind"] for r in records if r.get("request_id") == rid]


def conclude(kinds):
    """The 7.1 conclusion for one held write, from its kinds alone."""
    if "forward_started" not in kinds:
        return "not sent"
    if "completed" in kinds or "connect_failed" in kinds:
        return "sent" if "completed" in kinds else "not sent (connect refused)"
    return "authorized, possibly sent"


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ------------------------------------------------------------------ fixture
class Run:
    def __init__(self, c, tag):
        self.c = c
        self.dir = os.path.join(c.e.work, f"audit-{tag}")
        self.tag = tag

    def text(self):
        return pt.hold_text(self.c, include_b=False) + (
            f'\n[audit]\nmode = "fail_closed"\nsink = "file"\ndir = "{self.dir}"\n'
            'fsync = "per_record"\nshutdown_grace_ms = 500\n'
        )

    def start(self, point=None):
        env = {"AP_AUDIT_FAILPOINT": f"{point}:kill"} if point else None
        self.c.start_hold(extra_env=env, text=self.text())

    def hold_and_approve(self):
        """Hold one write and approve it. Returns (rid, caller result or None, approve outcome)."""
        c = self.c
        raw, _ = c.held_req(1)
        t = pt.Caller(c.port, raw, timeout=12)
        rid = pt.only(c, c.wait_pending(1))
        if rid is None:
            return None, t, "no pending entry"
        try:
            out = c.decide(rid, "approve")
        except Exception as ex:  # the proxy was killed under the request
            out = f"connection lost: {type(ex).__name__}"
        return rid, t, out

    def wait_killed(self):
        try:
            return self.c.e.proc.wait(10)
        except subprocess.TimeoutExpired:
            return None


def kill_row(c, tag, point, accept_after_d, upstream_max):
    """Kill the real binary at `point`, read the trail, restart over the same directory."""
    r = Run(c, tag)
    r.start(point)
    rid, caller, approve = r.hold_and_approve()
    rc = r.wait_killed()
    res = caller.result(15)
    up = len(c.ulog())
    out = [f"rc={rc}", f"approve={approve}", f"upstream={up}"]
    ok = rid is not None and rc == -9
    # The caller never got an answer: the connection died with the process.
    answered = res is not None and res["status"] != 0
    ok &= not answered
    out.append(f"caller_answered={answered}")
    records, bad, boots = read_trail(r.dir)
    kinds = kinds_of(records, rid)
    out.append(f"kinds={kinds}")
    ok &= len(boots) == 1 and not seq_discontinuities(boots)
    ok &= records[0]["kind"] == "start" and records[0]["seq"] == 1
    # `held` was durable before the entry was visible, so the approver could see it at all.
    ok &= kinds[:1] == ["held"]
    # The reader must accept the presence and the absence of the unsynced record.
    ok &= kinds in accept_after_d
    ok &= up <= upstream_max
    # The ordering guarantee of 4.2: nothing reaches the upstream unless `forward_started` is durable.
    if up > 0:
        ok &= "forward_started" in kinds
    concl = conclude(kinds)
    out.append(f"conclusion={concl}")
    snapshot = {n: digest(os.path.join(r.dir, n)) for n in os.listdir(r.dir)}
    # Restart over the same directory: a new segment, the old file untouched.
    c.e.ureset()
    r.start(None)
    deadline = time.time() + 5
    while time.time() < deadline and len(os.listdir(r.dir)) < 2:
        time.sleep(0.05)
    records2, bad2, boots2 = read_trail(r.dir)
    ok &= len(boots2) == 2 and not seq_discontinuities(boots2)
    same = all(digest(os.path.join(r.dir, n)) == d for n, d in snapshot.items())
    ok &= same
    start2 = [x for x in records2 if x["kind"] == "start" and x["boot"] != records[0]["boot"]]
    ok &= len(start2) == 1 and start2[0]["seq"] == 1 and start2[0].get("prev_tail") in ("clean", "torn")
    # Every record acknowledged before the kill is still found by the reader.
    ok &= kinds_of(records2, rid) == kinds
    out.append(f"old_files_untouched={same} prev_tail={start2[0].get('prev_tail') if start2 else None} "
               f"unparsable={bad}/{bad2}")
    c.e.stop_proxy()
    return ok, " ".join(out)


# ------------------------------------------------------------------ rows
def ak00(c):
    """No kill: the reader's whole sequence for a held write that completes."""
    r = Run(c, "none")
    r.start(None)
    rid, caller, approve = r.hold_and_approve()
    res = caller.result(15)
    c.e.stop_proxy()
    records, bad, boots = read_trail(r.dir)
    kinds = kinds_of(records, rid)
    ok = (rid is not None and res is not None and res["status"] == 200 and len(c.ulog()) == 1
          and kinds == ["held", "approved", "forward_started", "completed"]
          and conclude(kinds) == "sent" and bad == 0 and len(boots) == 1
          and not seq_discontinuities(boots))
    return ok, f"kinds={kinds} upstream={len(c.ulog())} status={res and res['status']} conclusion={conclude(kinds)}"


def ak01(c):
    return kill_row(c, "before-d", "before_d", [["held"]], 0)


def ak02(c):
    # `approved` is durable first; `forward_started` is written and not synced: present or absent.
    return kill_row(c, "d-written", "d_written_not_synced",
                    [["held", "approved"], ["held", "approved", "forward_started"]], 0)


def ak03(c):
    return kill_row(c, "d-durable", "d_durable_before_a", [["held", "approved", "forward_started"]], 0)


def ak04(c):
    # After A began: the upstream may or may not have the request. Both are "possibly sent".
    return kill_row(c, "after-a", "after_a_before_o", [["held", "approved", "forward_started"]], 1)


def ak05(c):
    """The reader never infers `failed` or `sent` from a missing outcome (7.2)."""
    cases = {
        ("held",): "not sent",
        ("held", "approved"): "not sent",
        ("held", "approved", "forward_started"): "authorized, possibly sent",
        ("held", "approved", "forward_started", "completed"): "sent",
        ("held", "approved", "forward_started", "connect_failed"): "not sent (connect refused)",
    }
    bad = {k: conclude(list(k)) for k, v in cases.items() if conclude(list(k)) != v}
    return not bad, f"mismatches={bad or 'none'}"


ROWS = [
    ("AK-00", "7.2", "no kill: held, approved, forward_started, completed; reader concludes sent", ak00),
    ("AK-01", "7.1 before D", "killed before D: held only, nothing upstream, reader concludes not sent", ak01),
    ("AK-02", "7.1 D written, not synced", "killed with D written and not synced: record present or absent, nothing upstream", ak02),
    ("AK-03", "7.1 D durable before A", "killed with D durable before A: forward_started, nothing upstream, possibly sent", ak03),
    ("AK-04", "7.1 after A before O", "killed after A began: forward_started, no outcome, possibly sent", ak04),
    ("AK-05", "7.2", "reader conclusions for each sequence of a held write", ak05),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="directory with auth-proxy (matrix-upstream + audit-failpoints)")
    ap.add_argument("--work", help="work directory (default: a fresh temp dir)")
    a = ap.parse_args()
    bindir = os.path.abspath(a.bin)
    if not os.path.exists(os.path.join(bindir, "auth-proxy")):
        print(f"missing binary auth-proxy in {bindir}", file=sys.stderr)
        return 2
    work = os.path.realpath(a.work) if a.work else os.path.realpath(tempfile.mkdtemp(prefix="apm-ak-"))
    os.makedirs(work, exist_ok=True)
    c = pt.Ctx(Env(bindir, work))
    c.bindir = bindir
    results = []
    try:
        for cid, row, name, fn in ROWS:
            c.e.ureset()
            try:
                ok, detail = fn(c)
            except Exception as ex:
                ok, detail = False, f"EXCEPTION {ex!r} {traceback.format_exc(limit=3)}"
            c.e.stop_proxy()
            results.append((cid, ok))
            print(f"{'PASS' if ok else 'FAIL'} {cid} [{row}] {name}\n     {detail}", flush=True)
    finally:
        c.e.close()
    passed = sum(1 for _i, ok in results if ok)
    print(f"\nsummary: {passed} PASS of {len(EXPECTED)} rows; work dir {work}")
    ids = [i for i, _ in results]
    return 0 if passed == len(EXPECTED) and ids == EXPECTED else 1


if __name__ == "__main__":
    sys.exit(main())

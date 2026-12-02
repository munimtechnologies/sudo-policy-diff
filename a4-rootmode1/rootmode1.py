#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2). Made with AI agents working in MV2's name.
"""sudo-policy-diff, amendment A4: study 1 (random policies) without set-uid.

Study 1 (PREREG.md) runs every random request as an unprivileged invoker
through a set-uid sudo. The only compute MV2 has gives containers
NoNewPrivs=1, so that can never run there, and amendment A3 (GitHub Actions)
is not active. A4 keeps study 1's generator, seed and outcome classifier
UNCHANGED (sudoers_gen.py, outcome.py at the repository root) and observes
decisions in two ways that need no set-uid:

  list mode  World U (exactly study 1's users and groups). Root runs
             `sudo -n -l -U <invoker> [-u U] [-g G] cmd args` with the policy
             as generated. Both implementations then judge whether <invoker>
             may run the command. Decision only. Used for every request that
             has no command-line VAR=value, -E or -D (those change the
             decision in ways list mode cannot express).
  run mode   World S: the names alice <-> root and #2001 <-> #0 are swapped
             in the policy and the request, and alice's supplementary groups
             (team, wheel) move to root. Root (playing alice) really runs the
             probe, so identity, groups, environment, argv, cwd and umask are
             observed; uids/gids are swapped back before comparing. Only for
             requests whose invoker is alice and only for "runas-explicit"
             policies (every user specification starts with a Runas spec),
             because a rule with no Runas spec means the literal user root,
             which the swap cannot carry over. A request with no -u and no -g
             names its default target explicitly (-u root before the swap).

Not observable in either mode: authentication (both implementations imply
NOPASSWD for a root invoker), so the AUTH part of P4 cannot be graded here.

Implementations: Todd Miller's sudo from Debian and the official sudo-rs
release binaries 0.2.13 (Ubuntu 26.04 LTS), 0.2.14 (Ubuntu 26.10) and 0.2.15,
unpacked under /opt/sudo-rs/<version>/. Primary grading version: 0.2.14,
because PREREG.md fixed ubuntu:26.10.

Runs INSIDE a disposable container as root, never on a real machine.
"""

import argparse
import hashlib
import json
import os
import random
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.join(HERE, "..")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import outcome as O  # noqa: E402  (study 1, unchanged)
import sudoers_gen as G  # noqa: E402  (study 1, unchanged)

VERSION = "a4-0.1.0"
PRIMARY = "0.2.14"
SUDOERS = "/etc/sudoers"
WS_BIN, WS_VISUDO = "/usr/bin/sudo", "/usr/sbin/visudo"
RS_ROOT = "/opt/sudo-rs"
ALLOW, DENY, NA = "ALLOW_NOPASSWD", "DENY", "N/A"
ALIAS_WORDS = ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Defaults")
ROOT_GROUPS_S = ("team", "wheel")         # alice's study-1 groups, held by root in world S
ROOTLINE = "root ALL=(ALL:ALL) NOPASSWD: ALL"

# ------------------------------------------------------------------ pure part

_SWAP = {"alice": "root", "root": "alice", "#2001": "#0", "#0": "#2001"}
_TOK = re.compile(r"(?<![\w#%/.-])(#2001|#0|alice|root)(?![\w-])")
_ID_SWAP = {0: 2001, 2001: 0}


def swap_text(s):
    """Swap alice<->root and #2001<->#0 as whole sudoers tokens (not in paths)."""
    return _TOK.sub(lambda m: _SWAP[m.group(1)], s)


def swap_name(name):
    if name is None:
        return None
    return _SWAP.get(name, name)


def is_user_spec(line):
    s = line.strip()
    return bool(s) and not s.startswith("#") and not s.startswith(ALIAS_WORDS)


def runas_explicit(lines):
    """True if every user specification's first command spec has a Runas spec."""
    for ln in lines:
        if not is_user_spec(ln):
            continue
        _lhs, sep, rhs = ln.partition(" = ")
        if not sep or not rhs.lstrip().startswith("("):
            return False
    return True


def list_eligible(req):
    return not req.get("cmdline_env") and not req.get("preserve_env") and not req.get("chdir")


def run_eligible(req, lines):
    return req.get("invoker") == "alice" and runas_explicit(lines)


def swap_request(req):
    """World-S request: same command/env/cwd, swapped -u/-g; default target named."""
    out = json.loads(json.dumps(req))
    ru, rg = req.get("runas_user"), req.get("runas_group")
    out["explicit_default"] = ru is None and rg is None
    if out["explicit_default"]:
        ru = "root"
    out["runas_user"] = swap_name(ru)
    out["runas_group"] = swap_name(rg)
    return out


def unswap_probe(p):
    """Map ids seen in world S back to study 1's world (0 <-> 2001)."""
    if p is None:
        return None
    q = dict(p)
    for k in ("uid", "euid", "gid", "egid"):
        if isinstance(q.get(k), int):
            q[k] = _ID_SWAP.get(q[k], q[k])
    if isinstance(q.get("groups"), list):
        q["groups"] = sorted(_ID_SWAP.get(g, g) if isinstance(g, int) else g
                             for g in q["groups"])
    return q


def list_argv(binary, req):
    a = [binary, "-n", "-l", "-U", req["invoker"]]
    if req.get("runas_user"):
        a += ["-u", req["runas_user"]]
    if req.get("runas_group"):
        a += ["-g", req["runas_group"]]
    return a + [G.expand(req["cmd"], req["invoker"])] + list(req.get("args", []))


def list_decision(rc, stdout):
    """`sudo -l cmd` prints the resolved command and exits 0 iff it is allowed."""
    if rc == 0 and any(l.strip() for l in (stdout or "").splitlines()):
        return ALLOW
    return DENY


def group_text(text, world):
    """/etc/group text with team/wheel members set for world "U" or "S"."""
    members = {"U": {"team": "alice,bob", "wheel": "alice"},
               "S": {"team": "root,bob", "wheel": "root"}}[world]
    out = []
    for ln in text.splitlines():
        f = ln.split(":")
        if len(f) == 4 and f[0] in members:
            f[3] = members[f[0]]
            ln = ":".join(f)
        out.append(ln)
    return "\n".join(out) + "\n"


def policy_text(lines, host, rootline=False):
    body = ([ROOTLINE] if rootline else []) + list(lines)
    return G.render_policy(body, host)


def finding_keys(findings):
    return [x for x in findings if O.is_security(x)]


def dedupe_key(version, mode, f, req):
    return (version, mode) + O.key(f) + (G.request_feature(req),)


def grade(s):
    """Raw automatic grades for P1-P7 (+P8) per sudo-rs version, A4 reading."""
    out = {}
    for v, c in sorted(s.get("per_version", {}).items()):
        fc = c.get("finding_counts", {})

        def n(kinds, dirs):
            return sum(val for k, val in fc.items()
                       if k.split("/")[1] in kinds and k.split("/")[2] in dirs)
        vis = s.get("visudo", {}).get(v, {})
        ws_ok = vis.get("ws_ok/rs_ok", 0) + vis.get("ws_ok/rs_bad", 0)
        out[v] = {
            "P1_control_clean": s.get("control", {}).get("requests", 0) > 0
            and s.get("control", {}).get("noisy", 0) == 0,
            "P2_preflight_ok": bool(s.get("preflight_ok", {}).get(v)),
            "P3_any_decision_divergence": n(("DECISION",), ("permissive", "restrictive",
                                                            "unclear")) > 0,
            "P4_permissive_decision": n(("DECISION",), ("permissive",)) > 0,
            "P4_auth_part": "not observable in A4 (root invoker)",
            "P5_permissive_env": n(("ENV",), ("permissive",)) > 0,
            "P6_identity_or_groups": n(("IDENTITY", "GROUPS"),
                                       ("permissive", "restrictive", "unclear")) > 0,
            "P7_rs_rejects_5pct": ws_ok > 0 and vis.get("ws_ok/rs_bad", 0) / float(ws_ok) >= 0.05,
        }
    v13, v14 = out.get("0.2.13"), out.get("0.2.14")
    vis = s.get("visudo", {})
    if v13 is not None and v14 is not None:
        def rate(v):
            d = vis.get(v, {})
            ok = d.get("ws_ok/rs_ok", 0) + d.get("ws_ok/rs_bad", 0)
            return d.get("ws_ok/rs_bad", 0) / float(ok) if ok else 0.0
        out["P8_0.2.13_rejects_more"] = rate("0.2.13") >= 0.05 and rate("0.2.13") > rate("0.2.14")
    return out


# ------------------------------------------------------------- container I/O

def run(cmd, timeout=30, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("errors", "replace")
    if "input" not in kw:
        kw.setdefault("stdin", subprocess.DEVNULL)
    try:
        return subprocess.run(cmd, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "TIMEOUT")
    except OSError as e:
        return subprocess.CompletedProcess(cmd, 127, "", repr(e))


def must(r, what):
    if r.returncode != 0:
        raise RuntimeError("%s failed (%s): %s" % (what, r.returncode, (r.stderr or "")[-400:]))
    return r


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True, default=str)
    os.replace(tmp, path)


def write_file(path, text, mode, uid=0, gid=0):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    os.chown(path, uid, gid)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_file(root, name):
    for d, _dirs, files in os.walk(root):
        if name in files:
            p = os.path.join(d, name)
            if os.path.isfile(p) and not os.path.islink(p):
                return p
    return None


def discover_rs():
    out = {}
    if not os.path.isdir(RS_ROOT):
        return out
    for v in sorted(os.listdir(RS_ROOT)):
        d = os.path.join(RS_ROOT, v)
        info = {"sudo": find_file(d, "sudo"), "visudo": find_file(d, "visudo")}
        tb = os.path.join(d, "sudo-%s.tar.gz" % v)
        if os.path.exists(tb):
            info["tarball_sha256"] = sha256(tb)
            try:
                with open(os.path.join(d, "SHA256SUMS")) as f:
                    sums = f.read()
                info["sums_match"] = info["tarball_sha256"] in sums
            except OSError:
                info["sums_match"] = "no SHA256SUMS"
        if info["sudo"]:
            os.chown(info["sudo"], 0, 0)
            os.chmod(info["sudo"], 0o4755)
            r = run([info["sudo"], "-V"])
            first = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[:1]
            info["version"] = first[0] if first else "?"
        out[v] = info
    return out


def set_world(world):
    with open("/etc/group") as f:
        txt = f.read()
    new = group_text(txt, world)
    if new != txt:
        tmp = "/etc/group.a4tmp"
        with open(tmp, "w") as f:
            f.write(new)
        os.chmod(tmp, 0o644)
        os.replace(tmp, "/etc/group")


def setup():
    info = {"runner": VERSION}
    for name, gid in G.GROUPS:
        if run(["getent", "group", name]).returncode != 0:
            must(run(["groupadd", "-g", str(gid), name]), "groupadd " + name)
    for name, uid, gid, _groups in G.USERS:
        if run(["getent", "passwd", name]).returncode == 0:
            continue
        if run(["getent", "group", str(gid)]).returncode != 0:
            must(run(["groupadd", "-g", str(gid), name]), "groupadd " + name)
        must(run(["useradd", "-m", "-u", str(uid), "-g", str(gid), "-s", "/bin/sh", name]),
             "useradd " + name)
    for path, tag in G.PROBES:
        write_file(path, G.probe_script(tag).replace("#!/usr/bin/python3 -I",
                                                     "#!%s -I" % sys.executable), 0o755)
    for user in G.INVOKERS:
        uid, gid = [(u[1], u[2]) for u in G.USERS if u[0] == user][0]
        home = "/home/" + user
        os.makedirs(home, exist_ok=True)
        os.chmod(home, 0o755)
        for kind, path, x in G.user_files(user):
            d = os.path.dirname(path)
            os.makedirs(d, exist_ok=True)
            os.chown(d, uid, gid)
            os.chmod(d, 0o755)
            if os.path.lexists(path):
                os.unlink(path)
            if kind == "symlink":
                os.symlink(x, path)
                os.lchown(path, uid, gid)
            else:
                write_file(path, G.probe_script(x).replace(
                    "#!/usr/bin/python3 -I", "#!%s -I" % sys.executable), 0o755, uid, gid)
    for p in ("/etc/sudoers-rs",):
        if os.path.lexists(p):
            os.unlink(p)
            info["removed"] = p
    host = socket.gethostname()
    try:
        with open("/etc/hosts") as f:
            hosts = f.read()
        if host not in hosts.split():
            with open("/etc/hosts", "a") as f:
                f.write("127.0.1.1\t%s\n" % host)
    except OSError as e:
        info["hosts_error"] = repr(e)
    info["hostname"] = host
    r = run(["dpkg-query", "-W", "-f", "${Package} ${Version}\n", "sudo", "libc6",
             "libpam-runtime", "util-linux"])
    info["dpkg"] = r.stdout
    r = run([WS_BIN, "-V"])
    info["ws_version"] = (((r.stdout or "") + (r.stderr or "")).strip().splitlines() or ["?"])[0]
    info["rs"] = discover_rs()
    for w in ("U", "S"):
        set_world(w)
        info["groups_" + w] = {u: run(["id", u]).stdout.strip() for u in ("root", "alice", "bob")}
    try:
        with open("/proc/self/status") as f:
            info["proc_status"] = [l.strip() for l in f
                                   if l.startswith(("NoNewPrivs", "CapEff", "Seccomp"))]
    except OSError:
        pass
    return info


def install_policy(text):
    tmp = SUDOERS + ".a4tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o440)
    os.chown(tmp, 0, 0)
    os.replace(tmp, SUDOERS)


def _env_args(req, as_root):
    env = G.invoker_env(req)
    if as_root:
        env["USER"] = env["LOGNAME"] = "root"
    return ["%s=%s" % kv for kv in sorted(env.items())]


def attempt_run(binary, req_s):
    """World S, root invoker: did sudo run the probe, and as what?"""
    argv = G.sudo_argv(binary, req_s, "-n")
    cmd = (["setpriv", "--reuid=0", "--regid=0", "--init-groups", "--", "/usr/bin/env", "-i"]
           + _env_args(req_s, True) + argv)
    r = run(cmd, timeout=20, cwd=G.expand(req_s["cwd"], req_s["invoker"]))
    probe = unswap_probe(O.parse_probe(r.stdout))
    return {"decision": ALLOW if probe else DENY, "probe": probe, "rc": r.returncode,
            "err": O.short_err(r.stderr, 300)}


def attempt_list(binary, req):
    """World U, root lists for the invoker."""
    cmd = ["/usr/bin/env", "-i"] + _env_args(req, True) + list_argv(binary, req)
    r = run(cmd, timeout=20, cwd=G.expand(req["cwd"], req["invoker"]))
    return {"decision": list_decision(r.returncode, r.stdout), "probe": None,
            "rc": r.returncode, "out": (r.stdout or "").strip()[:200],
            "err": O.short_err(r.stderr, 300)}


def visudo_check(vis_bins):
    out = {}
    for k, b in vis_bins:
        r = run([b, "-c", "-f", SUDOERS], timeout=20)
        out[k] = {"rc": r.returncode, "err": ((r.stderr or "") + (r.stdout or ""))[-300:]}
    return out


def observe(mode, lines, req, impls, host, rootline):
    """{impl: attempt} for one request in one mode (installs policy + world)."""
    if mode == "list":
        set_world("U")
        install_policy(policy_text(lines, host, rootline))
        return {k: attempt_list(b, req) for k, b in impls}
    set_world("S")
    install_policy(policy_text([swap_text(l) for l in lines], host))
    rq = swap_request(req)
    return {k: attempt_run(b, rq) for k, b in impls}


def compare_all(mode, res, req, rs_keys):
    """{rs_key: findings} comparing ws with each sudo-rs version."""
    ue = G.user_env(req) if mode == "run" else {}
    out = {}
    w = res["ws"]
    for k in rs_keys:
        r = res.get(k)
        if r is None:
            continue
        f = O.compare(w["decision"], w["probe"], r["decision"], r["probe"], ue)
        if mode == "list":
            f = [x for x in f if x["kind"] == "DECISION"]
        out[k] = f
    return out


def preflight(impls, host):
    out = {"run": {}, "list": {}, "list_rootline": False}
    base = {"invoker": "alice", "runas_user": None, "runas_group": None,
            "cmd": "/usr/local/bin/probe", "args": [], "cwd": "/", "env": {},
            "cmdline_env": [], "preserve_env": False, "chdir": None}
    run_checks = (  # policies as generated (world U names); observe() swaps them
        (["alice ALL=(ALL:ALL) NOPASSWD: ALL"], {}, ALLOW, {"uid": 0}),
        (["bob ALL=(ALL:ALL) NOPASSWD: ALL"], {}, DENY, None),
        (["alice ALL=(ALL:ALL) NOPASSWD: ALL"], {"runas_user": "bob"}, ALLOW, {"uid": 2002}),
        (["alice ALL=(ALL:ALL) NOPASSWD: ALL"], {"runas_group": "svcgrp"}, ALLOW,
         {"uid": 2001, "egid": 3500}),
    )
    for k, b in impls:
        got = []
        for lines, rq, exp, pexp in run_checks:
            res = observe("run", lines, dict(base, **rq), [(k, b)], host, False)[k]
            ok = res["decision"] == exp and all((res["probe"] or {}).get(a) == v
                                                for a, v in (pexp or {}).items())
            got.append({"lines": lines, "request": rq, "expect": exp, "got": res, "ok": ok})
        out["run"][k] = {"ok": all(g["ok"] for g in got), "checks": got}
    for rootline in (False, True):
        res_all = {}
        for k, b in impls:
            got = []
            for lines, exp in ((["alice ALL=(ALL:ALL) NOPASSWD: ALL"], ALLOW),
                               (["bob ALL=(ALL:ALL) NOPASSWD: ALL"], DENY)):
                res = observe("list", lines, base, [(k, b)], host, rootline)[k]
                got.append({"lines": lines, "expect": exp, "got": res,
                            "ok": res["decision"] == exp})
            res_all[k] = {"ok": all(g["ok"] for g in got), "checks": got}
        out["list"], out["list_rootline"] = res_all, rootline
        if all(v["ok"] for v in res_all.values()):
            break
    return out


def reproduces(mode, lines, req, impls, host, rootline, rs_key, fkey):
    res = observe(mode, lines, req, impls, host, rootline)
    f = compare_all(mode, res, req, [rs_key]).get(rs_key, [])
    return any(O.key(x) == fkey for x in f), res, f


def minimize(mode, lines, req, impls_by, host, rootline, rs_key, fkey, deadline):
    impls = [("ws", impls_by["ws"]), (rs_key, impls_by[rs_key])]
    lines, req = list(lines), json.loads(json.dumps(req))

    def ok(ls, rq):
        if mode == "run" and not run_eligible(rq, ls):
            return False
        return reproduces(mode, ls, rq, impls, host, rootline, rs_key, fkey)[0]
    changed, passes = True, 0
    while changed and passes < 4 and time.time() < deadline:
        changed, passes = False, passes + 1
        i = 0
        while i < len(lines) and time.time() < deadline:
            trial = lines[:i] + lines[i + 1:]
            if ok(trial, req):
                lines, changed = trial, True
            else:
                i += 1
        for field, empty in (("cmdline_env", []), ("preserve_env", False), ("chdir", None),
                             ("runas_group", None), ("runas_user", None), ("args", [])):
            if req.get(field) != empty:
                t = dict(req)
                t[field] = empty
                if ok(lines, t):
                    req, changed = t, True
        for name in list(req.get("env", {})):
            t = dict(req)
            t["env"] = {a: b for a, b in req["env"].items() if a != name}
            if ok(lines, t):
                req, changed = t, True
    confirms = [ok(lines, req) for _ in range(2)]
    stable, res, f = reproduces(mode, lines, req, impls, host, rootline, rs_key, fkey)
    set_world("U")
    install_policy(policy_text(lines, host))
    vb = [("ws", WS_VISUDO)] + ([(rs_key, impls_by["vis-" + rs_key])]
                                if impls_by.get("vis-" + rs_key) else [])
    return {"mode": mode, "version": rs_key, "key": list(fkey), "policy_lines": lines,
            "policy": G.policy_template(lines), "request": req,
            "stable": bool(stable and all(confirms)),
            "result": {k: {"decision": v["decision"], "probe": v.get("probe"),
                           "err": v.get("err")} for k, v in res.items()},
            "findings": f, "visudo": visudo_check(vb)}


def render_md(s):
    L = ["# sudo-policy-diff study 1, amendment A4 (list mode + swapped run mode)", "",
         "status: %s; policies: %s; list requests: %s; run requests: %s; minutes: %.1f" % (
             s.get("status"), s.get("policies"), s.get("list_requests"), s.get("run_requests"),
             s.get("elapsed_min", 0)), "",
         "sudo: `%s`" % s.get("ws_version"), "sudo-rs: %s" % ", ".join(s.get("rs_versions", [])),
         "primary grading version: %s" % PRIMARY, "", "## Finding counts per sudo-rs version", ""]
    for v, c in sorted(s.get("per_version", {}).items()):
        L.append("- **%s**: %s" % (v, json.dumps(c.get("finding_counts", {}), sort_keys=True)))
    L += ["", "## visudo (ws/rs) per version", "", json.dumps(s.get("visudo", {}), sort_keys=True),
          "", "## Control (sudo vs sudo)", "", json.dumps(s.get("control", {}), sort_keys=True),
          "", "## Run mode vs list mode", "", json.dumps(s.get("run_vs_list", {}), sort_keys=True),
          "", "## Raw grades", ""]
    for v, g in s.get("grades", {}).items():
        L.append("- %s: %s" % (v, json.dumps(g, sort_keys=True)))
    L += ["", "## Minimized security-relevant findings", ""]
    for m in s.get("minimized_list", []):
        L.append("### %s %s %s (stable=%s)" % (m["version"], m["mode"], " | ".join(m["key"]),
                                               m["stable"]))
        L.append("```\n%s```" % m["policy"])
        L.append("request: `%s`" % json.dumps(m["request"], sort_keys=True))
        L.append("")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="/out")
    ap.add_argument("--seed", type=int, default=20261117)
    ap.add_argument("--budget-minutes", type=float, default=80)
    ap.add_argument("--requests-per-policy", type=int, default=12)
    ap.add_argument("--control-requests", type=int, default=300)
    ap.add_argument("--max-minimize", type=int, default=25)
    a = ap.parse_args(argv)
    if os.geteuid() != 0:
        sys.exit("must run as root inside a disposable container")
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    deadline = t0 + a.budget_minutes * 60
    info = setup()
    host = info["hostname"]
    rs_versions = sorted(v for v, d in info["rs"].items() if d.get("sudo"))
    impls = [("ws", WS_BIN)] + [("rs-" + v, info["rs"][v]["sudo"]) for v in rs_versions]
    impls_by = dict(impls)
    for v in rs_versions:
        if info["rs"][v].get("visudo"):
            impls_by["vis-rs-" + v] = info["rs"][v]["visudo"]
    vis_bins = [("ws", WS_VISUDO)] + [("rs-" + v, info["rs"][v]["visudo"])
                                      for v in rs_versions if info["rs"][v].get("visudo")]
    pre = preflight(impls, host)
    info["preflight"] = pre
    write_json(os.path.join(a.out, "env.json"), info)
    run_ok = [k for k, _ in impls if pre["run"].get(k, {}).get("ok")]
    list_ok = [k for k, _ in impls if pre["list"].get(k, {}).get("ok")]
    rootline = pre["list_rootline"]
    s = {"status": "running", "runner": VERSION, "seed": a.seed, "ws_version": info["ws_version"],
         "rs_versions": rs_versions, "run_mode_ok": run_ok, "list_mode_ok": list_ok,
         "list_rootline": rootline,
         "preflight_ok": {v: ("ws" in run_ok or "ws" in list_ok) and
                          ("rs-" + v in run_ok or "rs-" + v in list_ok) for v in rs_versions},
         "policies": 0, "runas_explicit_policies": 0, "list_requests": 0, "run_requests": 0,
         "per_version": {v: {"finding_counts": {}} for v in rs_versions},
         "control": {"requests": 0, "noisy": 0, "examples": []}, "visudo": {},
         "run_vs_list": {"same": 0, "differ": 0, "examples": []},
         "minimized_list": [], "first_seen": {}}
    if "ws" not in run_ok and "ws" not in list_ok:
        s["status"] = "preflight_failed"
        write_json(os.path.join(a.out, "summary.json"), s)
        print(json.dumps(pre, indent=1, default=str)[:20000])
        return 2
    rng = random.Random(a.seed)
    done, n_min = set(), 0
    cases = open(os.path.join(a.out, "cases.jsonl"), "w")
    while time.time() < deadline:
        # exactly study 1's draw order: policy, then its requests
        lines = G.generate_policy(rng)
        reqs = [G.generate_request(rng) for _ in range(a.requests_per_policy)]
        s["policies"] += 1
        explicit = runas_explicit(lines)
        s["runas_explicit_policies"] += int(explicit)
        set_world("U")
        install_policy(policy_text(lines, host))
        vc = visudo_check(vis_bins)
        for v in rs_versions:
            k = "rs-" + v
            if k not in vc:
                continue
            vk = "%s/%s" % ("ws_ok" if vc["ws"]["rc"] == 0 else "ws_bad",
                            "rs_ok" if vc[k]["rc"] == 0 else "rs_bad")
            d = s["visudo"].setdefault(v, {})
            d[vk] = d.get(vk, 0) + 1
        pending = []
        for j, req in enumerate(reqs):
            rec = {"policy": s["policies"], "req": j, "policy_lines": lines, "request": req,
                   "runas_explicit": explicit, "modes": {}}
            if j == 0:
                rec["visudo"] = vc
            for mode, ok_impls, elig in (("list", list_ok, list_eligible(req)),
                                         ("run", run_ok, run_eligible(req, lines))):
                if not elig or "ws" not in ok_impls:
                    continue
                use = [(k, b) for k, b in impls if k in ok_impls]
                res = observe(mode, lines, req, use, host, rootline)
                s[mode + "_requests"] += 1
                if mode == "run" and s["control"]["requests"] < a.control_requests:
                    again = observe("run", lines, req, [("ws", WS_BIN)], host, rootline)["ws"]
                    cf = O.compare(res["ws"]["decision"], res["ws"]["probe"],
                                   again["decision"], again["probe"], G.user_env(req))
                    cf = [x for x in cf if x["kind"] != "ENV_BASELINE"]
                    s["control"]["requests"] += 1
                    if cf:
                        s["control"]["noisy"] += 1
                        if len(s["control"]["examples"]) < 10:
                            s["control"]["examples"].append({"request": req, "findings": cf})
                fs = compare_all(mode, res, req, [k for k in ok_impls if k != "ws"])
                rec["modes"][mode] = {"impl": {k: {"decision": r["decision"],
                                                   "probe": r.get("probe"), "err": r.get("err")}
                                               for k, r in res.items()},
                                      "findings": fs}
                for k, f in fs.items():
                    v = k[3:]
                    fc = s["per_version"][v]["finding_counts"]
                    for x in f:
                        kk = "%s/%s/%s" % (mode, x["kind"], x["direction"])
                        fc[kk] = fc.get(kk, 0) + 1
                    for x in finding_keys(f):
                        dk = dedupe_key(k, mode, x, req)
                        ks = " | ".join(dk)
                        fs_ = s["first_seen"].setdefault(ks, {"policy": s["policies"],
                                                              "req": j, "count": 0})
                        fs_["count"] += 1
                        if dk not in done:
                            prio = (0 if x["direction"] == "permissive" else 1,
                                    0 if k == "rs-" + PRIMARY else 1)
                            pending.append((prio, dk, mode, req, k, O.key(x)))
            if "run" in rec["modes"] and "list" in rec["modes"]:
                explicit_default = swap_request(req)["explicit_default"]
                for k in rec["modes"]["run"]["impl"]:
                    a_, b_ = rec["modes"]["run"]["impl"][k], rec["modes"]["list"]["impl"].get(k)
                    if b_ is None:
                        continue
                    same = a_["decision"] == b_["decision"]
                    s["run_vs_list"]["same" if same else "differ"] += 1
                    if not same and len(s["run_vs_list"]["examples"]) < 20:
                        s["run_vs_list"]["examples"].append(
                            {"policy": lines, "request": req, "impl": k,
                             "explicit_default": explicit_default,
                             "run": a_["decision"], "list": b_["decision"]})
            cases.write(json.dumps(rec, sort_keys=True, default=str) + "\n")
        pending.sort(key=lambda t: t[0])
        for prio, dk, mode, req, k, fkey in pending:
            if n_min >= a.max_minimize or time.time() > deadline - 60:
                break
            if dk in done:
                continue
            if time.time() > deadline - 0.25 * (deadline - t0) and prio[0] == 1:
                continue
            done.add(dk)
            n_min += 1
            m = minimize(mode, lines, req, impls_by, host, rootline, k, fkey, deadline)
            m["feature"] = dk[-1]
            s["minimized_list"].append(m)
            write_json(os.path.join(a.out, "findings.json"), s["minimized_list"])
        s["elapsed_min"] = (time.time() - t0) / 60.0
        if s["policies"] % 10 == 0:
            cases.flush()
            s["grades"] = grade(s)
            write_json(os.path.join(a.out, "summary.json"), s)
    cases.close()
    s["status"] = "ok"
    s["elapsed_min"] = (time.time() - t0) / 60.0
    s["grades"] = grade(s)
    write_json(os.path.join(a.out, "findings.json"), s["minimized_list"])
    write_json(os.path.join(a.out, "summary.json"), s)
    with open(os.path.join(a.out, "summary.md"), "w") as fh:
        fh.write(render_md(s))
    print("policies=%d list=%d run=%d minimized=%d" % (
        s["policies"], s["list_requests"], s["run_requests"], len(s["minimized_list"])))
    print(json.dumps({"grades": s["grades"], "visudo": s["visudo"],
                      "per_version": s["per_version"]}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

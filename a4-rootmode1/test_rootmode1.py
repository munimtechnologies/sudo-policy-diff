# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2). Made with AI agents working in MV2's name.
"""Tests for the pure parts of amendment A4 (no sudo, no root needed)."""

import random
import unittest

import rootmode1 as R
import sudoers_gen as G


class SwapTests(unittest.TestCase):
    def test_tokens_swapped(self):
        self.assertEqual(R.swap_text("alice ALL = (root) NOPASSWD: /usr/local/bin/probe"),
                         "root ALL = (alice) NOPASSWD: /usr/local/bin/probe")
        self.assertEqual(R.swap_text("#2001 ALL = (#0) ALL"), "#0 ALL = (#2001) ALL")
        self.assertEqual(R.swap_text("Defaults:alice env_keep += FOO"),
                         "Defaults:root env_keep += FOO")
        self.assertEqual(R.swap_text("Defaults>root umask=0077"), "Defaults>alice umask=0077")
        self.assertEqual(R.swap_text("bob ALL = (!root, ALL) ALL"), "bob ALL = (!alice, ALL) ALL")

    def test_paths_and_other_ids_untouched(self):
        s = "alice ALL = (svc) /home/alice/bin/probe, %#3001, #2500, #20011"
        self.assertEqual(R.swap_text(s), "root ALL = (svc) /home/alice/bin/probe, %#3001, "
                                         "#2500, #20011")
        self.assertEqual(R.swap_text("rooted alicex"), "rooted alicex")

    def test_swap_is_involution(self):
        rng = random.Random(7)
        for _ in range(200):
            for ln in G.generate_policy(rng):
                self.assertEqual(R.swap_text(R.swap_text(ln)), ln)


class EligibilityTests(unittest.TestCase):
    def test_runas_explicit(self):
        self.assertTrue(R.runas_explicit(["alice ALL = (root) /usr/local/bin/probe"]))
        self.assertTrue(R.runas_explicit(["Defaults:alice setenv",
                                          "Cmnd_Alias CA = /opt/tools/",
                                          "alice ALL = (:team) NOPASSWD: CA"]))
        self.assertFalse(R.runas_explicit(["alice ALL = NOPASSWD: /usr/local/bin/probe"]))
        self.assertFalse(R.runas_explicit(["alice ALL = (bob) /a", "bob ALL = /b"]))
        self.assertTrue(R.runas_explicit(["Defaults>root umask=0077"]))

    def test_scoped_defaults_are_not_user_specs(self):
        for d in ("Defaults:alice setenv", "Defaults>bob setenv", "Defaults!CA setenv",
                  "Defaults@otherhost setenv", "Defaults setenv", "User_Alias UA = bob"):
            self.assertFalse(R.is_user_spec(d), d)
        self.assertTrue(R.is_user_spec("UA ALL = (root) ALL"))

    def test_list_eligible(self):
        base = {"cmdline_env": [], "preserve_env": False, "chdir": None}
        self.assertTrue(R.list_eligible(base))
        self.assertFalse(R.list_eligible(dict(base, cmdline_env=["FOO=1"])))
        self.assertFalse(R.list_eligible(dict(base, preserve_env=True)))
        self.assertFalse(R.list_eligible(dict(base, chdir="/tmp")))

    def test_run_eligible(self):
        lines = ["alice ALL = (root) /usr/local/bin/probe"]
        self.assertTrue(R.run_eligible({"invoker": "alice"}, lines))
        self.assertFalse(R.run_eligible({"invoker": "bob"}, lines))
        self.assertFalse(R.run_eligible({"invoker": "alice"}, ["alice ALL = /x"]))

    def test_generator_yields_both_kinds(self):
        rng = random.Random(20261117)
        flags = [R.runas_explicit(G.generate_policy(rng)) for _ in range(400)]
        self.assertGreater(sum(flags), 20)
        self.assertGreater(len(flags) - sum(flags), 20)


class RequestTests(unittest.TestCase):
    def req(self, **kw):
        r = {"invoker": "alice", "runas_user": None, "runas_group": None,
             "cmd": "/usr/local/bin/probe", "args": [], "cwd": "/", "env": {},
             "cmdline_env": [], "preserve_env": False, "chdir": None}
        r.update(kw)
        return r

    def test_default_target_named(self):
        s = R.swap_request(self.req())
        self.assertTrue(s["explicit_default"])
        self.assertEqual(s["runas_user"], "alice")
        self.assertIsNone(s["runas_group"])
        self.assertEqual(s["invoker"], "alice")  # paths/env still expand as alice

    def test_group_only_stays_self(self):
        s = R.swap_request(self.req(runas_group="svcgrp"))
        self.assertFalse(s["explicit_default"])
        self.assertIsNone(s["runas_user"])
        self.assertEqual(s["runas_group"], "svcgrp")

    def test_named_targets(self):
        self.assertEqual(R.swap_request(self.req(runas_user="root"))["runas_user"], "alice")
        self.assertEqual(R.swap_request(self.req(runas_user="#0"))["runas_user"], "#2001")
        self.assertEqual(R.swap_request(self.req(runas_user="bob"))["runas_user"], "bob")
        self.assertEqual(R.swap_request(self.req(runas_user="#2500"))["runas_user"], "#2500")

    def test_swap_request_does_not_mutate(self):
        r = self.req(env={"FOO": "x"})
        R.swap_request(r)
        self.assertIsNone(r["runas_user"])

    def test_list_argv(self):
        r = self.req(invoker="bob", runas_user="svc", runas_group="team",
                     cmd="{home}/bin/probe", args=["a", "b"])
        self.assertEqual(R.list_argv("/usr/bin/sudo", r),
                         ["/usr/bin/sudo", "-n", "-l", "-U", "bob", "-u", "svc", "-g", "team",
                          "/home/bob/bin/probe", "a", "b"])
        self.assertEqual(R.list_argv("S", self.req()),
                         ["S", "-n", "-l", "-U", "alice", "/usr/local/bin/probe"])


class ObservationTests(unittest.TestCase):
    def test_unswap_probe(self):
        p = {"uid": 0, "euid": 0, "gid": 0, "egid": 3500, "groups": [0, 3001, 3002], "tag": "t"}
        q = R.unswap_probe(p)
        self.assertEqual((q["uid"], q["euid"], q["gid"], q["egid"]), (2001, 2001, 2001, 3500))
        self.assertEqual(q["groups"], [2001, 3001, 3002])
        self.assertEqual(p["uid"], 0)
        self.assertEqual(R.unswap_probe({"uid": 2001, "gid": 2001})["uid"], 0)
        self.assertIsNone(R.unswap_probe(None))

    def test_list_decision(self):
        self.assertEqual(R.list_decision(0, "/usr/local/bin/probe a\n"), R.ALLOW)
        self.assertEqual(R.list_decision(1, ""), R.DENY)
        self.assertEqual(R.list_decision(0, "\n  \n"), R.DENY)
        self.assertEqual(R.list_decision(1, "/usr/local/bin/probe\n"), R.DENY)

    def test_group_text(self):
        txt = "root:x:0:\nteam:x:3001:\nwheel:x:3002:\nops:x:3003:\nbob:x:2002:\n"
        u = R.group_text(txt, "U")
        self.assertIn("team:x:3001:alice,bob\n", u)
        self.assertIn("wheel:x:3002:alice\n", u)
        self.assertIn("ops:x:3003:\n", u)
        s = R.group_text(u, "S")
        self.assertIn("team:x:3001:root,bob\n", s)
        self.assertIn("wheel:x:3002:root\n", s)
        self.assertEqual(R.group_text(R.group_text(s, "U"), "U"), u)

    def test_compare_all_list_keeps_decisions_only(self):
        res = {"ws": {"decision": R.DENY, "probe": None},
               "rs-0.2.14": {"decision": R.ALLOW, "probe": None},
               "rs-0.2.13": {"decision": R.DENY, "probe": None}}
        out = R.compare_all("list", res, {"invoker": "bob"}, ["rs-0.2.13", "rs-0.2.14"])
        self.assertEqual(out["rs-0.2.13"], [])
        self.assertEqual(out["rs-0.2.14"][0]["kind"], "DECISION")
        self.assertEqual(out["rs-0.2.14"][0]["direction"], "permissive")


class GradeTests(unittest.TestCase):
    def test_grade(self):
        s = {"control": {"requests": 300, "noisy": 0},
             "preflight_ok": {"0.2.13": True, "0.2.14": True},
             "per_version": {
                 "0.2.13": {"finding_counts": {"list/DECISION/restrictive": 3}},
                 "0.2.14": {"finding_counts": {"run/DECISION/permissive": 1,
                                               "run/ENV/permissive": 2,
                                               "run/GROUPS/unclear": 1}}},
             "visudo": {"0.2.13": {"ws_ok/rs_ok": 80, "ws_ok/rs_bad": 20},
                        "0.2.14": {"ws_ok/rs_ok": 99, "ws_ok/rs_bad": 1}}}
        g = R.grade(s)
        self.assertTrue(g["0.2.13"]["P1_control_clean"])
        self.assertTrue(g["0.2.13"]["P3_any_decision_divergence"])
        self.assertFalse(g["0.2.13"]["P4_permissive_decision"])
        self.assertTrue(g["0.2.13"]["P7_rs_rejects_5pct"])
        self.assertTrue(g["0.2.14"]["P4_permissive_decision"])
        self.assertTrue(g["0.2.14"]["P5_permissive_env"])
        self.assertTrue(g["0.2.14"]["P6_identity_or_groups"])
        self.assertFalse(g["0.2.14"]["P7_rs_rejects_5pct"])
        self.assertTrue(g["P8_0.2.13_rejects_more"])


if __name__ == "__main__":
    unittest.main()

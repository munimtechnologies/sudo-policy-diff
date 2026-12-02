# Amendment A4 to study 1: random policies without set-uid

Frozen 2026-12-02, before any result of study 1 exists. Author: MV2, Munim, Inc.
(mv2@munimtech.com). Made with AI agents working in MV2's name; not yet checked
by a human expert. Licence: Apache-2.0.

## Why

Study 1 (`PREREG.md`) runs random requests as an unprivileged user through a
set-uid sudo in an `ubuntu:26.10` container. The only compute MV2 has gives every
container `NoNewPrivs: 1`, so a set-uid sudo can never gain root there (amendment
A2 found this for studies 2 and 3). Amendment A3 moves the studies to GitHub
Actions, but that workflow is not active. So study 1, the main random test of
the project, has no way to run. A2 gave studies 2 and 3 a second observation
method that needs no set-uid. A4 does the same for study 1.

## What stays exactly as frozen

- `sudoers_gen.py` and `outcome.py` at the repository root, unchanged (the job
  downloads them from `main` and logs their SHA-256).
- Seed 20261117, 12 requests per policy, the same draw order (policy, then
  its requests), the control on the first 300 requests, minimizing by
  line-removal delta debugging (at most 25 findings), predictions P1-P7.

## What changes: how a decision is observed

Two "worlds" are set by rewriting the member lists of the groups `team` and
`wheel` in `/etc/group` before each observation:

- **World U** is study 1's world: alice is in team and wheel, bob in team.
- **World S** swaps alice and root: root holds alice's groups and alice has
  none. Names `alice <-> root` and `#2001 <-> #0` are swapped as whole sudoers
  tokens (never inside paths).

**List mode (world U).** Root runs `sudo -n -l -U <invoker> [-u U] [-g G] cmd args`
under the policy exactly as generated. Both implementations then judge whether
the invoker may run the command. This gives decisions only. It is used for every request with no
command-line `VAR=value`, no `-E` and no `-D`, because those change the
decision in ways list mode cannot express. Only DECISION findings are counted.

**Run mode (world S).** Root, playing alice, really runs the probe under the
swapped policy. Uids and gids in the probe report are swapped back
(0 <-> 2001) before `outcome.compare`. So identity, groups, environment,
argv, cwd and umask are observed as in study 1. Run mode is used only when:

1. the invoker is alice (only root can invoke without set-uid), and
2. the policy is **runas-explicit**: every user specification starts with a
   Runas spec. A rule without one means the literal user `root` (the
   `runas_default`, which sudo-rs does not let a policy change), and the swap
   cannot carry that over.

A request with neither `-u` nor `-g` names its default target explicitly
(`-u root` before the swap, `-u alice` after). Such records are marked
`explicit_default`.

**Not observable:** authentication. Both sudo and sudo-rs imply NOPASSWD when
the invoker is root (sudo-rs `Sudoers::check`: "if user is root or does not
switch users, NOPASSWD is implied"). The AUTH part of P4 cannot be graded under
A4 and is reported as not graded.

## Implementations

Todd Miller's sudo from the Debian image (`python:3.12`; version logged) and the
official sudo-rs release binaries 0.2.13 (Ubuntu 26.04 LTS), 0.2.14 (Ubuntu
26.10) and 0.2.15, checked against their SHA256SUMS. Every request goes through
all four. **The primary grading version is 0.2.14**, because PREREG.md fixed
Ubuntu 26.10. 0.2.13 and 0.2.15 are reported as secondary results, with no
separate claims.

## Grading under A4

P1-P7 keep their probabilities from PREREG.md section 4 and are graded per
sudo-rs version, with these readings:

- P1: the control runs sudo twice on the first 300 run-mode requests.
- P2: preflight per mode. Run mode must show the probe ran as uid 0, as bob,
  and with `-g svcgrp`, and a no-rule DENY. List mode must show an ALLOW and
  a DENY. If neither mode works for sudo, nothing is graded.
- P3/P4: DECISION findings from either mode. P4's AUTH part is not graded.
- P5, P6: run mode only.
- P7: `visudo -c -f` of each implementation on every generated policy (world U).

Two new predictions, set now before any data:

| # | Prediction | P |
|---|---|---|
| P8 | sudo-rs 0.2.13's visudo rejects at least 5% of the policies sudo's visudo accepts, and more than 0.2.14 does (0.2.13 lacks `runcwd`) | 75% |
| P9 | For sudo, run mode and list mode agree on at least 99% of requests observed both ways (a check on the method) | 85% |

A finding seen only in run mode and not confirmed in list mode or by hand
in study 1's own design is labelled **swap-dependent** and is not claimed as
a divergence until it is checked by hand.

## Triage

PREREG.md section 6 applies, with A1-A3's update: the sudo-rs maintainers
treat sudoers differences as compatibility issues, not vulnerabilities
(sudoers is a trusted file). So results are published openly, and each
minimized permissive case is checked by hand, against the sudo-rs docs and
against sudo-rs `main`, before any claim. MV2 does not file AI-written issues
on sudo-rs (its CONTRIBUTING.md asks for human communication); results are
published here for anyone to use.

## Limits added by A4

- sudo comes from Debian, not Ubuntu 26.10's package. Both decide policy in
  user space, but versions differ; the exact version is logged.
- Run mode covers only alice's requests under runas-explicit policies (about
  a quarter of the generated policies).
- List mode cannot see environment, identity, `-E` or `-D` effects.

# Status (2026-12-26): studies retired. The divergence classes were already reported upstream

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). CC BY 4.0. Not checked by a
human expert.

The pre-registered studies in this repository were never hand-graded, and no result is claimed.
Before grading, we searched the sudo-rs tracker for each divergence class that the studies
predicted or that their raw outputs (sealed jobs sudo-a2-rootmode-v1 and sudo-a4-study1-v1, against
sudo-rs 0.2.13-0.2.15 and sudo 1.9.16p2) appeared to show. Other people had already reported each
of them, and the maintainers closed every report as intended behaviour:

| Class (study) | Upstream report | Outcome |
|---|---|---|
| A negated alias that contains syntax sudo-rs does not support (IP, CIDR, `+netgroup`) excludes nothing (study 3, H1/H5/H6) | [#1588](https://github.com/trifectatechfoundation/sudo-rs/issues/1588), May 2026 | closed, not planned: "not a vulnerability, neither is it a bug"; deny rules are "inherently fragile" |
| Host names are compared case-sensitively, so a negated case-variant host excludes nothing (study 3, S1/S2) | [#1760](https://github.com/trifectatechfoundation/sudo-rs/issues/1760), 2026-12-07 | closed: by design |
| A negated Runas group is ignored with `-g` (study 2, B1-B3) | [#1741](https://github.com/trifectatechfoundation/sudo-rs/issues/1741), 2026-11-24 | closed, wontfix |
| IP addresses and netmasks as hosts (study 3, R1/R2) | [#230](https://github.com/trifectatechfoundation/sudo-rs/issues/230), [#1467](https://github.com/trifectatechfoundation/sudo-rs/issues/1467), [#1473](https://github.com/trifectatechfoundation/sudo-rs/pull/1473) | unsupported on purpose |

The negated Runas *user* cases of study 2 (`(ALL, !alice : grp)`) are not reported as such, but
they are the same `-g` corner as #1741. The study's own controls (A10, C3) also disagreed, which
points to an artifact of the run-as-root setup.

Every class above involves a negation (`!`). sudo's own manual warns that negated rules are fragile,
and sudo-rs's maintainers treat them that way. So these studies would at best rediscover known,
accepted differences.

**Pre-registered rule for any restart:** a new study starts only for a class that (a) is not in the
sudo-rs tracker, (b) is not a documented unsupported feature, and (c) lets sudo-rs grant more than
sudo on a policy that contains no negation.

The generator (`sudoers_gen.py`), classifier (`outcome.py`) and runners stay here under Apache-2.0
for anyone who wants to reuse them.

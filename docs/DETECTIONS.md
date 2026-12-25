# Detection engineering (P3)

Rules: `wazuh/rules/9125-sentinelops-correlation_rules.xml` (correlation), `9120-sentinelops-cti_rules.xml` (CTI, separate).
Decoder: `wazuh/decoders/9101-sentinelops-usermod_decoders.xml`. Tests: `wazuh/tests/correlation-cases.json` (logtest replay), `infra/validate/p3-e2e-activity.sh` + `validate-p3.py` (end-to-end). Run all: `Deploy-Lab.ps1 -Step ValidateP3`.

## Correlation rules and MITRE ATT&CK coverage

| Rule | Detection | Correlation key | Threshold / window | Level | MITRE ATT&CK |
|------|-----------|-----------------|--------------------|-------|--------------|
| 100100 (R1) | SSH password failures then successful SSH login | `srcip` | 5 × 5760 then 5715, 300 s (ignore 60 s) | 12 | T1110.001 Password Guessing, T1078 Valid Accounts |
| 100101 (R2) | New local account authenticates (ssh, su, login) | account (`dstuser`, `same_user`) | 5902 then any `authentication_success`, 600 s | 10 | T1136.001 Create Local Account, T1078.003 Local Accounts |
| 100102 (R3) | Account added to privileged group runs sudo | account (`srcuser`, see decoder) | 2947 (sudo/admin/wheel/adm/root) then 5402/5403, 900 s (ignore 300 s) | 11 | T1098 Account Manipulation, T1548.003 Sudo and Sudo Caching |
| 100103 (R4) | Repeated sudo password failures then success | `srcuser` | 3 × 5401 then 5402/5403, 300 s (ignore 60 s) | 12 | T1110.001, T1548.003 |
| 100104 (R5) | Burst of modifications of monitored files | agent (`same_location`) | 10 × 550 in 60 s (ignore 300 s) | 10 | T1486 Data Encrypted for Impact, T1565.001 Stored Data Manipulation |
| 100106 (R5b) | Burst of new files in monitored paths | agent | 10 × 554 in 60 s (ignore 300 s) | 10 | T1486 (P4.5: T1105 removed, mass file creation does not support it) |
| 100107 / 100108 (R1b, P4) | SSH login after ≥ 5 SSH events from a source on the lab / external IoC list | `srcip` | 5 × 100210 (or 100200) then "Accepted", 300 s (ignore 60 s) | 13 | T1110.001, T1078 |

R5 is split in two rules because only `if_matched_sid` (single ID) works for these chains (below).

CTI match rules (100200-100213) and containment records (100230-100234) carry no MITRE technique since P4.5. An indicator match is context, not observed behaviour, and the containment action is defensive ([TECHNICAL_AUDIT.md](TECHNICAL_AUDIT.md) A2).

## Engineering notes (verified on Wazuh 4.14.12 with `wazuh-logtest`)

- `frequency="N"` fires when N−1 earlier `if_matched_sid` events exist in the window, so the current event is the N-th. R1 uses 6 (5 failures + success), R4 uses 4.
- `if_matched_group` and `same_field` on static fields (`dstuser`) never matched and are not used. `same_dstuser` is not a valid option; `same_user` compares `dstuser`.
- Stock decoders put the new group member in `dstuser` but the sudo invoker in `srcuser`. A sibling decoder can't be attached to sudo, because the stock ruleset defines two top-level `sudo` decoders. The SentinelOps sibling of `usermod-fields` therefore also writes the member to `srcuser`, only for privileged groups. The gpasswd path (stock 2961) is not correlated. That's a documented gap.
- Child-rule precedence does not follow file order. When R3 (level 12 at the time) and R4 (level 10) both matched, R3 won, and an R3 still inside its `ignore` window also hid R4. R4 is now level 12 and R3 level 11, covered by test `R4-precedence-after-R3-context`. If the brute-forced account was just created, R2 can take precedence over R1. Both are true positives.
- Adaptations from the candidate list: R1 counts only failures on valid accounts (5760). Invalid-user attempts (5710) are a separate stock rule and can't be combined without `if_matched_group`. R5 is split into modification and creation bursts.
- No native rule is duplicated. Stock 40112 needs a prior brute-force alert (≥ 8 failures in 120 s). Stock 5404 has no success condition. 5902 and 2947 are single events.

- **P4 findings (exercise INC-2026-0001):**
  - When the attacking source is on an IoC list, the CTI rules (100200/100210) claim every SSH failure, so R1 never counts. R1b (100107/100108) closes that gap.
  - R1b must be defined last in the file. Defined before R2, it lost the success event to R2. A direct child of 5715 with a list lookup lost against the CTI rule.
  - analysisd decodes and matches in parallel threads. Events shipped in the same batch, or within about 10 ms of each other, can be correlated out of order:
    - run 3: the SSH success was evaluated before the 5th failure;
    - run 4: `sudo` arrived 11 ms after `usermod`, and R3 was missed.
  - The replay therefore leaves ≥ 2–5 s between correlated steps. Human-paced attacks are not affected, but scripted bursts faster than about 10 ms can evade `if_matched_sid` correlation. This is a documented limit.
- Correlation rules are now in `9125-sentinelops-correlation_rules.xml`, loaded after the CTI rules (`9120`) that R1b depends on.

## False-positive considerations

| Rule | Likely benign cause | Mitigation |
|------|---------------------|------------|
| R1 | User mistypes the password 5 times, then succeeds | 5-failure threshold; review `srcip` (internal admin workstation vs unknown) |
| R2 | Admin creates an account and tests it with `su -` | Expected during onboarding; check ticket/owner; system accounts never authenticate |
| R3 | Legitimate promotion to sudo followed by first use | Requires change record; level 12 because it is rare on servers |
| R4 | Typos on sudo password | 3 failures in 5 min; `ignore` limits repeats |
| R5 | Package upgrades, deployments, log rotation in monitored paths | Scope limited to lab/config paths (`agent.conf`); 10 events in 60 s; `ignore` 300 s |

## Test results

The counts below come from the last ValidateP3 run in `evidence/P3/`. Test types are listed separately:

- **Unit:** CTI Python tests run offline (`cti/tests`).
- **Synthetic replay:** logtest. One session per case, sanitized lines.
- **End-to-end:** activity on WEB-LNX01, then a check of the alert indexed in OpenSearch. R1 and the CTI feed IP are replayed through journald with `logger`, because no credential attack is allowed. The other steps are genuine admin actions.

See `evidence/P3/README.md` for the result table.

## Windows coverage (P4.6)

| ID | Event | Level | MITRE | Validation |
|----|-------|-------|-------|------------|
| 100040 | Sysmon 1 process creation (also children of stock level-0 rules 92025/92028/92042/92069) | 3 | — (visibility) | live + replay of a real event |
| 100041 | Sysmon 3 network connection (also children of 92101/92108) | 3 | — (visibility) | replay of a real event |
| 100042 / 100043 / 100044 | Sysmon 12 / 13 / 14 on `HKLM\SOFTWARE\SentinelOpsLab` | 5 | — (lab key) | live 14/14 (P4.6) and 13/13 (P5); 100044 by derived replay |
| 100045 | Sysmon 13 value set under `...\CurrentVersion\Run(Once)` (child of stock 92300) | 10 | T1547.001 | labelled replay only (no live write to autostart keys) |
| stock 60122, 594-598, 750-752 | Security 4625, registry FIM keys and values | 5 | stock | live |

Cases: `wazuh/tests/windows-cases.json` (built from real exported events by `make_windows_cases.py`), replayed through analysisd by `replay_eventchannel.py` because `wazuh-logtest` cannot decode eventchannel events. Details: [WINDOWS_MONITORING.md](WINDOWS_MONITORING.md).

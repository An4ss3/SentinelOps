# Architecture

Revision P4.6: official Wazuh OVA, Linux endpoint WEB-LNX01 and Windows endpoint WIN-SRV01 (run alternately). Kali is not used.

## Overview

```mermaid
flowchart LR
    subgraph HOST["Windows 11 host · VMware Workstation 17.6.4"]
        ANALYST["Analyst browser / SSH<br/>VMnet2 adapter 10.10.10.1"]
    end

    subgraph LAB["VMnet2 host-only 10.10.10.0/24 · static IPs · no DHCP"]
        WEB["WEB-LNX01 · Ubuntu 24.04 (cloud image)<br/>10.10.10.20<br/>sshd, sudo, auditd, nginx, dnsmasq, FIM<br/>Wazuh agent 4.14.12 (group web-lnx)"]
        WIN["WIN-SRV01 · Windows Server 2022 Eval Core<br/>10.10.10.30 · run instead of WEB-LNX01<br/>Security/System eventchannels, Sysmon 15, registry + file FIM<br/>Wazuh agent 4.14.12 (group win-srv)"]
        subgraph SOC["SOC-WAZUH · Wazuh 4.14.12 OVA (Amazon Linux 2023) · 10.10.10.10"]
            MGR["Wazuh manager<br/>decoders · rules · CDB lists"]
            FB["Filebeat-OSS 7.10.2"]
            IDX["Wazuh indexer"]
            DASH["Wazuh dashboard"]
            NTP["chrony server"]
        end
    end

    NAT["VMnet8 NAT 192.168.80.0/24<br/>gateway .2 · egress only"]
    NET["Internet: packages, CTI feeds (P3)"]

    WEB -- "agent 1514/TCP, enrollment 1515/TCP" --> MGR
    WEB -- "NTP 123/UDP" --> NTP
    WIN -- "agent 1514/TCP, enrollment 1515/TCP, NTP" --> MGR
    MGR -- "alerts.json" --> FB --> IDX --> DASH
    ANALYST -- "HTTPS 443, SSH 22" --> DASH
    SOC -- "192.168.80.10" --> NAT
    WEB -. "192.168.80.20, provisioning only" .-> NAT
    WIN -. "NIC disconnected; temporary, activation only" .-> NAT
    NAT --> NET
```

## Decisions

| Topic | Choice | Reason |
|-------|--------|--------|
| SIEM | Wazuh 4.14.12 official OVA (4 vCPU, 8 GB, 50 GB) | Preconfigured manager, indexer, dashboard; SHA512 verified. Guest OS is Amazon Linux 2023 (vendor image). |
| Wazuh 5.0.0 | Not used | Released 2026-12-15 with a new engine and ruleset; too new for this project. |
| Endpoint | Ubuntu Server 24.04 LTS official cloud image OVA | Minimal, no GUI, no installer; cloud-init seed through VMware `guestinfo` sets hostname, IPs and SSH key. |
| Windows endpoint (P4.6) | Windows Server 2022 Evaluation, Server Core, unattended install from a generated floppy | Smallest official Windows footprint (2 GB RAM). Needed for registry monitoring (R04b). Managed from the host through vmrun guest operations (VMware Tools), no host WinRM change. See [WINDOWS_MONITORING.md](WINDOWS_MONITORING.md). |
| Alternation | WIN-SRV01 and WEB-LNX01 are never powered on together | Host RAM: about 1 GB stays available with SOC + one endpoint (measured P4.6). |
| Networks | VMnet2 host-only (lab), VMnet8 NAT (egress) | Both without DHCP; host adapter only on VMnet2. WEB-LNX01 egress NIC is disconnected after provisioning. |
| Time | chrony on SOC serves 10.10.10.0/24; WEB uses timesyncd → SOC | Consistent timestamps even without NAT. All hosts in UTC. |
| Credentials | Default OVA passwords rotated by script; secrets in `/etc/sentinelops` (guest) and `%USERPROFILE%\SentinelOps-lab\secrets` (host) | Never in Git or terminal output. |
| Enrollment | Password-protected `authd` | Prevents rogue agent registration. |
| Load reduction | Vulnerability detection disabled (feed removed); archives disabled; 30-day ISM retention; indexer heap 2 GB | Not required by the PDF; keeps RAM and disk bounded. |
| SOC disk | PVSCSI instead of the OVA's IDE controller | VMware runs in ULM mode on this Hyper-V/VBS host; IDE gave ~1-3 MB/s and indexer start timeouts. |
| Not used | Elastic, Graylog, MISP, OpenCTI, TheHive, Shuffle, Docker, WSL | RAM cost; Wazuh covers the requirements. |

## Addressing

| Host | VMnet2 (lab) | VMnet8 (NAT) | MAC lab / NAT |
|------|--------------|--------------|---------------|
| Windows host | 10.10.10.1 | — | — |
| SOC-WAZUH (`soc-wazuh`) | 10.10.10.10 | 192.168.80.10 | 00:50:56:10:10:10 / 00:50:56:10:80:10 |
| WEB-LNX01 (`web-lnx01`) | 10.10.10.20 | 192.168.80.20 (provisioning) | 00:50:56:10:10:20 / 00:50:56:10:80:20 |
| WIN-SRV01 (`win-srv01`) | 10.10.10.30 | disconnected (192.168.80.30 temporary, activation only) | 00:50:56:10:10:30 / 00:50:56:10:80:30 |

## Log sources

See `docs/LOGGING_POLICY.md` for the policy and raw-to-normalized field mapping. Rule ID ranges: 100010–100099 visibility (Windows: 100040–100045), 100100–100199 detection (P3), 100200–100229 CTI (P3), 100230–100239 containment (P4).

## Detection and threat intelligence (P3, implemented)

Correlation rules, MITRE mapping and test results: [DETECTIONS.md](DETECTIONS.md). CTI pipeline: [CTI.md](CTI.md).

Windows registry monitoring (PDF Axe 1, P4.6): WIN-SRV01 with Sysmon EID 12–14 and Wazuh registry FIM, see [WINDOWS_MONITORING.md](WINDOWS_MONITORING.md).

## Response (P4)

- Response (P4, implemented): dashboards [DASHBOARDS.md](DASHBOARDS.md); playbooks [playbooks/](playbooks/); reversible containment [CONTAINMENT.md](CONTAINMENT.md) (custom active response `sentinelops-contain`, lab indicators only, 120 s); exercise [EXERCISE.md](EXERCISE.md).

## Resources

| VM | vCPU | RAM | Disk (thin, max) |
|----|------|-----|------------------|
| SOC-WAZUH | 4 | 8 GB | 50 GB |
| WEB-LNX01 | 2 | 1.5 GB | 25 GB |
| WIN-SRV01 | 2 | 2 GB | 40 GB (6.6 GB used) |

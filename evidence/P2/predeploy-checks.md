# P2 pre-deployment evidence (2026-12-22, Windows host)

## Resources at check time
- C: free 59 GB before downloads, 51.9 GB after import (OVAs 6.1 GB still present, VMs 21.1 GB).
- RAM available 979-2400 MB, commit 85 % (desktop applications). Insufficient to start SOC-WAZUH (8 GB).
- Not elevated (IsInRole Administrator = False).

## VMware network state (unchanged)
- `VMware NAT Service` Disabled/Stopped, `VMnetDHCP` Disabled/Stopped, `VMnetAdapter` Stopped.
- vmnetlib registry: vmnet1 UseAdapter=0, UseDHCP=0; vmnet8 UseAdapter=0, UseDHCP=0, UseNAT=0. No VMware host adapters.
- Minimum change prepared: `infra/host/Enable-LabNetwork.ps1` (VMnet2 host-only + host adapter 10.10.10.1, VMnet8 NAT without DHCP/host adapter, NAT service Manual). Not applied.

## Media integrity
| File | Size | Expected (official) | Computed | Result |
|------|------|---------------------|----------|--------|
| wazuh-4.14.12.ova | 5 602 037 760 B | SHA512 2b229351…4ef362 | 2b229351…4ef362 | match |
| ubuntu-24.04-server-cloudimg-amd64.ova | 577 751 040 B | SHA256 8245a6c6…8e49a3 | 8245a6c6…8e49a3 | match |

Wazuh OVA facts (docs 4.14): Amazon Linux 2023, manager/indexer/dashboard 4.14.12, Filebeat-OSS 7.10.2, default 4 CPU / 8 GB / 50 GB, no VMware-specific step for Intel hosts.

## Import (`New-LabVMs.ps1`, ovftool 4.x bundled with Workstation 17.6.4)
- SOC-WAZUH: imported, disk 19.38 GB on host; vmx memsize 8192, numvcpus 4, ethernet0 custom VMnet2 00:50:56:10:10:10, ethernet1 nat 00:50:56:10:80:10, vmxnet3, virtualHW 21.
- WEB-LNX01: imported, disk grown to 25 GB virtual (1.73 GB on host); memsize 1536, numvcpus 2, same NIC layout (.20 MACs), serial log, cloud-init seed decoded OK (no CR, SSH public key present).
- First import run failed (ovftool output captured by function return); fixed with `| Out-Host`, re-run idempotent.

## Static checks
- `bash -n` OK on all 6 shell scripts; XML well-formed for decoders, rules, agent.conf; 0 parse errors for 3 PowerShell scripts; no CRLF in Linux files.

## Not executed yet
VM boot, bootstrap, credential rotation, agent enrollment, log flow, all P2 acceptance tests.

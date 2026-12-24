# Installation guide (P2 lab)

Host: Windows + VMware Workstation 17.6.4. Lab files outside the repo: `%USERPROFILE%\SentinelOps-lab\{media,vms,secrets}`.

## 1. Media (user, no admin)

Download to `SentinelOps-lab\media` and verify:

| File | Source | Checksum |
|------|--------|----------|
| `wazuh-4.14.12.ova` | https://packages.wazuh.com/4.x/vm/wazuh-4.14.12.ova | SHA512 from `packages.wazuh.com/4.x/checksums/wazuh/4.14.12/wazuh-4.14.12.ova.sha512` |
| `ubuntu-24.04-server-cloudimg-amd64.ova` | https://cloud-images.ubuntu.com/releases/noble/release/ | SHA256 from `SHA256SUMS` in the same folder |

The OVAs can be deleted after import.

## 2. Host network (admin, once)

```powershell
# elevated PowerShell
powershell -ExecutionPolicy Bypass -File infra\host\Enable-LabNetwork.ps1
```

Result: host adapter VMnet2 `10.10.10.1/24`, VMnet8 NAT `192.168.80.0/24` (gateway `.2`), no DHCP.

GUI equivalent (Edit > Virtual Network Editor > Change Settings):
- Add Network VMnet2: Host-only, untick "Use local DHCP", tick "Connect a host virtual adapter", subnet `10.10.10.0` / `255.255.255.0`.
- VMnet8: NAT, untick "Use local DHCP", untick "Connect a host virtual adapter", subnet `192.168.80.0` / `255.255.255.0`, NAT Settings gateway `192.168.80.2`.

Rollback: Virtual Network Editor > remove VMnet2, untick NAT on VMnet8; `Set-Service 'VMware NAT Service' -StartupType Disabled`.

## 3. Lab deployment (user, no admin)

```powershell
powershell -ExecutionPolicy Bypass -File infra\host\New-LabVMs.ps1    # import + vCPU/RAM/NIC/disk/cloud-init
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1    # start, bootstrap, configure, provision, validate
```

`Deploy-Lab.ps1 -Step <Start|BootstrapSoc|SwitchSocDisk|ConfigureSoc|ProvisionWeb|Validate>` re-runs a single step. SOC-WAZUH is started first; WEB-LNX01 only in ProvisionWeb.

| Step | Action |
|------|--------|
| BootstrapSoc | VMware guest operations (no DHCP needed): static IPs, hostname, UTC, ECDSA SSH key (OVA sshd runs in FIPS mode), random `wazuh-user` password, indexer heap 2 GB + 900 s start timeout, PVSCSI in initramfs |
| SwitchSocDisk | Moves the OVA disk from emulated IDE (~1-3 MB/s under VMware on Hyper-V) to PVSCSI (~100 MB/s) |
| ConfigureSoc | removes the 11 GB vulnerability feed, chrony server, enrollment password, vulnerability detection off, rotation of all Wazuh default passwords, 30-day ISM retention, `wazuh/deploy.sh` (decoders, rules, `web-lnx` group, logtest) |
| ProvisionWeb | timesyncd → SOC, auditd policy, nginx, dnsmasq query log, FIM path, Wazuh agent 4.14.12 enrolled in group `web-lnx` |
| Validate | harmless activity on WEB-LNX01, then `validate-p2.sh`; output saved in `evidence/P2/` |

Credentials are written to `SentinelOps-lab\secrets\` (dashboard user `admin` in `wazuh-passwords.txt`). Dashboard: https://10.10.10.10.

Console fallback if guest operations fail on SOC-WAZUH (log in on the VM console as `wazuh-user`):
```bash
sudo ip addr add 10.10.10.10/24 dev $(ip -o link | awk -F': ' '/00:50:56:10:10:10/{print $2}')
```
Then copy `bootstrap-soc.sh` with `scp` using the OVA password and run it with `sudo`.

## 4. Detection, CTI, containment, dashboards (P3–P4)

```powershell
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1 -Step DeployDetection    # CTI pipeline + rules (validated, rollback)
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1 -Step DeployContainment  # active response (demo mode OFF)
powershell -ExecutionPolicy Bypass -File infra\host\Import-Dashboards.ps1                   # 2 dashboards
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1 -Step ValidateP3         # P3 tests
powershell -ExecutionPolicy Bypass -File infra\exercise\Invoke-Exercise.ps1                 # INC-2026-0001 (~6 min)
python analysis\evaluate.py                                                                  # metrics + figures
```

## 5. After provisioning

- Disconnect WEB-LNX01 from NAT when updates are done: `vmrun -T ws disconnectNamedDevice <vmx> ethernet1`.
- Snapshot both VMs `P2-baseline` powered off (disk only, no memory).
- Optional disk reclaim on SOC: `sudo vmware-toolbox-cmd disk shrink /` (needs temporary free host space ≈ guest free space).

# P2 deployment record (2026-12-22, real execution)

Raw validation outputs: `validate-20261222T185657Z.txt`, `validate-20261222T190424Z.txt` (+ matching `activity-*.txt`).

## Network (applied after UAC approval, `Enable-LabNetwork.ps1`)
- Host adapter "VMware Network Adapter VMnet2" = 10.10.10.1/24; vmnetlib: vmnet2 subnet 10.10.10.0/24, UseAdapter=1; vmnet8 192.168.80.0/24, UseNAT=1, UseDHCP=0, UseAdapter=0.
- `VMware NAT Service` Manual/Running; `VMnetDHCP` Disabled/Stopped (no DHCP on any VMnet).
- SOC-WAZUH: eth0 10.10.10.10/24, eth1 192.168.80.10/24, default via 192.168.80.2, DNS 192.168.80.2, HTTPS egress OK, chrony synced (public pool) and serving 10.10.10.0/24.
- WEB-LNX01: ens192 10.10.10.20/24, ens224 192.168.80.20/24 during provisioning (default via .2), DNS 127.0.0.1 (dnsmasq), NTP 10.10.10.10 synchronized. Egress NIC disconnected after snapshot: only 10.10.10.0/24 route remains.
- OVA DHCP dependency: bypassed; static systemd-networkd files matched by MAC, applied through VMware guest operations (open-vm-tools present in the OVA).

## Issues found and fixed
| Issue | Cause | Fix |
|-------|-------|-----|
| vnetlib64 "failed" | GUI-subsystem exe, exit code 1 even on success | Run with Start-Process -Wait, verify end state; write `vmnetnat.conf` if missing |
| Key auth refused on SOC | OVA kernel `fips=1`; sshd accepts ECDSA P-256 only | Separate `lab_ecdsa` key for SOC |
| Unknown vendor key in `wazuh-user` authorized_keys | Shipped in the OVA | authorized_keys replaced by lab key only |
| Indexer start timeout (180 s), no logs | OVA disk on emulated IDE: ~1-3 MB/s under VMware ULM (Hyper-V/VBS host) | PVSCSI driver in initramfs, disk moved to PVSCSI: 104 MB/s; heap 3972m → 2g; start timeout 900 s |
| Default API password lost by first rotation parse | Tool prints API lines in another format | Regex fixed; `wazuh` API user reset through API with `wazuh-wui`; all API/indexer users verified 200, defaults 401 |
| Custom rules ignored / ID clash | Rule files load by filename order; stock `local_rules.xml` uses 100001 | Files renamed `9100-*`; visibility IDs moved to 100010-100015 |
| Trailing `r` stripped from copied scripts | `sed "s/\r$//"` lost its backslash through Windows ssh | Remote rewrite removed; host refuses CRLF before copy |
| Nginx 200 requests not indexed | Stock 31108 (level 0) catches simple URLs | 100030 also child of 31107/31108 |
| Agent "Invalid password" | Password piped from Windows ended with CR | CR stripped in `provision.sh` |
| Duplicate nginx/audit inputs | Agent installer auto-detects them | Local copies removed; central `agent.conf` is the single source; DNS via journald |
| SOC vmdk 34 GB | OVA downloaded 11 GB vulnerability feed before module was disabled | Feed removed, `vmware-toolbox-cmd disk shrink /`: vmdk 18.07 GB |
| WEB boot +2 min with egress off | networkd wait-online on unplugged NIC | `optional: true` in cloud-init seed (applies to new builds) |

## Indexer health
`yellow`, 1 node, 1 unassigned replica of the protected `.opendistro-ism-config` system index (single-node cluster; admin cannot change it). All data indices assigned, none read-only.

## Snapshots
`P2-baseline` on both VMs, taken powered off (vmsn ≈ 0 MB, no memory state).

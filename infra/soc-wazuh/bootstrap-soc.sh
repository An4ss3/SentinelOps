#!/usr/bin/env bash
# First-boot bootstrap for SOC-WAZUH (Wazuh 4.14.12 OVA, Amazon Linux 2023), run as root through VMware guest
# operations before the VM has network access. Sets static IPs, hostname, UTC, SSH key, wazuh-user password.
# Inputs (copied by Initialize-Soc.ps1, deleted at the end): /tmp/so-pubkey, /tmp/so-ospass
set -euo pipefail

LAB_MAC="00:50:56:10:10:10"; NAT_MAC="00:50:56:10:80:10"

install -d -m 0755 /etc/systemd/network
cat > /etc/systemd/network/10-sentinelops-lab.network <<EOF
[Match]
MACAddress=$LAB_MAC
[Network]
Address=10.10.10.10/24
EOF
cat > /etc/systemd/network/11-sentinelops-egress.network <<EOF
[Match]
MACAddress=$NAT_MAC
[Network]
Address=192.168.80.10/24
Gateway=192.168.80.2
DNS=192.168.80.2
EOF
systemctl enable systemd-networkd >/dev/null 2>&1 || true
systemctl restart systemd-networkd

# Indexer heap: the OVA sets ~50 % of RAM (3972m) with memory_lock; on a 16 GB host shared with the desktop the
# locked heap made the first start time out. 2 GB is enough for a single-agent lab.
sed -i -E 's/^-Xms[0-9]+[mg]$/-Xms2g/; s/^-Xmx[0-9]+[mg]$/-Xmx2g/' /etc/wazuh-indexer/jvm.options
# VMware on a Hyper-V/VBS host runs in ULM mode (Windows Hypervisor Platform): JVM start takes > 180 s
install -D -m 0644 /dev/stdin /etc/systemd/system/wazuh-indexer.service.d/sentinelops-timeout.conf <<'EOF'
[Service]
TimeoutStartSec=900
EOF
systemctl daemon-reload
systemctl is-active --quiet wazuh-indexer || systemctl start wazuh-indexer --no-block

# The OVA disk is on emulated IDE (VirtualBox origin): ~1-3 MB/s under VMware ULM. Add the PVSCSI driver to the
# initramfs so Deploy-Lab.ps1 (SwitchSocDisk) can move the disk to PVSCSI (measured 104 MB/s).
echo 'add_drivers+=" vmw_pvscsi "' > /etc/dracut.conf.d/90-sentinelops-pvscsi.conf
lsinitrd "/boot/initramfs-$(uname -r).img" 2>/dev/null | grep -q vmw_pvscsi || dracut -f

hostnamectl set-hostname soc-wazuh
grep -q 'soc-wazuh' /etc/hosts || cat >> /etc/hosts <<'EOF'
10.10.10.10 soc-wazuh soc-wazuh.lab.local
10.10.10.20 web-lnx01 web-lnx01.lab.local
EOF
timedatectl set-timezone UTC

if [[ -s /tmp/so-pubkey ]]; then
  install -d -m 0700 -o wazuh-user -g wazuh-user /home/wazuh-user/.ssh
  # Replace (not append): the vendor image ships an unknown authorized key, which is removed
  install -m 0600 -o wazuh-user -g wazuh-user /tmp/so-pubkey /home/wazuh-user/.ssh/authorized_keys
fi
# Passwordless sudo for key-only automation (lab); the account password is still rotated below
echo 'wazuh-user ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-sentinelops
chmod 0440 /etc/sudoers.d/90-sentinelops
visudo -cf /etc/sudoers.d/90-sentinelops
if [[ -s /tmp/so-ospass ]]; then
  printf 'wazuh-user:%s\n' "$(head -1 /tmp/so-ospass)" | chpasswd
fi
shred -u /tmp/so-ospass 2>/dev/null || rm -f /tmp/so-ospass
rm -f /tmp/so-pubkey
echo "bootstrap: OK"

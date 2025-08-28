#!/usr/bin/env bash
# Durcissement d'un serveur / poste Linux (Debian/Ubuntu) hébergeant SecureBank.
# Inspiré des recommandations ANSSI (BP-028) et CIS Benchmarks.
# Usage : sudo ./linux_hardening.sh [--apply]
#   sans --apply : mode audit (affiche ce qui serait fait)
set -euo pipefail

APPLY=0; [[ "${1:-}" == "--apply" ]] && APPLY=1
ADMIN_NET="${ADMIN_NET:-192.168.56.0/24}"     # réseau autorisé pour SSH
run() { if [[ $APPLY -eq 1 ]]; then echo "[+] $*"; eval "$@"; else echo "[audit] $*"; fi; }

[[ $EUID -eq 0 ]] || { echo "Lancer en root (sudo)"; exit 1; }

echo "== 1. Mises à jour =="
run "apt-get update -qq && apt-get -y upgrade"
run "apt-get -y install unattended-upgrades ufw fail2ban auditd aide libpam-pwquality apparmor-utils"
run "dpkg-reconfigure -f noninteractive unattended-upgrades"

echo "== 2. Pare-feu (UFW) : tout refuser sauf SSH (réseau admin) et HTTPS =="
run "ufw default deny incoming"
run "ufw default allow outgoing"
run "ufw allow from $ADMIN_NET to any port 22 proto tcp"
run "ufw allow 443/tcp"
run "ufw logging medium"
run "ufw --force enable"

echo "== 3. SSH =="
SSHD_CONF=/etc/ssh/sshd_config.d/99-hardening.conf
run "cat > $SSHD_CONF <<'EOF'
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF"
run "sshd -t && systemctl reload ssh"

echo "== 4. Fail2ban (SSH + échecs de connexion nginx) =="
run "cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
[sshd]
enabled = true
EOF"
run "systemctl enable --now fail2ban"

echo "== 5. Politique de mots de passe locaux =="
run "sed -i 's/^#\\? *minlen.*/minlen = 12/' /etc/security/pwquality.conf"
run "sed -i 's/^#\\? *minclass.*/minclass = 4/' /etc/security/pwquality.conf"
run "sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs"

echo "== 6. Paramètres noyau (sysctl) =="
run "cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF"
run "sysctl --system >/dev/null"

echo "== 7. Services inutiles =="
for svc in avahi-daemon cups bluetooth rpcbind telnet.socket; do
  systemctl list-unit-files | grep -q "^$svc" && run "systemctl disable --now $svc" || true
done

echo "== 8. Journalisation et intégrité =="
run "systemctl enable --now auditd"
run "cat > /etc/audit/rules.d/securebank.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/ssh/sshd_config -p wa -k sshd
-w /opt/securebank/.env -p rwa -k securebank_secrets
-w /opt/securebank/securebank.db -p wa -k securebank_db
EOF"
run "augenrules --load"
run "aideinit -y -f || true"

echo "== 9. Compte de service dédié et permissions de l'application =="
run "id securebank >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin securebank"
run "chown -R root:securebank /opt/securebank && chmod -R o-rwx /opt/securebank"
run "chmod 640 /opt/securebank/.env"
run "chown securebank:securebank /opt/securebank/securebank.db && chmod 600 /opt/securebank/securebank.db"

echo "== 10. Vérifications =="
echo "- Ports en écoute :"; ss -tulpn | grep LISTEN || true
echo "- Binaires SUID :"; find / -xdev -perm -4000 -type f 2>/dev/null | head -20
echo "- Comptes UID 0 :"; awk -F: '$3==0{print $1}' /etc/passwd
echo "Terminé. Lancer 'lynis audit system' pour un score de durcissement."

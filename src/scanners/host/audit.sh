#!/bin/sh
# reddog credentialed audit. Read-only: inspects configuration, never changes it.
# Output protocol: REDDOG|<id>|<FAIL|INFO>|<severity>|<title>|<detail>
# Privileged checks use `sudo -n` and are skipped when passwordless sudo is absent.

out() {
  # Strip the field separator and newlines from free-text details.
  d=$(printf '%s' "$5" | tr '|\n\r' '/  ' | cut -c1-500)
  printf 'REDDOG|%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$d"
}
have() { command -v "$1" >/dev/null 2>&1; }
SUDO=""
if [ "$(id -u)" -eq 0 ]; then SUDO=""; elif have sudo && sudo -n true 2>/dev/null; then SUDO="sudo -n"; fi
PRIV=no
if [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; then PRIV=yes; fi

if [ -r /etc/os-release ]; then
  . /etc/os-release
  out os INFO info "Operating system" "${PRETTY_NAME:-unknown}; kernel $(uname -r); privileged=$PRIV"
else
  out os INFO info "Operating system" "$(uname -s) $(uname -r); privileged=$PRIV"
fi

# --- SSH daemon -----------------------------------------------------------
SSHD=""
if [ "$PRIV" = yes ] && have sshd; then SSHD=$($SUDO sshd -T 2>/dev/null); fi
if [ -z "$SSHD" ] && [ -r /etc/ssh/sshd_config ]; then
  SSHD=$(grep -Ei '^[[:space:]]*(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding)[[:space:]]' /etc/ssh/sshd_config | tr 'A-Z' 'a-z')
fi
if [ -n "$SSHD" ]; then
  v=$(printf '%s\n' "$SSHD" | awk 'tolower($1)=="permitrootlogin"{print tolower($2); exit}')
  [ "$v" = "yes" ] && out ssh-root-login FAIL high "SSH permits direct root login" "PermitRootLogin $v. Set it to 'no' (or 'prohibit-password')."
  v=$(printf '%s\n' "$SSHD" | awk 'tolower($1)=="passwordauthentication"{print tolower($2); exit}')
  [ "$v" = "yes" ] && out ssh-password-auth FAIL medium "SSH password authentication enabled" "PasswordAuthentication yes allows brute force. Use keys or certificates."
  v=$(printf '%s\n' "$SSHD" | awk 'tolower($1)=="permitemptypasswords"{print tolower($2); exit}')
  [ "$v" = "yes" ] && out ssh-empty-passwords FAIL critical "SSH permits empty passwords" "PermitEmptyPasswords yes."
  v=$(printf '%s\n' "$SSHD" | awk 'tolower($1)=="x11forwarding"{print tolower($2); exit}')
  [ "$v" = "yes" ] && out ssh-x11-forwarding FAIL low "SSH X11 forwarding enabled" "X11Forwarding yes widens the attack surface."
fi

# --- Accounts ---------------------------------------------------------------
uid0=$(awk -F: '$3==0 && $1!="root"{printf "%s ", $1}' /etc/passwd 2>/dev/null)
[ -n "$uid0" ] && out extra-uid0 FAIL high "Non-root accounts with UID 0" "$uid0"
if [ "$PRIV" = yes ]; then
  empty=$($SUDO awk -F: '($2==""){printf "%s ", $1}' /etc/shadow 2>/dev/null)
  [ -n "$empty" ] && out empty-password FAIL critical "Accounts with empty passwords" "$empty"
fi

# --- Patch level ------------------------------------------------------------
if have apt-get; then
  n=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -c '^Inst .*[Ss]ecurity')
  [ "${n:-0}" -gt 0 ] && out pending-security-updates FAIL high "Pending security updates" "$n packages have security updates available (apt). Package index may be stale."
  t=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -c '^Inst ')
  [ "${t:-0}" -gt 0 ] && out pending-updates INFO info "Pending package updates" "$t upgradable packages."
elif have dnf || have yum; then
  pm=$(have dnf && echo dnf || echo yum)
  n=$($pm -q updateinfo list security 2>/dev/null | grep -c .)
  [ "${n:-0}" -gt 0 ] && out pending-security-updates FAIL high "Pending security updates" "$n security advisories pending ($pm)."
fi
if [ -f /var/run/reboot-required ]; then
  out reboot-required FAIL medium "Reboot required to apply updates" "Kernel or core library patches are installed but not active."
fi

# --- Firewall ---------------------------------------------------------------
fw=unknown
if have ufw && [ "$PRIV" = yes ]; then
  $SUDO ufw status 2>/dev/null | grep -q 'Status: active' && fw=active || fw=inactive
fi
if [ "$fw" != active ] && have firewall-cmd; then
  firewall-cmd --state 2>/dev/null | grep -q running && fw=active
fi
if [ "$fw" != active ] && have nft && [ "$PRIV" = yes ]; then
  [ "$($SUDO nft list ruleset 2>/dev/null | grep -c 'hook input')" -gt 0 ] && fw=active
fi
if [ "$fw" != active ] && have iptables && [ "$PRIV" = yes ]; then
  [ "$($SUDO iptables -S INPUT 2>/dev/null | grep -vc '^-P')" -gt 0 ] && fw=active
fi
case "$fw" in
  active) ;;
  unknown) out firewall-unknown INFO info "Host firewall state unknown" "Requires passwordless sudo to inspect." ;;
  *) out firewall-inactive FAIL medium "Host firewall not active" "No active ufw/firewalld/nftables/iptables input policy found." ;;
esac

# --- Filesystem -------------------------------------------------------------
ww=$(find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 20 | tr '\n' ' ')
[ -n "$ww" ] && out world-writable-etc FAIL high "World-writable files in /etc" "$ww"
if [ -S /var/run/docker.sock ]; then
  perms=$(ls -l /var/run/docker.sock 2>/dev/null | cut -c1-10)
  case "$perms" in
    *rw?) out docker-socket-world-writable FAIL critical "Docker socket is world-writable" "$perms /var/run/docker.sock grants root to every local user." ;;
  esac
  members=$(getent group docker 2>/dev/null | cut -d: -f4)
  [ -n "$members" ] && out docker-group-members INFO info "Users in docker group (root-equivalent)" "$members"
fi

# --- Network exposure ---------------------------------------------------------
if have ss; then
  l=$(ss -Htln 2>/dev/null | awk '{print $4}' | grep -E '^(0\.0\.0\.0|\*|\[::\]):' | sort -u | tr '\n' ' ')
  [ -n "$l" ] && out listening-all-interfaces INFO info "Services listening on all interfaces" "$l"
fi

# --- Optional package vulnerability scan (requires trivy on the host) ---------
if [ "${REDDOG_TRIVY:-0}" = 1 ]; then
  if have trivy; then
    echo REDDOG-TRIVY-BEGIN
    $SUDO trivy rootfs --scanners vuln --format json --quiet --skip-dirs /proc --skip-dirs /sys / 2>/dev/null
    echo REDDOG-TRIVY-END
  else
    out trivy-missing INFO info "Package CVE scan skipped" "trivy is not installed on the host."
  fi
fi
exit 0

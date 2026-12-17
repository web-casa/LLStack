#!/usr/bin/env bash
set -euo pipefail

# LLStack v2 Dual-PVE Real-OS Acceptance Lab Orchestrator
# Supports both bendi-pve (local Hangzhou PVE 9 + CT 110 mihomo-gw proxy-gw)
# and ovh-pve (online OVH bare-metal PVE 9 + vmbr1 / ZFS).

PVE_TARGET=""
ACTION=""
VMID=""
CLONE_FROM=""
CLONE_FULL=0
VM_CORES=""
VM_MEMORY=""
VM_IPCONFIG0=""
VM_NAME=""
RPM_DIR=""
GPG_KEY_FILE=""
ALLOW_UNSIGNED_CI=0
IMAGE_PATH=""
SNAP_NAME=""
STORAGE_POOL="zfs-data"
MIN_HOST_HEADROOM_MB=6144
PROXY_GW="auto"
EVIDENCE_DIR=""
KEEP_RUNNING=0
SSH_KEY_GUEST=""
SSH_USER_GUEST="root"
GUEST_IP=""
SUITE="acceptance"
STOP_AFTER=1
ALLOW_DESTROY=0

usage() {
  cat <<'EOF'
Usage: pve_lab.sh --pve <bendi|ovh> --action <preflight|create-template|prepare|deploy-rpm|test|snapshot|rollback|stop|full> --vmid <id> [options]

Options:
  --pve <bendi|ovh>         Target PVE host (required)
  --action <name>           preflight | create-template | prepare | deploy-rpm | test | snapshot | rollback | stop | full (required)
  --vmid <id>               Target VMID (bendi: 400-899; ovh: 601-604 ephemeral, 690-691 create-template only)
  --clone-from <tmpl_id>    Optional template VMID to clone if --vmid does not exist
  --clone-full              Use full clone (--full 1) instead of linked clone
  --cores <n>               Optional vCPU count applied after clone (e.g., 1 for 1C/1G matrix)
  --memory <mb>             Optional RAM in MiB applied after clone (e.g., 1024 for 1C/1G matrix)
  --ipconfig0 <spec>        Optional cloud-init ipconfig0 applied after clone
  --name <vm_name>          Name for newly cloned VM (default: llstack-ovh-<vmid> on ovh, llstack-qa-<vmid> on bendi)
  --image-path <path>       PVE host path to cloud image (for create-template)
  --storage <pool>          PVE VM disk storage pool (default: zfs-data)
  --snap-name <name>        ZFS/QEMU snapshot name (for snapshot/rollback)
  --rpm-dir <dir>           Local directory containing llstack-*.rpm & llstack-selinux-*.rpm
  --gpg-key-file <path>     Optional local GPG public key ASCII armor imported before dnf install (enables full GPG check)
  --allow-unsigned-ci       Explicit opt-in when deploying unsigned CI-built RPMs (still verifies SHA256 & forbids silent downgrade)
  --proxy-gw <auto|on|off>  Overseas proxy mode (default: auto => ON via CT 110 mihomo-gw on bendi, OFF on ovh)
  --guest-ip <ip>           Optional explicit guest IP (auto-discovered via qemu-guest-agent if omitted)
  --guest-user <user>       Guest SSH user (default: root)
  --guest-key <path>        Guest SSH private key path
  --evidence-dir <dir>      Output directory for JUnit/AVC/doctor logs (default: ~/.cache/qa-verify/...)
  --suite <name>            Test suite for --action test/full: acceptance|compatibility|chaos|lifecycle|differential|performance|dr|e2e (default: acceptance)
  --keep-running            Do not stop the VM at the end of --action full
  -h, --help                Show help
EOF
}

die() { echo "ERROR: $*" >&2; exit 2; }
log() { echo "[pve-lab] $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pve) PVE_TARGET="${2:-}"; shift 2 ;;
    --action) ACTION="${2:-}"; shift 2 ;;
    --vmid) VMID="${2:-}"; shift 2 ;;
    --clone-from) CLONE_FROM="${2:-}"; shift 2 ;;
    --clone-full) CLONE_FULL=1; shift ;;
    --cores) VM_CORES="${2:-}"; shift 2 ;;
    --memory) VM_MEMORY="${2:-}"; shift 2 ;;
    --ipconfig0) VM_IPCONFIG0="${2:-}"; shift 2 ;;
    --name) VM_NAME="${2:-}"; shift 2 ;;
    --image-path) IMAGE_PATH="${2:-}"; shift 2 ;;
    --storage) STORAGE_POOL="${2:-}"; shift 2 ;;
    --snap-name) SNAP_NAME="${2:-}"; shift 2 ;;
    --rpm-dir) RPM_DIR="${2:-}"; shift 2 ;;
    --gpg-key-file) GPG_KEY_FILE="${2:-}"; shift 2 ;;
    --allow-unsigned-ci) ALLOW_UNSIGNED_CI=1; shift ;;
    --proxy-gw) PROXY_GW="${2:-}"; shift 2 ;;
    --guest-ip) GUEST_IP="${2:-}"; shift 2 ;;
    --guest-user) SSH_USER_GUEST="${2:-}"; shift 2 ;;
    --guest-key) SSH_KEY_GUEST="${2:-}"; shift 2 ;;
    --evidence-dir) EVIDENCE_DIR="${2:-}"; shift 2 ;;
    --suite) SUITE="${2:-acceptance}"; shift 2 ;;
    --keep-running) KEEP_RUNNING=1; STOP_AFTER=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

[[ "$PVE_TARGET" == "bendi" || "$PVE_TARGET" == "ovh" ]] || die "--pve must be 'bendi' or 'ovh'"
[[ -n "$ACTION" ]] || die "--action is required"
[[ "$VMID" =~ ^[0-9]+$ ]] || die "--vmid must be a numeric VMID"

# Hard safety guards preventing accidental touch of protected VMs/CTs.
if [[ "$PVE_TARGET" == "bendi" ]]; then
  if (( VMID < 400 || VMID >= 900 )); then
    die "SAFETY BLOCK: bendi-pve only permits ephemeral VMIDs 400..899 (refusing $VMID to protect 100-199/300-399/900-959)"
  fi
  if [[ "$PROXY_GW" == "auto" ]]; then PROXY_GW="on"; fi
  PVE_SSH_CMD=(bendi-pve-ssh)
  PVE_SUDO=""
  PVE_QM="/usr/sbin/qm"
  PVE_PCT="/usr/sbin/pct"
  PVE_PVESM="/usr/sbin/pvesm"
  PVE_BRIDGE="vmbr2"
  PVE_PROXY_GW_IP="192.168.2.3"
  PVE_SSH_JUMP_CFG="${HOME}/.ssh/bendi-pve.config"
  PVE_SSH_JUMP_HOST="bendi-pve"
else
  if [[ "$ACTION" == "create-template" ]]; then
    if (( VMID < 690 || VMID > 691 )); then
      die "SAFETY BLOCK: ovh-pve create-template only permits VMIDs 690..691 (refusing $VMID)"
    fi
  else
    if (( VMID < 601 || VMID > 604 )); then
      die "SAFETY BLOCK: ovh-pve only permits isolated QA VMIDs 601..604 (refusing $VMID to protect all existing VMs/CTs including VM 914)"
    fi
  fi
  if [[ "$PROXY_GW" == "auto" ]]; then PROXY_GW="off"; fi
  PVE_SSH_CMD=(ssh ovh-pve-cf)
  PVE_SUDO="sudo -n "
  PVE_QM="sudo -n /usr/sbin/qm"
  PVE_PCT="sudo -n /usr/sbin/pct"
  PVE_PVESM="sudo -n /usr/sbin/pvesm"
  PVE_BRIDGE="vmbr1"
  PVE_PROXY_GW_IP=""
  PVE_SSH_JUMP_CFG="${HOME}/.ssh/config"
  PVE_SSH_JUMP_HOST="ovh-pve-cf"
fi

if [[ -z "$EVIDENCE_DIR" ]]; then
  EVIDENCE_DIR="${HOME}/.cache/qa-verify/llstack-${PVE_TARGET}-vm${VMID}-$(date +%Y%m%d-%H%M%S)"
fi
mkdir -p "$EVIDENCE_DIR"
chmod 700 "$EVIDENCE_DIR"

pve_exec() {
  "${PVE_SSH_CMD[@]}" "$1"
}

# Distinguish genuine "VM does not exist" (rc=1) from SSH/sudo/permission errors (fail closed!).
pve_vm_state() {
  local id="$1"
  local out rc=0
  out="$(pve_exec "${PVE_QM} status ${id} 2>&1")" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "$out"
    return 0
  fi
  if [[ "$out" == *"does not exist"* || "$out" == *"Configuration file"*".conf' does not exist"* ]]; then
    return 10
  fi
  die "SAFETY BLOCK: failed to query VM ${id} status (rc=${rc}); refusing to assume VM absent: ${out}"
}

verify_ovh_vm_identity() {
  local id="$1"
  [[ "$PVE_TARGET" == "ovh" ]] || return 0
  local cfg
  cfg="$(pve_exec "${PVE_QM} config ${id}")"
  local vname vtags
  vname="$(echo "$cfg" | awk '/^name:/ {print $2}')"
  vtags="$(echo "$cfg" | awk '/^tags:/ {print $2}')"
  if [[ "$vname" != llstack-ovh-* ]]; then
    die "SAFETY BLOCK: ovh-pve VM ${id} name '${vname}' does not start with 'llstack-ovh-'; refusing operation"
  fi
  if [[ ";${vtags};" != *";ephemeral;"* || ";${vtags};" != *";llstack;"* ]]; then
    die "SAFETY BLOCK: ovh-pve VM ${id} tags '${vtags}' missing required 'ephemeral;...;llstack'; refusing operation"
  fi
  if ! echo "$cfg" | grep -q "${STORAGE_POOL}:"; then
    die "SAFETY BLOCK: ovh-pve VM ${id} does not use expected storage '${STORAGE_POOL}'; refusing operation"
  fi
}

check_ovh_memory_admission() {
  local req_mb="$1"
  [[ "$PVE_TARGET" == "ovh" ]] || return 0
  local avail_mb
  avail_mb="$(pve_exec "awk '/^MemAvailable:/ {printf \"%d\", \$2/1024}' /proc/meminfo")"
  [[ "$avail_mb" =~ ^[0-9]+$ ]] || die "Failed to read ovh-pve MemAvailable"
  local need_mb=$(( req_mb * 125 / 100 + MIN_HOST_HEADROOM_MB ))
  log "OVH memory admission check: MemAvailable=${avail_mb}MiB, required>=${need_mb}MiB (VM=${req_mb}MiB*1.25 + headroom=${MIN_HOST_HEADROOM_MB}MiB)"
  if (( avail_mb < need_mb )); then
    die "SAFETY BLOCK: insufficient ovh-pve MemAvailable (${avail_mb}MiB < ${need_mb}MiB) to safely start ${req_mb}MiB VM; stop an existing QA VM first"
  fi
}

check_ovh_ip_free() {
  local ip_cidr="$1"
  [[ "$PVE_TARGET" == "ovh" && -n "$ip_cidr" ]] || return 0
  local ip_only
  ip_only="$(echo "$ip_cidr" | sed -nE 's/.*ip=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/p')"
  [[ -n "$ip_only" ]] || return 0
  log "Verifying ${ip_only} is unused across ovh-pve VMs, CTs, DHCP leases, and vmbr1..."
  pve_exec "
    set -euo pipefail
    for id in \$(${PVE_QM} list | awk 'NR>1 {print \$1}'); do
      [ \"\$id\" = \"${VMID}\" ] && continue
      if ${PVE_QM} config \"\$id\" | grep -qE \"ip=${ip_only}(/|[^0-9])\"; then
        echo \"IP_COLLISION: QM \$id already configures ${ip_only}\" >&2; exit 1
      fi
    done
    for id in \$(${PVE_PCT} list | awk 'NR>1 {print \$1}'); do
      if ${PVE_PCT} config \"\$id\" 2>/dev/null | grep -qE \"ip=${ip_only}(/|[^0-9])\"; then
        echo \"IP_COLLISION: CT \$id already configures ${ip_only}\" >&2; exit 1
      fi
    done
    if grep -qE \"[[:space:]]${ip_only}[[:space:]]\" /var/lib/misc/dnsmasq.leases 2>/dev/null; then
      echo \"IP_COLLISION: dnsmasq lease active for ${ip_only}\" >&2; exit 1
    fi
    if ping -c 1 -W 1 ${ip_only} >/dev/null 2>&1; then
      echo \"IP_COLLISION: ${ip_only} responded to ICMP ping\" >&2; exit 1
    fi
  " || die "SAFETY BLOCK: static IP ${ip_only} collision detected on ovh-pve vmbr1"
}

run_preflight() {
  log "Preflight check on ${PVE_TARGET}-pve (VMID=${VMID}, proxy_gw=${PROXY_GW})..."
  if [[ "$PVE_TARGET" == "bendi" ]]; then
    pve_exec 'pveversion; pct status 110; /usr/sbin/qm list | awk "NR==1 || \$3==\"running\""; df -h / /var/lib/vz' | tee "$EVIDENCE_DIR/pve-preflight.txt"
    if [[ "$PROXY_GW" == "on" ]]; then
      pve_exec 'pct status 110 | grep -q "status: running" && pct exec 110 -- systemctl is-active mihomo | grep -q "^active$"' \
        || die "bendi-pve CT 110 (mihomo-gw) is not running/active; refusing proxy-gw setup"
      log "Verified CT 110 (mihomo-gw) active."
    fi
  else
    pve_exec 'pveversion; sudo -n /usr/sbin/qm list | awk "NR==1 || \$3==\"running\""; sudo -n /usr/sbin/pvesm status; zpool status -x; free -m; findmnt -no TARGET,SOURCE -T /var/lib/vz/template/iso; df -h / /var/lib/vz' | tee "$EVIDENCE_DIR/pve-preflight.txt"
  fi
}

run_create_template() {
  [[ -n "$IMAGE_PATH" ]] || die "--image-path is required for create-template"
  local tname="${VM_NAME:-llstack-tmpl-${VMID}}"
  local rc=0
  pve_vm_state "$VMID" >/dev/null && rc=0 || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    log "Template VM ${VMID} already exists on ${PVE_TARGET}-pve; skipping creation."
    return 0
  fi
  if [[ "$PVE_TARGET" == "ovh" ]]; then
    pve_exec "test \"\$(findmnt -no TARGET -T '${IMAGE_PATH}')\" != '/'" || die "SAFETY BLOCK: image path '${IMAGE_PATH}' resides on /"
  fi
  local pub_b64=""
  if [[ -n "$SSH_KEY_GUEST" && -f "${SSH_KEY_GUEST}.pub" ]]; then
    pub_b64="$(base64 -w0 "${SSH_KEY_GUEST}.pub")"
  fi
  log "Creating read-only cloud-init template VM ${VMID} (${tname}) from ${IMAGE_PATH} on ${STORAGE_POOL}..."
  pve_exec "
    set -euo pipefail
    test -f '${IMAGE_PATH}'
    ${PVE_QM} create ${VMID} --name '${tname}' --memory 2048 --cores 2 --cpu host --net0 virtio,bridge=${PVE_BRIDGE} --scsihw virtio-scsi-single --ostype l26 --agent enabled=1 --serial0 socket --vga serial0
    ${PVE_QM} importdisk ${VMID} '${IMAGE_PATH}' ${STORAGE_POOL} --format raw
    ${PVE_QM} set ${VMID} --scsi0 ${STORAGE_POOL}:vm-${VMID}-disk-0,discard=on,ssd=1 --boot order=scsi0
    ${PVE_QM} set ${VMID} --ide2 ${STORAGE_POOL}:cloudinit
    ${PVE_QM} set ${VMID} --ciuser opsqa --nameserver '1.1.1.1 8.8.8.8' --tags 'template;llstack'
    if [ -n '${pub_b64}' ]; then
      TMPK=\$(mktemp)
      echo '${pub_b64}' | base64 -d > \"\$TMPK\"
      ${PVE_QM} set ${VMID} --sshkeys \"\$TMPK\"
      rm -f \"\$TMPK\"
    fi
    ${PVE_QM} template ${VMID}
    ${PVE_QM} config ${VMID}
  "
}

run_snapshot() {
  [[ -n "$SNAP_NAME" ]] || die "--snap-name is required for snapshot"
  verify_ovh_vm_identity "$VMID"
  log "Creating snapshot '${SNAP_NAME}' on VM ${VMID}..."
  pve_exec "${PVE_QM} snapshot ${VMID} '${SNAP_NAME}'"
}

run_rollback() {
  [[ -n "$SNAP_NAME" ]] || die "--snap-name is required for rollback"
  verify_ovh_vm_identity "$VMID"
  log "Rolling back VM ${VMID} to snapshot '${SNAP_NAME}'..."
  pve_exec "${PVE_QM} rollback ${VMID} '${SNAP_NAME}'"
}

discover_guest_ip() {
  if [[ -n "$GUEST_IP" ]]; then
    return 0
  fi
  log "Waiting for QEMU Guest Agent IPv4 on VM ${VMID}..."
  local ip=""
  for _ in $(seq 1 40); do
    ip="$(pve_exec "${PVE_QM} guest cmd ${VMID} network-get-interfaces 2>/dev/null" | python3 -c '
import json, sys
try:
    ifaces = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for iface in ifaces:
    if iface.get("name") == "lo":
        continue
    for a in iface.get("ip-addresses", []):
        if a.get("ip-address-type") == "ipv4":
            addr = a.get("ip-address", "")
            if addr and not addr.startswith("127."):
                print(addr)
                sys.exit(0)
' || true)"
    if [[ -n "$ip" ]]; then
      GUEST_IP="$ip"
      log "Discovered guest IP: ${GUEST_IP}"
      return 0
    fi
    sleep 3
  done
  die "Timed out waiting for guest IPv4 on VM ${VMID}"
}

if [[ -z "$SSH_KEY_GUEST" ]]; then
  if [[ -f "${HOME}/.ssh/id_ed25519" ]]; then
    SSH_KEY_GUEST="${HOME}/.ssh/id_ed25519"
  elif [[ -f "${HOME}/.ssh/id_rsa" ]]; then
    SSH_KEY_GUEST="${HOME}/.ssh/id_rsa"
  fi
fi

build_guest_ssh_config() {
  local cfg_out="$EVIDENCE_DIR/guest-ssh.config"
  local key_line=""
  if [[ -n "$SSH_KEY_GUEST" ]]; then
    key_line="  IdentityFile ${SSH_KEY_GUEST}
  IdentitiesOnly yes"
  fi
  cat > "$cfg_out" <<EOF
Host llstack-qa-guest
  HostName ${GUEST_IP}
  User ${SSH_USER_GUEST}
  ProxyCommand ssh -F ${PVE_SSH_JUMP_CFG} -W %h:%p ${PVE_SSH_JUMP_HOST}
  StrictHostKeyChecking accept-new
  BatchMode yes
  UserKnownHostsFile ${EVIDENCE_DIR}/guest_known_hosts
  ConnectTimeout 15
  ServerAliveInterval 15
  ControlMaster auto
  ControlPath /tmp/llstack-cm-%C
  ControlPersist 180
${key_line}
EOF
  chmod 600 "$cfg_out"
  echo "$cfg_out"
}

guest_exec() {
  local ssh_cfg="$1"
  shift
  ssh -F "$ssh_cfg" llstack-qa-guest "$@"
}

ensure_bendi_proxy_gw() {
  local ssh_cfg="$1"
  [[ "$PVE_TARGET" == "bendi" && "$PROXY_GW" == "on" ]] || return 0

  log "Configuring & verifying bendi-pve CT 110 (mihomo-gw) proxy-gw on VM ${VMID} (${GUEST_IP})..."
  local bridge
  bridge="$(pve_exec "qm config ${VMID} | grep -oE 'bridge=vmbr[0-9]+' | head -n1 | cut -d= -f2" || true)"
  local gw_ip="192.168.2.3"
  if [[ "$bridge" == "vmbr0" ]]; then
    gw_ip="192.168.50.3"
  fi
  log "Guest bridge=${bridge:-vmbr2} -> applying proxy-gw GW/DNS=${gw_ip}"

  # Ensure PVE tag includes proxy-gw and cloud-init nameserver/gw point to proxy-gw.
  pve_exec "
    CUR=\$(qm config ${VMID} | awk '/^tags:/ {print \$2}')
    if [[ \";\$CUR;\" != *\";proxy-gw;\"* ]]; then
      NEW=\${CUR:+\$CUR;}proxy-gw
      qm set ${VMID} --tags \"\$NEW\" >/dev/null
    fi
    qm set ${VMID} --nameserver ${gw_ip} >/dev/null 2>&1 || true
    IPC=\$(qm config ${VMID} | awk '/^ipconfig0:/ {print \$2}')
    if [[ \"\$IPC\" == ip=* ]]; then
      IP_ONLY=\$(echo \"\$IPC\" | sed -E 's/,gw=[^,]+//')
      qm set ${VMID} --ipconfig0 \"\${IP_ONLY},gw=${gw_ip}\" >/dev/null 2>&1 || true
    fi
  "

  # Apply persistently + live inside guest via nmcli + /etc/resolv.conf (cloud-init may set dns=none in NM).
  guest_exec "$ssh_cfg" "bash -euo pipefail -s -- '${gw_ip}'" <<'EOF_GW'
GW_IP="$1"
CON="$(nmcli -t -f NAME,DEVICE con show --active | awk -F: '$2 != "lo" {print $1; exit}')"
if [ -n "$CON" ]; then
  nmcli con mod "$CON" ipv4.gateway "$GW_IP" ipv4.dns "$GW_IP" ipv4.ignore-auto-routes yes ipv4.ignore-auto-dns yes
  nmcli con up "$CON" >/dev/null
else
  ip route replace default via "$GW_IP"
fi
# Ensure /etc/resolv.conf actually queries mihomo-gw first (cloud-init often pins dns=none).
FIRST_NS="$(awk '/^nameserver[[:space:]]+/ {print $2; exit}' /etc/resolv.conf 2>/dev/null || true)"
if [ "$FIRST_NS" != "$GW_IP" ]; then
  cp -a /etc/resolv.conf "/etc/resolv.conf.bak.$(date +%s)" 2>/dev/null || true
  printf 'nameserver %s\n' "$GW_IP" > /etc/resolv.conf
fi
ip route show default
GH_IP="$(getent ahostsv4 github.com | awk '{print $1; exit}')"
CN_IP="$(getent ahostsv4 mirrors.ustc.edu.cn | awk '{print $1; exit}')"
echo "github.com -> $GH_IP | mirrors.ustc.edu.cn -> $CN_IP"
[[ "$GH_IP" == 198.18.* ]] || { echo "ERROR: github.com did not resolve to mihomo Fake-IP (got $GH_IP)" >&2; exit 1; }
[[ -n "$CN_IP" && "$CN_IP" != 198.18.* ]] || { echo "ERROR: mirrors.ustc.edu.cn did not stay CN direct (got $CN_IP)" >&2; exit 1; }
curl -fsSI --max-time 15 https://api.github.com/zen | head -n 1
EOF_GW
  log "bendi-pve proxy-gw verified (Fake-IP 198.18.x.x + CN direct + GitHub API 200)."
}

authorize_local_pubkey_on_guest() {
  [[ -n "$SSH_KEY_GUEST" && -f "${SSH_KEY_GUEST}.pub" ]] || return 0
  local pub_b64
  pub_b64="$(base64 -w0 "${SSH_KEY_GUEST}.pub")"
  local home_dir="/root"
  if [[ "$SSH_USER_GUEST" != "root" ]]; then
    home_dir="/home/${SSH_USER_GUEST}"
  fi
  local inject_cmd="mkdir -p ${home_dir}/.ssh && chmod 700 ${home_dir}/.ssh && KEY=\$(echo '${pub_b64}' | base64 -d) && (grep -qxF \"\$KEY\" ${home_dir}/.ssh/authorized_keys 2>/dev/null || echo \"\$KEY\" >> ${home_dir}/.ssh/authorized_keys) && chmod 600 ${home_dir}/.ssh/authorized_keys"
  # Prefer QEMU Guest Agent (no PVE-to-guest SSH key required), fallback to PVE host SSH.
  if pve_exec "${PVE_QM} guest exec ${VMID} -- /bin/bash -c $(printf '%q' "$inject_cmd")" >/dev/null 2>&1; then
    log "Authorized local SSH public key on VM ${VMID} via QEMU Guest Agent."
    return 0
  fi
  pve_exec "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 ${SSH_USER_GUEST}@${GUEST_IP} $(printf '%q' "$inject_cmd")" >/dev/null 2>&1 || true
}

run_prepare() {
  local st="" st_rc=0
  st="$(pve_vm_state "${VMID}")" || st_rc=$?
  if [[ "$st_rc" -eq 10 ]]; then
    [[ -n "$CLONE_FROM" ]] || die "VM ${VMID} does not exist and --clone-from was not specified"
    local default_prefix="llstack-qa"
    [[ "$PVE_TARGET" == "ovh" ]] && default_prefix="llstack-ovh"
    local name="${VM_NAME:-${default_prefix}-${VMID}}"
    if [[ "$PVE_TARGET" == "ovh" && "$name" != llstack-ovh-* ]]; then
      die "SAFETY BLOCK: ovh-pve VM name must start with 'llstack-ovh-' (got '${name}')"
    fi
    check_ovh_ip_free "$VM_IPCONFIG0"
    local req_mem="${VM_MEMORY:-2048}"
    check_ovh_memory_admission "$req_mem"
    log "Cloning template ${CLONE_FROM} -> VM ${VMID} (${name}, full=${CLONE_FULL})..."
    pve_exec "${PVE_QM} clone ${CLONE_FROM} ${VMID} --name ${name} --full ${CLONE_FULL}"
    pve_exec "${PVE_QM} set ${VMID} --tags 'ephemeral;qa;llstack'"
    if [[ -n "$VM_CORES" ]]; then
      pve_exec "${PVE_QM} set ${VMID} --cores ${VM_CORES}"
    fi
    if [[ -n "$VM_MEMORY" ]]; then
      pve_exec "${PVE_QM} set ${VMID} --memory ${VM_MEMORY}"
    fi
    if [[ -n "$VM_IPCONFIG0" ]]; then
      pve_exec "${PVE_QM} set ${VMID} --ipconfig0 $(printf '%q' "$VM_IPCONFIG0")"
    fi
    if [[ "$PVE_TARGET" == "ovh" ]]; then
      pve_exec "${PVE_QM} resize ${VMID} scsi0 +20G >/dev/null 2>&1 || true"
    fi
    st="status: stopped"
  else
    verify_ovh_vm_identity "${VMID}"
  fi

  if [[ "$st" != *"status: running"* ]]; then
    local cfg_mem
    cfg_mem="$(pve_exec "${PVE_QM} config ${VMID} | awk '/^memory:/ {print \$2}'")"
    check_ovh_memory_admission "${cfg_mem:-2048}"
    log "Starting VM ${VMID}..."
    pve_exec "${PVE_QM} start ${VMID}"
  fi
  if [[ -z "$GUEST_IP" && "$VM_IPCONFIG0" == *ip=* ]]; then
    GUEST_IP="$(echo "$VM_IPCONFIG0" | sed -nE 's/.*ip=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/p')"
  fi
  discover_guest_ip
  local ssh_cfg
  ssh_cfg="$(build_guest_ssh_config)"
  authorize_local_pubkey_on_guest
  log "Waiting for SSH readiness on ${GUEST_IP}..."
  local ssh_ready=0
  for _ in $(seq 1 45); do
    if ssh -o ControlMaster=no -o ControlPath=none -F "$ssh_cfg" llstack-qa-guest "id -u" 2>/dev/null | grep -qx "0"; then
      ssh_ready=1
      break
    fi
    # On freshly cloned AlmaLinux/Rocky cloud images, cloud-init installs a forced-command stub in /root/.ssh/authorized_keys;
    # promote the clean authorized key from cloud-init user 'opsqa' to root once and reset any stale ControlMaster.
    if [[ "$SSH_USER_GUEST" == "root" ]]; then
      if ssh -o ControlMaster=no -o ControlPath=none -F "$ssh_cfg" -l opsqa llstack-qa-guest "sudo mkdir -p /root/.ssh && sudo chmod 700 /root/.ssh && sudo cp -f /home/opsqa/.ssh/authorized_keys /root/.ssh/authorized_keys && sudo chmod 600 /root/.ssh/authorized_keys && (sudo restorecon -RF /root/.ssh 2>/dev/null || true)" >/dev/null 2>&1; then
        ssh -F "$ssh_cfg" -O exit llstack-qa-guest >/dev/null 2>&1 || true
        if ssh -o ControlMaster=no -o ControlPath=none -F "$ssh_cfg" llstack-qa-guest "id -u" 2>/dev/null | grep -qx "0"; then
          log "Promoted SSH authorized key from cloud-init user 'opsqa' to root on ${GUEST_IP}."
          ssh_ready=1
          break
        fi
      fi
    fi
    sleep 2
  done
  [[ "$ssh_ready" -eq 1 ]] || die "Timed out waiting for SSH readiness on ${GUEST_IP} (config: ${ssh_cfg})"
  ensure_bendi_proxy_gw "$ssh_cfg"
}

run_deploy_rpm() {
  [[ -n "$RPM_DIR" && -d "$RPM_DIR" ]] || die "--rpm-dir must point to an existing directory of built RPMs"
  verify_ovh_vm_identity "${VMID}"
  if [[ -z "$GPG_KEY_FILE" && "$ALLOW_UNSIGNED_CI" -ne 1 ]]; then
    die "SAFETY BLOCK: provide --gpg-key-file <pub.asc> for GPG-verified install, or explicitly pass --allow-unsigned-ci for unsigned CI artifacts"
  fi
  discover_guest_ip
  local ssh_cfg
  ssh_cfg="$(build_guest_ssh_config)"

  local sha_manifest="${EVIDENCE_DIR}/rpm-sha256.txt"
  (cd "${RPM_DIR}" && sha256sum llstack-*.rpm > "${sha_manifest}")
  log "Recorded RPM SHA256 manifest -> ${sha_manifest}"
  cat "${sha_manifest}"

  log "Uploading RPMs & SHA256 manifest from ${RPM_DIR} to guest ${GUEST_IP}:/tmp/llstack-qa-rpms/ ..."
  guest_exec "$ssh_cfg" "rm -rf /tmp/llstack-qa-rpms && mkdir -p /tmp/llstack-qa-rpms"
  scp -F "$ssh_cfg" "${RPM_DIR}"/llstack-*.rpm "${sha_manifest}" llstack-qa-guest:/tmp/llstack-qa-rpms/
  if [[ -n "$GPG_KEY_FILE" ]]; then
    scp -F "$ssh_cfg" "${GPG_KEY_FILE}" llstack-qa-guest:/tmp/llstack-qa-rpms/llstack-gpg.asc
  fi

  local dnf_gpg_flag=""
  if [[ "$ALLOW_UNSIGNED_CI" -eq 1 && -z "$GPG_KEY_FILE" ]]; then
    dnf_gpg_flag="--nogpgcheck"
  fi

  log "Verifying SHA256 and installing/upgrading llstack + llstack-selinux RPMs under SELinux Enforcing..."
  guest_exec "$ssh_cfg" "bash -euo pipefail -s -- '${dnf_gpg_flag}'" <<'EOF_RPM'
DNF_GPG_FLAG="$1"
cd /tmp/llstack-qa-rpms
sha256sum -c rpm-sha256.txt
if [ -f llstack-gpg.asc ]; then
  rpm --import llstack-gpg.asc
  rpm -K llstack-*.rpm
fi
EXPECTED_PKGS="$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' llstack-*.rpm | sort)"
dnf -y install ${DNF_GPG_FLAG} ./llstack-*.rpm
INSTALLED_PKGS="$(rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' 'llstack*' | sort)"
echo "=== EXPECTED RPMs ==="
echo "$EXPECTED_PKGS"
echo "=== INSTALLED RPMs ==="
echo "$INSTALLED_PKGS"
for pkg in $EXPECTED_PKGS; do
  echo "$INSTALLED_PKGS" | grep -qxF "$pkg" || { echo "ERROR: expected RPM not installed: $pkg" >&2; exit 1; }
done
systemctl daemon-reload
systemctl enable --now llstack-priv.socket llstack-priv.service llstack.service
systemctl restart llstack-priv.service llstack.service
rm -rf /tmp/llstack-qa-rpms
EOF_RPM
}

run_test() {
  case "$SUITE" in
    acceptance|compatibility|chaos|lifecycle|differential|performance|dr|e2e) ;;
    *) die "Unknown --suite '${SUITE}' (expected acceptance|compatibility|chaos|lifecycle|differential|performance|dr|e2e)" ;;
  esac

  local repo_root
  repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
  local testlab_bin="${repo_root}/tests/.venv/bin/webcasa-testlab"
  [[ -x "$testlab_bin" ]] || testlab_bin="$(command -v webcasa-testlab || true)"

  if [[ -n "$testlab_bin" && -f "${repo_root}/tests/testlab.yaml" ]]; then
    log "Delegating suite '${SUITE}' to webcasa-testlab (${testlab_bin})..."
    local extra_args=()
    [[ -n "$GUEST_IP" ]] && extra_args+=(--guest-ip "$GUEST_IP")
    [[ -n "$SSH_KEY_GUEST" ]] && extra_args+=(--guest-key "$SSH_KEY_GUEST")
    "$testlab_bin" run \
      --config "${repo_root}/tests/testlab.yaml" \
      --pve "$PVE_TARGET" \
      --vmid "$VMID" \
      --proxy-gw "$PROXY_GW" \
      --guest-user "$SSH_USER_GUEST" \
      --evidence-dir "$EVIDENCE_DIR" \
      --suite "$SUITE" \
      "${extra_args[@]}"
    return $?
  fi

  discover_guest_ip
  local ssh_cfg
  ssh_cfg="$(build_guest_ssh_config)"

  log "Pre-warming SSH ControlMaster for ${GUEST_IP}..."
  ssh -F "$ssh_cfg" -O check llstack-qa-guest >/dev/null 2>&1 || ssh -MNf -F "$ssh_cfg" llstack-qa-guest

  if [[ "$SUITE" == "e2e" ]]; then
    die "Suite 'e2e' requires webcasa-testlab (or invoke Playwright directly with LLSTACK_E2E_BASE_URL + LLSTACK_E2E_LIVE_VM=1)"
  fi

  local pytest_bin="${repo_root}/tests/.venv/bin/pytest"
  [[ -x "$pytest_bin" ]] || pytest_bin="$(command -v pytest || true)"
  [[ -n "$pytest_bin" ]] || die "pytest not found (install via: python3 -m venv tests/.venv && tests/.venv/bin/pip install -r tests/requirements.txt)"

  local suite_dir="${repo_root}/tests/${SUITE}"
  [[ -d "$suite_dir" ]] || die "Suite directory not found: ${suite_dir}"

  log "Running pytest-testinfra suite '${SUITE}' against ${GUEST_IP} (evidence -> ${EVIDENCE_DIR})..."
  LLSTACK_SSH_HOST="llstack-qa-guest" \
  LLSTACK_SSH_CONFIG="$ssh_cfg" \
  LLSTACK_EVIDENCE_DIR="$EVIDENCE_DIR" \
  LLSTACK_PEBBLE_BIN="${LLSTACK_PEBBLE_BIN:-}" \
  LLSTACK_TOXIPROXY_BIN="${LLSTACK_TOXIPROXY_BIN:-}" \
  LLSTACK_K6_BIN="${LLSTACK_K6_BIN:-}" \
  "$pytest_bin" -v --junitxml="${EVIDENCE_DIR}/junit-${SUITE}.xml" "$suite_dir"
}

run_stop() {
  verify_ovh_vm_identity "${VMID}"
  log "Cleaning temporary guest artifacts and gracefully stopping VM ${VMID}..."
  if [[ -f "$EVIDENCE_DIR/guest-ssh.config" ]]; then
    ssh -F "$EVIDENCE_DIR/guest-ssh.config" -O exit llstack-qa-guest >/dev/null 2>&1 || true
  fi
  local st=""
  st="$(pve_vm_state "${VMID}")" || return 0
  if [[ "$st" == *"status: running"* ]]; then
    pve_exec "${PVE_QM} shutdown ${VMID} --timeout 90" || pve_exec "${PVE_QM} stop ${VMID}"
  fi
}

case "$ACTION" in
  preflight) run_preflight ;;
  create-template) run_preflight; run_create_template ;;
  prepare) run_preflight; run_prepare ;;
  deploy-rpm) run_deploy_rpm ;;
  test) run_test ;;
  snapshot) run_snapshot ;;
  rollback) run_rollback ;;
  stop) run_stop ;;
  full)
    run_preflight
    run_prepare
    if [[ -n "$RPM_DIR" ]]; then run_deploy_rpm; fi
    TEST_RC=0
    run_test || TEST_RC=$?
    if [[ "$STOP_AFTER" -eq 1 ]]; then
      run_stop
    fi
    exit "$TEST_RC"
    ;;
  *) die "Unknown --action: $ACTION" ;;
esac

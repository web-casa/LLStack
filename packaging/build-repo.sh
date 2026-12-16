#!/usr/bin/env bash
set -euo pipefail

# Build a GPG-signed EL9/EL10 DNF repository for LLStack Panel v2.
# Supports x86_64 and aarch64 repositories, signs RPMs (rpmsign) and repomd.xml (gpg),
# verifies signatures post-build (rpm -K + gpg --verify), exports RPM-GPG-KEY-llstack,
# and generates llstack.repo + dnf-automatic exclusion drop-in.
#
# Usage:
#   ./packaging/build-repo.sh \
#     --el 9|10 \
#     --arch x86_64|aarch64 \
#     --rpms-dir /path/to/rpms \
#     --repo-dir /path/to/repo-root \
#     [--base-url https://repo.llstack.dev] \
#     [--gpg-key KEYID [--passphrase-file /path/to/pass] | --unsigned]

EL_VER=""
ARCH=""
RPMS_DIR=""
REPO_DIR=""
BASE_URL="https://repo.llstack.dev"
GPG_KEY=""
PASSPHRASE_FILE=""
UNSIGNED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --el)
      [[ $# -ge 2 && ( "$2" == "9" || "$2" == "10" ) ]] || { echo "--el must be 9 or 10" >&2; exit 2; }
      EL_VER="$2"
      shift 2
      ;;
    --arch)
      [[ $# -ge 2 && ( "$2" == "x86_64" || "$2" == "aarch64" ) ]] || { echo "--arch must be x86_64 or aarch64" >&2; exit 2; }
      ARCH="$2"
      shift 2
      ;;
    --rpms-dir)
      [[ $# -ge 2 && -d "$2" ]] || { echo "--rpms-dir must be an existing directory" >&2; exit 2; }
      RPMS_DIR="$2"
      shift 2
      ;;
    --repo-dir)
      [[ $# -ge 2 && -n "$2" ]] || { echo "--repo-dir requires a path" >&2; exit 2; }
      REPO_DIR="$2"
      shift 2
      ;;
    --base-url)
      if [[ $# -lt 2 || ! "$2" =~ ^https?://[A-Za-z0-9._:/@-]+$ ]]; then
        echo "--base-url must be a valid http(s) URL containing only safe URL characters" >&2
        exit 2
      fi
      BASE_URL="${2%/}"
      shift 2
      ;;
    --gpg-key)
      if [[ $# -lt 2 || ! "$2" =~ ^[A-Za-z0-9._@+-]{4,128}$ ]]; then
        echo "--gpg-key must be a valid key ID, fingerprint, or email without shell metacharacters" >&2
        exit 2
      fi
      GPG_KEY="$2"
      shift 2
      ;;
    --passphrase-file)
      if [[ $# -lt 2 || ! "$2" =~ ^/[A-Za-z0-9._/+-]+$ || ! -r "$2" ]]; then
        echo "--passphrase-file must be a readable absolute path without shell metacharacters" >&2
        exit 2
      fi
      PASSPHRASE_FILE="$2"
      shift 2
      ;;
    --unsigned)
      UNSIGNED=1
      shift
      ;;
    *)
      echo "Unknown arg: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${EL_VER}" || -z "${ARCH}" || -z "${RPMS_DIR}" || -z "${REPO_DIR}" ]]; then
  echo "Required flags: --el 9|10 --arch x86_64|aarch64 --rpms-dir DIR --repo-dir DIR" >&2
  exit 2
fi
if [[ "${UNSIGNED}" -eq 0 && -z "${GPG_KEY}" ]]; then
  echo "Must pass --gpg-key KEYID for production signed repos (or --unsigned for local testing)" >&2
  exit 2
fi
if [[ "${UNSIGNED}" -eq 0 && "${BASE_URL}" != https://* ]]; then
  echo "Signed production repos require an https:// --base-url (got: ${BASE_URL})" >&2
  exit 2
fi

command -v createrepo_c >/dev/null 2>&1 || { echo "createrepo_c is required" >&2; exit 1; }
if [[ "${UNSIGNED}" -eq 0 ]]; then
  command -v rpmsign >/dev/null 2>&1 || { echo "rpmsign (rpm-sign) is required" >&2; exit 1; }
  command -v gpg >/dev/null 2>&1 || { echo "gpg is required" >&2; exit 1; }
fi

TARGET_DIR="${REPO_DIR}/el${EL_VER}/${ARCH}"
mkdir -p "${TARGET_DIR}"

shopt -s nullglob
RPM_FILES=("${RPMS_DIR}"/*.rpm)
if [[ ${#RPM_FILES[@]} -eq 0 ]]; then
  mapfile -t RPM_FILES < <(find "${RPMS_DIR}" -maxdepth 3 -type f -name '*.rpm' | sort)
fi
if [[ ${#RPM_FILES[@]} -eq 0 ]]; then
  echo "No .rpm files found under ${RPMS_DIR}" >&2
  exit 1
fi

# Filter matching RPMs FIRST before mutating target dir so arch mismatches never destroy an existing repo.
MATCHED=()
for rpm in "${RPM_FILES[@]}"; do
  base="$(basename "${rpm}")"
  if [[ "${base}" == *".${ARCH}.rpm" || "${base}" == *".noarch.rpm" ]]; then
    MATCHED+=("${rpm}")
  fi
done
if [[ ${#MATCHED[@]} -eq 0 ]]; then
  echo "No RPMs matching arch=${ARCH} or noarch found under ${RPMS_DIR}" >&2
  exit 1
fi

# Clean previous RPMs and stale repodata/signatures so old repomd.xml.asc never persists.
rm -f "${TARGET_DIR}"/*.rpm
rm -rf "${TARGET_DIR}/repodata"

COPIED=()
for rpm in "${MATCHED[@]}"; do
  base="$(basename "${rpm}")"
  cp -f "${rpm}" "${TARGET_DIR}/${base}"
  COPIED+=("${TARGET_DIR}/${base}")
done

if [[ "${UNSIGNED}" -eq 0 ]]; then
  GPG_EXTRA_ARGS=()
  if [[ -n "${PASSPHRASE_FILE}" ]]; then
    GPG_EXTRA_ARGS=(--pinentry-mode loopback --passphrase-file "${PASSPHRASE_FILE}")
    rpmsign \
      --define "_gpg_name ${GPG_KEY}" \
      --define "_gpg_digest_algo sha256" \
      --define "__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase-file '${PASSPHRASE_FILE}' --digest-algo sha256 -u '%{_gpg_name}' -sbo %{__signature_filename} %{__plaintext_filename}" \
      --addsign "${COPIED[@]}"
  else
    rpmsign \
      --define "_gpg_name ${GPG_KEY}" \
      --define "_gpg_digest_algo sha256" \
      --define "__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --digest-algo sha256 -u '%{_gpg_name}' -sbo %{__signature_filename} %{__plaintext_filename}" \
      --addsign "${COPIED[@]}"
  fi
fi

createrepo_c --checksum sha256 "${TARGET_DIR}"

if [[ "${UNSIGNED}" -eq 0 ]]; then
  gpg --batch --yes --digest-algo sha256 "${GPG_EXTRA_ARGS[@]}" \
    --detach-sign --armor --local-user "${GPG_KEY}" \
    -o "${TARGET_DIR}/repodata/repomd.xml.asc" \
    "${TARGET_DIR}/repodata/repomd.xml"
  gpg --batch --yes --export --armor "${GPG_KEY}" > "${REPO_DIR}/RPM-GPG-KEY-llstack"

  # Self-verify both repomd.xml detached signature (in an isolated keyring holding ONLY the exported pubkey)
  # and signed RPMs using an isolated rpm db.
  TMP_VERIFY="$(mktemp -d)"
  trap 'rm -rf "${TMP_VERIFY}"' EXIT
  TMP_GPG="${TMP_VERIFY}/gnupg"
  TMP_RPMDB="${TMP_VERIFY}/rpmdb"
  mkdir -p "${TMP_GPG}" "${TMP_RPMDB}"
  chmod 0700 "${TMP_GPG}"
  GNUPGHOME="${TMP_GPG}" gpg --batch --import "${REPO_DIR}/RPM-GPG-KEY-llstack" >/dev/null 2>&1
  GNUPGHOME="${TMP_GPG}" gpg --batch --verify "${TARGET_DIR}/repodata/repomd.xml.asc" "${TARGET_DIR}/repodata/repomd.xml"
  rpm --dbpath "${TMP_RPMDB}" --import "${REPO_DIR}/RPM-GPG-KEY-llstack"
  for signed_rpm in "${COPIED[@]}"; do
    VERIFY_OUT="$(rpm --dbpath "${TMP_RPMDB}" -K "${signed_rpm}" 2>&1)" || {
      echo "RPM signature verification failed for ${signed_rpm}: ${VERIFY_OUT}" >&2
      exit 1
    }
    if [[ "${VERIFY_OUT}" != *"digests signatures OK"* ]]; then
      echo "RPM signature verification failed for ${signed_rpm}: ${VERIFY_OUT}" >&2
      exit 1
    fi
    echo "Verified: ${VERIFY_OUT}"
  done
  GPGCHECK=1
  REPO_GPGCHECK=1
else
  GPGCHECK=0
  REPO_GPGCHECK=0
fi

{
  printf '[llstack]\n'
  printf 'name=LLStack Panel v2 for Enterprise Linux $releasever - $basearch\n'
  printf 'baseurl=%s/el$releasever/$basearch/\n' "${BASE_URL}"
  printf 'enabled=1\n'
  printf 'gpgcheck=%s\n' "${GPGCHECK}"
  printf 'repo_gpgcheck=%s\n' "${REPO_GPGCHECK}"
  printf 'gpgkey=%s/RPM-GPG-KEY-llstack\n' "${BASE_URL}"
  printf 'metadata_expire=3600\n'
} > "${REPO_DIR}/llstack.repo"

cat > "${REPO_DIR}/99-llstack-dnf-automatic-exclude.conf" <<'EOF'
# Place under /etc/dnf/automatic.conf.d/ (or append to [base] in /etc/dnf/automatic.conf)
# so unattended OS security updates do not disrupt coordinated llstack / LiteHTTPD upgrades.
[base]
exclude = llstack llstack-selinux openlitespeed-litehttpd litehttpd
EOF

echo "Repository ready: ${TARGET_DIR} (${#COPIED[@]} RPMs, signed=$((1 - UNSIGNED)))"

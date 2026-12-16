#!/usr/bin/env bash
set -euo pipefail

# Build EL9/EL10 RPMs (llstack + llstack-selinux) from the current repo checkout.
# Usage:
#   ./packaging/build-rpm.sh [--prebuilt-dir /path/to/dir] [--topdir /path/to/rpmbuild] [--release N] [--target x86_64|aarch64]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAW_VERSION="$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION" 2>/dev/null || echo 2.0.0)"
if [[ ! "${RAW_VERSION}" =~ ^[0-9A-Za-z.+~-]+$ ]]; then
  echo "Invalid VERSION format: ${RAW_VERSION}" >&2
  exit 2
fi
# RPM Version forbids '-'; map SemVer pre-release '-' to '~' so 2.0.0~alpha.0 < 2.0.0.
VERSION="${RAW_VERSION//-/\~}"
RELEASE="1"
COMMIT="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo none)"
TOPDIR="${HOME}/rpmbuild"
PREBUILT_DIR=""
TARGET_ARCH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prebuilt-dir)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "--prebuilt-dir requires a path argument" >&2
        exit 2
      fi
      PREBUILT_DIR="$2"
      shift 2
      ;;
    --topdir)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "--topdir requires a path argument" >&2
        exit 2
      fi
      TOPDIR="$2"
      shift 2
      ;;
    --release)
      if [[ $# -lt 2 || ! "$2" =~ ^[1-9][0-9]*$ ]]; then
        echo "--release requires a positive integer (>= 1)" >&2
        exit 2
      fi
      RELEASE="$2"
      shift 2
      ;;
    --target)
      if [[ $# -lt 2 || ( "$2" != "x86_64" && "$2" != "aarch64" ) ]]; then
        echo "--target requires x86_64 or aarch64" >&2
        exit 2
      fi
      TARGET_ARCH="$2"
      shift 2
      ;;
    *)
      echo "Unknown arg: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -n "${PREBUILT_DIR}" ]]; then
  for bin in llstack llstack-priv; do
    if [[ ! -x "${PREBUILT_DIR}/${bin}" ]]; then
      echo "Missing executable prebuilt binary: ${PREBUILT_DIR}/${bin}" >&2
      exit 2
    fi
  done
fi

mkdir -p "${TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

TARBALL="${TOPDIR}/SOURCES/llstack-${VERSION}.tar.gz"
tar \
  --exclude='.git' \
  --exclude='web/node_modules' \
  --exclude='bin' \
  --exclude='.env' \
  --exclude='.env.*' \
  --exclude='*.key' \
  --exclude='*.pem' \
  --transform="s,^\.,llstack-${VERSION}," \
  -czf "${TARBALL}" \
  -C "${ROOT_DIR}" .

cp -f "${ROOT_DIR}/packaging/llstack.spec" "${TOPDIR}/SPECS/llstack.spec"

RPM_ARGS=(
  -ba "${TOPDIR}/SPECS/llstack.spec"
  --define "_topdir ${TOPDIR}"
  --define "_version ${VERSION}"
  --define "_release ${RELEASE}"
  --define "_commit ${COMMIT}"
)
if [[ -n "${PREBUILT_DIR}" ]]; then
  RPM_ARGS+=(--define "prebuilt_dir ${PREBUILT_DIR}")
fi
if [[ -n "${TARGET_ARCH}" ]]; then
  RPM_ARGS+=(--target "${TARGET_ARCH}")
fi

rpmbuild "${RPM_ARGS[@]}"
find "${TOPDIR}/RPMS" -name '*.rpm' -print

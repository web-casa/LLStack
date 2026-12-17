%global debug_package %{nil}
%global __strip /bin/true
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_static_archive %{nil}
%global selinuxtype targeted
%global moduletype services
%global modulename llstack

%{!?_version:%global _version 2.0.0}
%{!?_release:%global _release 1}
%{!?_commit:%global _commit none}
%{!?_source_url:%global _source_url https://github.com/web-casa/LLStack/tree/v2}

Name:           llstack
Version:        %{_version}
Release:        %{_release}%{?dist}
Summary:        Lightweight LiteHTTPD control panel for EL9 / EL10
License:        AGPL-3.0-or-later
URL:            https://github.com/web-casa/LLStack
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64

BuildRequires:  systemd-rpm-macros
BuildRequires:  selinux-policy-devel
BuildRequires:  bzip2
BuildRequires:  make

Requires:       openlitespeed-litehttpd >= 1.9.5
Requires:       firewalld
Requires:       cronie
Requires:       rsync
Requires:       shadow-utils
Requires:       logrotate
Requires:       quota
Requires:       xfsprogs
Requires:       policycoreutils
Requires:       systemd
Suggests:       (valkey or redis)
Requires:       (%{name}-selinux = %{version}-%{release} if selinux-policy-targeted)
Requires(pre):  shadow-utils
Requires(post): policycoreutils
%{?systemd_requires}

%description
LLStack Panel v2 is a pure-Go, zero-CGO hosting control panel engineered
exclusively for Enterprise Linux 9/10 and LiteHTTPD (openlitespeed-litehttpd),
featuring privilege separation (llstack + llstack-priv), per-site systemd slice
resource isolation, systemd-managed REMI PHP LSAPI workers, and WAL-mode SQLite.

%package selinux
Summary:        SELinux policy module for LLStack Panel
BuildArch:      noarch
Requires:       selinux-policy-targeted
%{?_selinux_policy_version:Requires: selinux-policy >= %{_selinux_policy_version}}
Requires(post): policycoreutils
Requires(post): policycoreutils-python-utils
Requires(post): selinux-policy-base
Requires(postun): policycoreutils
Requires(postun): policycoreutils-python-utils

%description selinux
SELinux targeted policy module providing strict domain confinement for the
unprivileged llstack panel daemon (llstack_t) and dedicated process labeling
(llstack_priv_t) for the root system helper on EL9 / EL10.

%prep
%autosetup -n %{name}-%{version}

%build
%if 0%{?prebuilt_dir:1}
cp -a %{prebuilt_dir}/llstack ./llstack.bin
cp -a %{prebuilt_dir}/llstack-priv ./llstack-priv.bin
%else
BUILDTIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X main.version=%{version} -X main.commit=%{_commit} -X main.built=${BUILDTIME} -X main.sourceURL=%{_source_url}"
CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" -o ./llstack.bin ./cmd/llstack
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/web-casa/llstack-panel/internal/priv.Version=%{version}" -o ./llstack-priv.bin ./cmd/llstack-priv
%endif

# Compile native SELinux policy module against host EL9/EL10 selinux-policy-devel.
# EL10 / Fedora 40+ (selinux-policy 40+) canonicalizes /var/run -> /run in file_contexts.subs_dist
# (reversing EL9's /run -> /var/run), so rewrite /var/run/ entries on EL10+ / F40+.
%if 0%{?rhel} >= 10 || 0%{?fedora} >= 40
sed -i 's|^/var/run/|/run/|' packaging/selinux/llstack.fc
%endif
make -C packaging/selinux -f /usr/share/selinux/devel/Makefile %{modulename}.pp
bzip2 -9 -c packaging/selinux/%{modulename}.pp > packaging/selinux/%{modulename}.pp.bz2

%install
# Binaries (separate inodes for strict SELinux domain separation)
install -D -m 0755 ./llstack.bin %{buildroot}%{_bindir}/llstack
install -D -m 0755 ./llstack-priv.bin %{buildroot}%{_bindir}/llstack-priv
ln -s llstack %{buildroot}%{_bindir}/llstack-ctl

# Config
install -D -m 0640 packaging/config/llstack.yaml %{buildroot}%{_sysconfdir}/llstack/llstack.yaml

# State, logs, and site directories (root-only stage & priv log dirs isolated from panel user)
install -d -m 0750 %{buildroot}%{_sharedstatedir}/llstack
install -d -m 0700 %{buildroot}%{_sharedstatedir}/llstack-priv
install -d -m 0700 %{buildroot}%{_sharedstatedir}/llstack-priv/stage
install -d -m 0700 %{buildroot}%{_sharedstatedir}/llstack-priv/upgrades
install -d -m 0700 %{buildroot}%{_sharedstatedir}/llstack-priv/upgrades/prev-rpms
install -d -m 0750 %{buildroot}%{_localstatedir}/log/llstack
install -d -m 0750 %{buildroot}%{_localstatedir}/log/llstack-priv
install -d -m 0755 %{buildroot}/srv/llstack
install -d -m 0755 %{buildroot}/srv/llstack/sites
install -d -m 0750 %{buildroot}/srv/llstack/backups
install -d -m 0755 %{buildroot}/srv/llstack/acme

# Systemd units, slices, tmpfiles, sysusers
install -D -m 0644 packaging/systemd/llstack.slice %{buildroot}%{_unitdir}/llstack.slice
install -D -m 0644 packaging/systemd/llstack-site.slice %{buildroot}%{_unitdir}/llstack-site.slice
install -D -m 0644 packaging/systemd/llstack.service %{buildroot}%{_unitdir}/llstack.service
install -D -m 0644 packaging/systemd/llstack-priv.socket %{buildroot}%{_unitdir}/llstack-priv.socket
install -D -m 0644 packaging/systemd/llstack-priv.service %{buildroot}%{_unitdir}/llstack-priv.service
install -D -m 0644 packaging/systemd/llstack-lsphp@.service %{buildroot}%{_unitdir}/llstack-lsphp@.service
install -D -m 0644 packaging/systemd/llstack-upgrade.service %{buildroot}%{_unitdir}/llstack-upgrade.service
install -D -m 0644 packaging/tmpfiles/llstack.conf %{buildroot}%{_tmpfilesdir}/llstack.conf
install -D -m 0644 packaging/sysusers/llstack.conf %{buildroot}%{_sysusersdir}/llstack.conf

# SELinux policy package
install -D -m 0644 packaging/selinux/%{modulename}.pp.bz2 \
    %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%pre
getent group llstack >/dev/null || groupadd -r llstack
getent passwd llstack >/dev/null || \
    useradd -r -g llstack -d %{_sharedstatedir}/llstack -s /sbin/nologin \
    -c "LLStack Panel Daemon" llstack
exit 0

%post
%tmpfiles_create %{_tmpfilesdir}/llstack.conf
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
    for p in %{_bindir}/llstack %{_bindir}/llstack-priv %{_sysconfdir}/llstack \
             %{_sharedstatedir}/llstack %{_sharedstatedir}/llstack-priv \
             %{_localstatedir}/log/llstack %{_localstatedir}/log/llstack-priv \
             /srv/llstack/acme /run/llstack; do
        if [ -e "$p" ]; then
            restorecon -R "$p" || echo "WARNING: restorecon failed on $p" >&2
        fi
    done
    # Only relabel /srv/llstack recursively on fresh install to avoid blocking upgrades on large sites.
    if [ "$1" -eq 1 ] && [ -e /srv/llstack ]; then
        restorecon -R /srv/llstack || echo "WARNING: restorecon failed on /srv/llstack" >&2
    elif [ -d /srv/llstack/sites ]; then
        # On policy upgrade, relabel lightweight per-site Redis conf/data paths without walking large site web roots.
        for p in /srv/llstack/sites/*/conf/redis.conf /srv/llstack/sites/*/redis; do
            [ -e "$p" ] && restorecon -RF "$p" || :
        done
    fi
fi
%systemd_post llstack-priv.socket llstack-priv.service llstack.service
# Bootstrap MariaDB unix_socket management grant for unprivileged llstack user when MariaDB is already active.
if command -v mariadb >/dev/null 2>&1 && systemctl is-active --quiet mariadb.service 2>/dev/null; then
    mariadb -e "CREATE USER IF NOT EXISTS 'llstack'@'localhost' IDENTIFIED VIA unix_socket; GRANT ALL PRIVILEGES ON *.* TO 'llstack'@'localhost' WITH GRANT OPTION; FLUSH PRIVILEGES;" >/dev/null 2>&1 || :
fi

%preun
%systemd_preun llstack.service llstack-priv.service llstack-priv.socket

%postun
%systemd_postun_with_restart llstack-priv.service llstack.service

%post selinux
if ! semodule -n -s %{selinuxtype} -X 200 -i %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2; then
    echo "ERROR: llstack SELinux policy install failed" >&2
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        exit 1
    fi
fi
if selinuxenabled; then
    load_policy || echo "WARNING: load_policy failed" >&2
    if command -v semanage >/dev/null 2>&1; then
        semanage port -a -t llstack_node_port_t -p tcp 29000-29999 2>/dev/null \
            || semanage port -m -t llstack_node_port_t -p tcp 29000-29999 2>/dev/null \
            || echo "WARNING: failed to register llstack_node_port_t 29000-29999" >&2
    fi
    for p in %{_bindir}/llstack %{_bindir}/llstack-priv %{_sysconfdir}/llstack \
             %{_sharedstatedir}/llstack %{_sharedstatedir}/llstack-priv \
             %{_localstatedir}/log/llstack %{_localstatedir}/log/llstack-priv \
             /srv/llstack/acme /run/llstack; do
        if [ -e "$p" ]; then
            restorecon -R "$p" || echo "WARNING: restorecon failed on $p" >&2
        fi
    done
    if [ "$1" -eq 1 ] && [ -e /srv/llstack ]; then
        restorecon -R /srv/llstack || echo "WARNING: restorecon failed on /srv/llstack" >&2
    elif [ -d /srv/llstack/sites ]; then
        # On policy upgrade, relabel lightweight per-site Redis conf/data paths without walking large site web roots.
        for p in /srv/llstack/sites/*/conf/redis.conf /srv/llstack/sites/*/redis; do
            [ -e "$p" ] && restorecon -RF "$p" || :
        done
    fi
fi

%postun selinux
if [ $1 -eq 0 ]; then
    if command -v semanage >/dev/null 2>&1; then
        semanage port -d -t llstack_node_port_t -p tcp 29000-29999 2>/dev/null || :
    fi
    semodule -n -s %{selinuxtype} -X 200 -r %{modulename} || echo "WARNING: llstack SELinux policy removal failed" >&2
    if selinuxenabled; then
        load_policy || :
        restorecon -R \
            %{_bindir}/llstack \
            %{_bindir}/llstack-priv \
            %{_sysconfdir}/llstack \
            %{_sharedstatedir}/llstack \
            %{_sharedstatedir}/llstack-priv \
            %{_localstatedir}/log/llstack \
            %{_localstatedir}/log/llstack-priv \
            /srv/llstack/backups \
            /srv/llstack/acme \
            /run/llstack || :
        if [ -d /srv/llstack/sites ]; then
            for p in /srv/llstack/sites/*/conf/redis.conf /srv/llstack/sites/*/redis; do
                [ -e "$p" ] && restorecon -RF "$p" || :
            done
        fi
    fi
fi

%files
%license LICENSE THIRD_PARTY_NOTICES.md
%attr(0755,root,root) %{_bindir}/llstack
%attr(0755,root,root) %{_bindir}/llstack-priv
%{_bindir}/llstack-ctl
%dir %attr(0750,root,llstack) %{_sysconfdir}/llstack
%config(noreplace) %attr(0640,root,llstack) %{_sysconfdir}/llstack/llstack.yaml
%dir %attr(0750,llstack,llstack) %{_sharedstatedir}/llstack
%dir %attr(0700,root,root) %{_sharedstatedir}/llstack-priv
%dir %attr(0700,root,root) %{_sharedstatedir}/llstack-priv/stage
%dir %attr(0700,root,root) %{_sharedstatedir}/llstack-priv/upgrades
%dir %attr(0700,root,root) %{_sharedstatedir}/llstack-priv/upgrades/prev-rpms
%dir %attr(0750,llstack,llstack) %{_localstatedir}/log/llstack
%dir %attr(0750,root,llstack) %{_localstatedir}/log/llstack-priv
%dir %attr(0755,root,root) /srv/llstack
%dir %attr(0755,root,root) /srv/llstack/sites
%dir %attr(0750,llstack,llstack) /srv/llstack/backups
%dir %attr(0755,llstack,llstack) /srv/llstack/acme
%{_unitdir}/llstack.slice
%{_unitdir}/llstack-site.slice
%{_unitdir}/llstack.service
%{_unitdir}/llstack-priv.socket
%{_unitdir}/llstack-priv.service
%{_unitdir}/llstack-lsphp@.service
%{_unitdir}/llstack-upgrade.service
%{_tmpfilesdir}/llstack.conf
%{_sysusersdir}/llstack.conf

%files selinux
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%changelog
* Tue Dec 15 2026 LLStack Project <maintainers@web-casa.dev> - 2.0.0-4
- M4: WordPress Toolkit & Wordfence CVE scanner, 5-service 6-tier Optimizer, Ed25519 signed backups + restore rehearsal + external audit checkpoints, Apache confconv sandbox, and Redis SELinux relabel upgrade fix
* Tue Dec 15 2026 LLStack Project <maintainers@web-casa.dev> - 2.0.0-2
- M3: Add xfsprogs dual quota support, EL10/aarch64 matrix, systemd slice Cron/Node.js, multi-engine DB + read-only SQL, and per-site Valkey/Redis SELinux policy
* Tue Dec 15 2026 LLStack Project <maintainers@web-casa.dev> - 2.0.0-1
- Initial EL9/EL10 v2.0.0 vertical slice package with LiteHTTPD, per-site systemd slices, REMI LSAPI workers, and SELinux policy

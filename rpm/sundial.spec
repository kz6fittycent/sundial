# Fedora RPM, published on GitHub Releases. Build: tools/rpm-build.sh (Fedora LXD
# container). Source0 is the tarball from tools/deb-source.sh: the source tree plus
# vendor/ with every Rust crate, so the build needs no network.
%global debug_package %{nil}

Name:           sundial
Version:        0.3.2
Release:        1%{?dist}
Summary:        Screen time limits for Linux desktop accounts
License:        GPL-3.0-or-later
URL:            https://github.com/kz6fittycent/sundial
Source0:        %{name}_%{version}.orig.tar.xz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  gtk4-devel
BuildRequires:  pkgconf-pkg-config
BuildRequires:  systemd-rpm-macros
Requires:       pam
Requires:       systemd
Requires(post): shadow-utils
Suggests:       geoclue2

%description
Sundial limits how long a kid's desktop account can be used: a session of
active use, then a break, inside allowed hours per weekday. A countdown gives
time to save a game before the session ends, and signing in during a break is
refused at the login screen.

Parents can add time, lock, change hours and see what was used from Sundial
Server, on the home network or from anywhere. Works on GNOME, KDE Plasma,
Cinnamon, MATE and Xfce. Only accounts in the sundial-managed group are limited.

%prep
%autosetup -n %{name}-%{version}

%build
export CARGO_HOME=$PWD/.cargo-home
mkdir -p "$CARGO_HOME"
sed "s|^directory = \"vendor\"|directory = \"$PWD/vendor\"|" .cargo-vendor.toml > "$CARGO_HOME/config.toml"
cargo build --release --offline --locked -p sundial -p sundial-agent

%check
export CARGO_HOME=$PWD/.cargo-home
cargo test --release --offline --locked -p sundial-core -p sundial

%install
EXT=sundial@kz6fittycent.github.io
install -D -m 0755 target/release/sundial %{buildroot}%{_bindir}/sundial
install -D -m 0755 target/release/sundial-agent %{buildroot}%{_bindir}/sundial-agent
install -d %{buildroot}%{_sysconfdir}/xdg/autostart %{buildroot}%{_datadir}/applications %{buildroot}%{_unitdir}
sed 's|^Exec=.*|Exec=%{_bindir}/sundial-agent|' packaging/sundial-agent.desktop \
	> %{buildroot}%{_sysconfdir}/xdg/autostart/sundial-agent.desktop
sed 's|^Exec=.*|Exec=%{_bindir}/sundial-agent|' packaging/io.github.kz6fittycent.Sundial.desktop \
	> %{buildroot}%{_datadir}/applications/io.github.kz6fittycent.Sundial.desktop
sed 's|/usr/local/bin/sundial|%{_bindir}/sundial|' packaging/sundial.service > %{buildroot}%{_unitdir}/sundial.service
install -D -m 0644 -t %{buildroot}%{_datadir}/gnome-shell/extensions/$EXT \
	packaging/gnome-extension/$EXT/metadata.json packaging/gnome-extension/$EXT/extension.js
install -D -m 0644 packaging/config.example.toml %{buildroot}%{_datadir}/sundial/config.example.toml
install -D -m 0644 packaging/setup.sh %{buildroot}%{_datadir}/sundial/setup.sh

%post
getent group sundial-managed >/dev/null || groupadd --system sundial-managed
if [ ! -e %{_sysconfdir}/sundial/config.toml ]; then
	install -d -m 0755 %{_sysconfdir}/sundial
	install -m 0644 %{_datadir}/sundial/config.example.toml %{_sysconfdir}/sundial/config.toml
fi
# Login check: marked lines in each display manager's PAM file (only for the
# sundial-managed group). Same code as the snap; it replaces the lines on upgrade.
. %{_datadir}/sundial/setup.sh
BIN=%{_bindir}/sundial  # setup.sh defaults to the snap's static copy
install_pam
if [ "$1" -eq 1 ]; then
	systemctl enable --now sundial.service >/dev/null 2>&1 || :
fi

%preun
# Take the login check out of PAM before its program goes away, or managed
# accounts could not sign in.
if [ "$1" -eq 0 ]; then
	. %{_datadir}/sundial/setup.sh
	BIN=%{_bindir}/sundial
	remove_pam
fi
%systemd_preun sundial.service

%postun
%systemd_postun_with_restart sundial.service
if [ "$1" -eq 0 ]; then
	# Written by the daemon when a parent turns location on.
	rm -f %{_sysconfdir}/geoclue/conf.d/90-sundial.conf
fi

%files
%license LICENSE
%doc README.md
%{_bindir}/sundial
%{_bindir}/sundial-agent
%{_unitdir}/sundial.service
%config(noreplace) %{_sysconfdir}/xdg/autostart/sundial-agent.desktop
%{_datadir}/applications/io.github.kz6fittycent.Sundial.desktop
%{_datadir}/gnome-shell/extensions/sundial@kz6fittycent.github.io/
%{_datadir}/sundial/

%changelog
* Thu Dec 10 2026 kz6fittycent <jimmy.tigert@gmail.com> - 0.3.2-1
- First RPM release.

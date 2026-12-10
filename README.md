# Sundial

Screen time limits for Linux desktop accounts. Sundial is aimed at a family computer: a child's account gets
a set amount of active use, then a break, inside allowed hours. A countdown gives them time to save a game
before the session ends. Parents can change things from a phone on the home network.

- **Session and break cycle**: for example 1 hour of use, then a 2 hour break. Only *active* time counts:
  unlocked, in front, and not idle. Locking the screen or walking away pauses the clock, and being away for
  a full break's length refills the session.
- **Allowed hours** per weekday, for example 08:00–20:00 Sunday to Thursday and 08:00–22:00 Friday and Saturday.
- **Countdown**: a window and an urgent notification 5 minutes before time runs out (configurable), shown
  again at the last minute. There's a heads-up at 15 minutes and a "time left" notice at sign-in.
- **Enforced by a root daemon**, not by the child's session. When time is up the session is logged out
  (or locked, if you prefer). Signing in during a break or outside allowed hours is refused at the login
  screen, with the reason and the time they can come back.
- **Parent web page** over HTTPS on the LAN, with Sundial's own parent logins. From it you can give
  +15/+30/+60 minutes, take 15 minutes away, end a break or reset the session, allow use until a set time,
  or lock now or in 5 minutes (until a time or tomorrow morning). You can also change each day's start and
  stop times and the session, break and countdown lengths.
  Beside each account's name is a chart of active time per day (last 14 days) or per week (last 8 weeks,
  Sunday to Saturday), with today's or this week's total and the average.
- **Activity**: what's in front and for how long, per day. Games like Minecraft are recognized by their
  window, and YouTube, Netflix, Twitch, Disney+ and other sites by the browser tab. The top video and page
  titles are kept, along with a 7-day summary. The agent reads the focused window on GNOME, Plasma,
  Cinnamon, MATE and Xfce; the page warns if tracking stops (extension turned off, agent closed).
- **CLI** for the same overrides over SSH: `sudo sundial grant kid 30`.
- **[Sundial Server](https://github.com/kz6fittycent/sundial-server)** (optional, self-hosted): manage the
  computer from anywhere, with several computers and parents, two-factor sign-in and location. The computer
  connects out to it, and its limits keep working when the server can't be reached.

## Screenshots

The accounts and activity shown are made up.

| Parent page | On a phone, dark mode |
|---|---|
| <img src="docs/images/dashboard.png" width="460" alt="Parent page: time left, usage chart, override buttons and today's activity"> | <img src="docs/images/phone-dark.png" width="260" alt="The parent page on a phone in dark mode"> |

What the child sees before time runs out:

<img src="docs/images/countdown.png" width="422" alt="Countdown window: 4:15 left, save your game or work now">

More in the [wiki](https://github.com/kz6fittycent/sundial/wiki).

## Desktops

Limits, logout and the login check rely only on systemd-logind and PAM, so they work on any desktop.
The agent (countdown, idle and activity) knows these desktops:

| Desktop | Which window is in front | Idle | Screen locked |
|---|---|---|---|
| GNOME (Wayland or X11) | Sundial GNOME Shell extension | GNOME tells logind; Mutter idle monitor | logind, GNOME screensaver |
| KDE Plasma (Wayland or X11) | a KWin script the agent loads at sign-in | `org.freedesktop.ScreenSaver` idle time | logind, Plasma screen locker |
| Cinnamon, MATE, Xfce (X11) | X11 active window (EWMH) | X11 screensaver extension | logind, the desktop's screensaver |
| any other X11 session | X11 active window | X11 screensaver extension | logind |

Idle means no keyboard or mouse for `idle_minutes` (default 5) with no media playing, so watching a video
isn't mistaken for walking away. The countdown window needs GTK 4.

## How it works

```
 child's desktop session                       root
┌────────────────────────┐   status    ┌──────────────────────────┐   loginctl
│ sundial-agent (GTK 4)  │◀────────────│ sundial daemon           │──────────▶ systemd-logind
│ notices + countdown    │ agent.sock  │ counts active time,      │  sessions, idle/lock hints,
└────────────────────────┘             │ enforces, keeps state    │  terminate / lock
                                       │                          │
 login screen (PAM)                    │  /etc/sundial/config.toml│
┌────────────────────────┐ reads files │  /var/lib/sundial/state  │
│ sundial check-login    │────────────▶│                          │◀── https://host:8461 (parents)
└────────────────────────┘             └──────────────────────────┘◀── sudo sundial … (admin.sock)
```

- Every 5 seconds the daemon asks logind for the managed accounts' sessions. Time counts while a session is
  active (in the foreground), not locked, and not idle. GNOME reports idle after its blank-screen delay,
  5 minutes by default.
- For activity, the agent finds the focused window's app and title every 5 seconds (see the table above)
  and passes it to the daemon, which counts it only while the session is in use. On GNOME the Sundial Shell
  extension answers `GetFocus()` on the session bus; the agent turns it back on if it gets disabled, and a
  newly installed extension loads at the next sign-in. On Plasma the agent loads a small KWin script that
  calls it back on every window change.
- The agent only displays what the daemon sends. Killing it doesn't lift any limit; the daemon falls back to
  plain desktop notifications for the countdown.
- The login check runs only for accounts in the `sundial-managed` group (the daemon adds configured accounts
  to it). It reads the config and state files directly, so it still works if the daemon is down. Every
  other account skips it, so a broken Sundial can't lock a parent out.
- Suspend doesn't count as use (the daemon measures with the monotonic clock). Standard accounts can't change
  the system clock.

## Install

Packages are on the [releases page](https://github.com/kz6fittycent/sundial/releases):

- **Ubuntu 26.04**: from the PPA, so updates come with the system's:
  `sudo add-apt-repository ppa:jimmy-tigert/sundial && sudo apt install sundial`
  (or the release's `.deb`: `sudo apt install ./sundial_*.deb`)
- **Fedora 45**: the release's `.rpm`: `sudo dnf install ./sundial-*.rpm`
- **Other distros**: the release's snap, which needs classic confinement because Sundial hooks into
  sign-in. It isn't in the Snap Store yet, so it doesn't update itself:
  `sudo snap install --dangerous --classic ./sundial_*.snap`

The `.deb` and `.rpm` put the login check, the agent autostart entry, the GNOME Shell extension and the
`sundial` service in place, and take the login check out first on removal. Purging the `.deb` also deletes
`/etc/sundial` and `/var/lib/sundial`. Then, with any of them:

```sh
sudoedit /etc/sundial/config.toml      # set the account name and hours
sudo sundial check-config              # prints each day's window
sudo systemctl restart sundial    # snap: sudo snap restart sundial
sudo sundial passwd mom                # parent login for the web page
sudo sundial passwd dad
```

With the snap, installing adds the login check, the agent autostart entry and the GNOME Shell extension;
removing the snap takes them out again. `/etc/sundial`, `/var/lib/sundial` and the `sundial-managed` group are kept, so a
reinstall keeps parent logins and history. The daemon runs as the `sundial.daemon` service
(`sudo snap logs sundial`).

In the snap, the login check is a static copy of `sundial` at `/usr/local/sbin/sundial-check-login`, so signing in never
depends on the snap being mounted, and SELinux lets the display manager run it. Where it hooks in:

- **Debian, Ubuntu and derivatives**: a `pam-auth-update` profile, which covers every kind of login.
- **Everything else** (Fedora, openSUSE, Arch, ...): two lines between `# sundial begin` / `# sundial end`
  in each display manager's PAM file (`gdm-password`, `gdm-autologin`, `sddm`, `lightdm`, ...). Where the
  file only exists in `/usr/lib/pam.d` (Fedora 45), a copy with the lines goes in `/etc/pam.d` and is deleted
  on removal; snap updates recopy it, picking up the distro's changes. Console and SSH logins aren't
  refused there; the daemon ends them after a 1 minute notice.

Tested on Ubuntu 26.04 and Fedora 45 (SELinux labels applied, no denials).

### From source

Build (Rust 1.93+, GTK 4 development files):

```sh
sudo apt install libgtk-4-dev
cargo build --release
```

Install on the child's computer as root:

```sh
mkdir dist && cp -r target/release/sundial target/release/sundial-agent packaging/* dist/
sudo dist/install.sh
sudoedit /etc/sundial/config.toml
sudo systemctl restart sundial
```

`install.sh` puts the binaries in `/usr/local/bin`, then installs the systemd unit, the agent autostart entry,
the GNOME Shell extension (`/usr/share/gnome-shell/extensions/sundial@kz6fittycent.github.io`) and the
`pam-auth-update` profile. `uninstall.sh` removes them; `PURGE=1` also removes the config, state and group.
Don't mix the two: run `uninstall.sh` before installing the snap.

Build the snap with `snapcraft pack`.

## Configuration

`/etc/sundial/config.toml`, reloaded automatically when it changes:

```toml
[web]
enabled = true
listen = "0.0.0.0:8461"

[[user]]
name = "kid"
session_minutes = 60     # active minutes before a break; 0 = no session limit
break_minutes = 120
warn_minutes = 5         # countdown length
action = "logout"        # or "lock"
track_activity = true    # record which app/site is in front
idle_minutes = 5         # no input this long (and no media playing) = not counted

[user.schedule]          # mon..sun, or default; "none" = no access that day
default = "08:00-20:00"
fri = "08:00-22:00"
sat = "08:00-22:00"
```

Add more `[[user]]` blocks for more accounts. Windows can't cross midnight; use `24:00` for the end of a day.

Name more activities (checked before the built-in ones). Each pattern is a case-insensitive substring of the
focused app's id, name or window title:

```toml
[[activity]]
name = "Roblox"
match = ["sober", "roblox"]
```

Saving from the web page's "Hours & limits" rewrites that account's block. Comments elsewhere in the file stay;
a comment inside the replaced `[user.schedule]` table does not. The previous file is kept as `config.toml.bak`.

## Parent web page

Open `https://<computer>:8461/` and bookmark it. The certificate is self-signed, so the browser warns
once. To check you've reached the right machine, compare the fingerprint with the one in
`journalctl -u sundial` (snap: `sudo snap logs sundial -n 50`). Sign-ins last 30 days. After 5 wrong passwords from one address, that address waits
15 minutes. Remove a login with `sudo sundial passwd NAME --delete`; this also signs it out.

If the computer runs a firewall, allow the port from your LAN, for example
`sudo ufw allow from 192.168.1.0/24 to any port 8461 proto tcp`.

## Command line

```
sudo sundial status                     # time left, breaks, sessions, recent events
sudo sundial grant kid 30               # +30 min on top of what's left (beats breaks and hours)
sudo sundial take kid 15                # 15 min less (the countdown is always left)
sudo sundial end-break kid              # fresh session now
sudo sundial allow-until kid 21:30
sudo sundial lock kid                   # 5 min countdown, locked until tomorrow's start
sudo sundial lock kid --now --until 18:00
sudo sundial clear kid                  # drop parent overrides
sudo sundial pair ADDRESS CODE          # connect to a Sundial Server (code from its Computers tab)
sudo sundial unpair                     # disconnect; limits stay in force
```

`status` also shows what's in front now and today's activity totals.

## Rules in detail

- Extra time from a parent is added to whatever is left, and it overrides breaks and allowed hours until it
  runs out. Time used during it still counts. If the session is used up by the end, the break starts then.
- A break that would end after the day's allowed hours lasts until the next morning's start.
- If a session appears while the account is blocked (an SSH login, or a parent's "lock now"), it gets a
  1 minute notice before it is ended.
- Activity time is focused-window time while the session is in use. A video playing in a background tab
  while a game is in front counts as the game.
- Activity records window titles of the managed account, kept for 14 days in `/var/lib/sundial/state.json`
  (root only). Turn it off per account with `track_activity = false`.
- Parent actions and enforcement are logged to the journal (`journalctl -u sundial`) and shown on the page.

## Releasing

`devbox tools/bump_version.sh` (or plain `tools/bump_version.sh` with Rust installed; it updates Cargo.toml,
Cargo.lock and the snap's version), commit and push to master. The Packages workflow then builds the `.deb`
(Ubuntu 26.04), `.rpm` (Fedora 45) and snap, publishes GitHub release vX.Y.Z and uploads the source package to
`ppa:jimmy-tigert/sundial`. Every other push to master builds and signs them as a dry run, publishing nothing.
`rust-version` (1.93, Ubuntu 26.04's Rust) keeps `cargo update` within what the PPA can build.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

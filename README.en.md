# Easy Tunnel

**WireGuard VPN only for the programs you choose — the rest of your computer
stays on your normal connection.**

[Versão em português](README.md)

> **Notice:** this is a **personal-use** project, published as-is, with no
> promise of support, updates, or compatibility with your distribution.
> Use at your own risk.

## What it does

Import a WireGuard configuration file (`.conf`, e.g. exported from NordVPN),
choose which programs should use the VPN, and create shortcuts for them.
When launched from its shortcut, a program is born inside an isolated
tunnel: it only sees the VPN, with the VPN's exit IP. Everything else on the
system — browser, games, updates — stays on your normal connection.

Features:

- Import one or many `.conf` files (files or a whole folder) into the
  protected **profile vault**, with details for each profile: endpoint,
  address, DNS, routes, MTU, keepalive, validity
- Visual indicator of the active profile and one-click server switching
- Tunnel DNS choice: the profile's, a well-known public one
  (Cloudflare, Quad9, Google), or manual
- **Enable IPv6 in the tunnel** toggle (off by default): off, the
  tunnel stays IPv4-only; on, IPv6 only comes in if the profile has an
  IPv6 address
- Public IP without VPN and tunnel exit IP side by side
- Program list with `Program (VPN)` shortcuts in the application menu,
  using each program's own icon
- Export profile information as JSON, CSV, or TXT
  (**key-free**: `PrivateKey` and `PresharedKey` are never shown or exported)

## New to Linux? Start here

No mystery, it goes like this:

1. You add a program to the list (for example, Discord) and click
   **Create shortcut (VPN)**.
2. A new shortcut appears in the application menu, named
   **Discord (VPN)** — same icon, just with "(VPN)" beside it.
   The regular Discord shortcut still exists and opens without VPN, as
   always.
3. When you open the new shortcut, the system asks for your **password**.
   That is normal and expected: creating the separate network "room" and
   putting the program inside it is an operation Linux only allows with
   administrator permission. The password only opens that door — the
   program itself runs as your normal user, with no administrator power,
   and nothing is installed or changed on the system at that moment.
4. Done: that Discord window is using the VPN. Everything else on the
   computer is not.

If you close the program and open it again from the shortcut, the password
is asked again. That is expected behavior, not an error.

## Profile vault: your key does not sit in a stray folder

When you import a `.conf`, Easy Tunnel copies the profile into the vault at
`/etc/wireguard/profiles`: directory mode `700`, files mode `600`, all owned
by root. The graphical interface runs as your normal user and **never reads
the keys** of stored profiles — it only receives secret-free metadata
(endpoint, address, DNS, routes, validity) from a helper authorized via
`pkexec`. Importing, listing, activating, and removing vault profiles ask
for your password; opening the app does not (the list opens from a local
metadata-only cache).

After importing, **you can safely delete the original `.conf` file**: the
key no longer needs to sit in a downloads folder or some partition, exposed
to anyone poking around. If you already have profiles stored the old way
(by file path), the GUI offers to import them into the vault on first launch
after updating.

The honest limit: anyone with root or sudo on the machine can still read the
vault — that is how Linux permissions work. The vault protects against other
users and programs running as your user, not against the machine's own
administrator. That is also why there is no home-grown encryption: if the
app could read profiles on its own without a password, the decryption key
would have to live somewhere reachable, and it would only be obfuscation.

## Compatible VPNs and the `.conf` files

Works with any VPN that provides WireGuard configurations — for example
NordVPN, Mullvad, Proton VPN, IVPN, AirVPN, or your own WireGuard server.
You need your provider's `.conf` files: they are generated/downloaded from
your account area on the provider's website (usually under manual setup or
WireGuard settings). Download one file per server you want to use and import
them all at once in the GUI.

## How it works (the method)

No tricks: Easy Tunnel combines **WireGuard** — the modern VPN protocol
that runs inside the Linux kernel itself, fast and lean — with **network
namespaces**, a native kernel feature, the same technology used on servers
to isolate programs from each other. Any provider that exports WireGuard
configurations works: NordVPN, Mullvad, Proton VPN, your own server, etc.

1. A systemd service creates a separate network namespace (a little network
   room) and puts a single interface inside it: WireGuard connected to the
   VPN server.
2. That namespace's default route and DNS point only at the tunnel.
3. When you open a program from its shortcut, it is launched **inside** that
   namespace, as your normal user. For it, the VPN is the only internet
   there is.
4. If the tunnel drops, the program simply has **no internet** — it never
   leaks to your real IP. The kill switch is structural: there is no other
   way out.

Implementation details:

- The WireGuard interface is created in the main namespace (so the UDP
  socket can reach the endpoint) and then moved into the isolated namespace.
- The active profile lives at `/etc/wireguard/wg-discord.conf`, mode `600`,
  owned by root. Imported profiles live in the vault
  `/etc/wireguard/profiles` (directory `700`, files `600`, root). The GUI
  never displays or reads keys; vault activation/removal is always by
  profile name, never by arbitrary path, and traversal names or symlinks
  are refused.
- IPv6 in the tunnel is opt-in via the GUI's **Enable IPv6 in the
  tunnel** toggle (off by default, stored in
  `/etc/wireguard/wg-discord.ipv6`, mode `600`, root-owned, so the service
  comes up the same way at boot). Off, the namespace stays IPv4-only even
  if the profile has IPv6: IPv6 address, routes, and DNS are ignored. On,
  IPv6 only works if the profile has an IPv6 address — without one, no
  phantom `::/0` route and no leak. Changing the toggle applies on the
  next profile activation.
- Root is used only to open the namespace (via `pkexec`); the program itself
  always runs as your user.
- One tunnel at a time: switching profiles restarts the namespace
  connection, and programs open inside it lose connectivity (close them
  first).

Known limitations:

- No automatic failover between servers: switching is manual, one click.
- Providers without port forwarding (such as NordVPN) limit torrent client
  use: it works, but with no incoming connections.
- A password prompt on every program launch (that is `pkexec` opening the
  namespace).

## Requirements

- Linux with systemd (tested on CachyOS/Arch, KDE Plasma, Wayland)
- `wireguard-tools`, `iproute2`, `python-pyqt6`, `polkit`, `curl`
- A WireGuard `.conf` file from your VPN provider

## Installation

```bash
sudo bash install-easy-tunnel.sh
```

The installer checks dependencies (asking before installing anything
missing) and sets up the service, helper, launcher, and the
**Easy Tunnel** entry in the application menu.

Then: open Easy Tunnel, import your `.conf` files, activate a profile,
add programs, and create shortcuts.

## Languages

The interface follows the system language: Brazilian Portuguese on
Portuguese systems, English otherwise (force it with
`EASY_TUNNEL_LANG=en` or `pt`). Translations live in
[`locales/`](locales/) — to add a language, copy `locales/pt-BR.json`,
translate the values, and open a pull request. See
[`locales/README.md`](locales/README.md).

## License

MIT — see [LICENSE](LICENSE).

# Sonic Network Manager Release Notes

SonicDE's network applet and settings for connecting to Wi-Fi, wired networks, VPNs and mobile broadband.

## Unreleased

- The Networks widget and the Wi-Fi & Networking settings now work on FreeBSD, through SonicDE's own network service. You can use wired networks (automatic or fixed addresses, IPv6), join Wi-Fi networks, share your connection as a Wi-Fi hotspot, and watch each connection's traffic graph.
- On FreeBSD, the networks your system already sets up in `rc.conf` and `wpa_supplicant.conf` show up in the widget, and changes made with GhostBSD's network tool or by hand appear straight away.
- On FreeBSD, an administrator can turn on a check that tells you when a network has no internet access or wants you to log in on a web page first.
- Behind the scenes: the settings pages' automated tests open them in SonicDE's own settings window, never another desktop's.

## 6.8.2 (2026-11-10)

No SonicDE-specific changes in this release; it brings the package up to date with upstream.

## 6.8.0 (2026-10-20)

- Behind the scenes: updated to build against SonicDE 6.8.0 and a version number update.

## 6.7.5 (2026-09-12)

- Behind the scenes: version number update.

## 6.7.4 (2026-08-04)

- Behind the scenes: shared code formatting settings.

## 6.7.3 (2026-07-14)

- Behind the scenes: improved code formatting and developer tooling.

## 6.7.2 (2026-06-30)

No SonicDE-specific changes in this release; it brings the package up to date with upstream.

## 6.7.1 (2026-06-23)

No SonicDE-specific changes in this release; it brings the package up to date with upstream.

## 6.7.0 (2026-06-20)

No SonicDE-specific changes in this release; it brings the package up to date with upstream.

## 6.6.5 (2026-05-12)

- Your choice of where network passwords are saved is now always respected, even when SonicDE is started from a live image.

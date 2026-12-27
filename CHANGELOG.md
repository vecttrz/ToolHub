# Changelog

All notable changes to RustTime are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-23

### Added
- Schedule a Windows shutdown or restart by hours and minutes.
- Cancel the pending operation and a "disable automatic shutdown" mode.
- Countdown and status for every operation.
- Computer information: manufacturer, model, and BIOS/motherboard date.
- Physical disk information: type, capacity, total power-on hours and power-cycle (start) count (S.M.A.R.T.).
- Battery information: consumed cycles, current charge, and health.
- Local network scanner: on-demand **Scan network** button with separate tables for Windows, Android, and iOS devices (hostname, IP address, and MAC address), plus an optional "Other devices" table.
- Button to restart the application as administrator when S.M.A.R.T. is unavailable.
- Centered layout with a non-maximizable window; the application starts maximized and scrolls if the content exceeds the window height.
- Automatic language detection: Spanish when Windows is set to Spanish, English otherwise.
- Application icon embedded in the executable and the window.
- Credits: vecttrz · 2026.
- Release artifacts: installer (Inno Setup) and portable version (ZIP).

[0.1.0]: https://github.com/vecttrz/RustTime/releases/tag/v0.1.0

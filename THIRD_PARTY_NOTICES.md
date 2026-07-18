# Third-Party Notices

NetSniffer Lite's own source code is licensed under GPL-2.0-only. Third-party
components remain under their respective licenses.

## Runtime dependencies

- Scapy 2.6.1: GPL-2.0-only. The project license matches Scapy's license for
  source distribution. Scapy itself is not relicensed by this repository.
- PySide6 6.11.1 and Qt for Python: LGPL-3.0-only or GPL-3.0-only for the
  community distribution, with commercial licensing also available from Qt.
- Npcap: installed separately by the user on Windows and not redistributed by
  this repository.

The community PySide6 licenses and Scapy's GPL-2.0-only license do not provide
a common license for a combined redistributed binary. The checked-in source
and packaging script may be used for private classroom verification, but a
bundle containing both dependency families must not be publicly redistributed
without a compatible Qt commercial license or a redesigned dependency boundary
followed by a fresh license review.

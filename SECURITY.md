# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting
("Security" tab -> "Report a vulnerability") on
https://github.com/thanhan92f1/libvirt-audit instead of opening a public issue.
You can expect a first answer within a week.

## Scope and design notes

1. libvirt-audit only opens read-only libvirt connections and does not change
   anything on the audited host.
2. Read-only connections never receive secrets such as VNC/SPICE passwords,
   so the tool cannot leak them in its output.
3. Reports contain host names, domain names, disk paths and MAC addresses.
   Treat JSON and text output as internal data when you store or share it.
4. Domain XML is parsed with the standard library `xml.etree` module. The XML
   comes from the libvirt daemon you connect to; only connect to hosts you
   trust.

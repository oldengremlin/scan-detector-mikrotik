# scan-detector-mikrotik: uninstall, IPv6
# Remove the previous version (dynamic level*/scan entries are kept).
/ipv6 firewall filter remove [find where comment~"^scandet:"]
/ipv6 firewall raw remove [find where comment~"^scandet:"]
/ipv6 firewall address-list remove [find where comment~"^scandet:"]
# Dynamic ladder entries as well.
/ipv6 firewall address-list remove [find where list~"^scandet-(level|scan)"]

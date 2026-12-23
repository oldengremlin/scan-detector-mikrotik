# scan-detector-mikrotik: uninstall, IPv4
# Remove the previous version (dynamic level*/scan entries are kept).
/ip firewall filter remove [find where comment~"^scandet:"]
/ip firewall raw remove [find where comment~"^scandet:"]
/ip firewall address-list remove [find where comment~"^scandet:"]
# Dynamic ladder entries as well.
/ip firewall address-list remove [find where list~"^scandet-(level|scan)"]

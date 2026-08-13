# dhcp-vendorclass is re-evaluated on REBINDING

A client with a guest lease can send one REBINDING DHCPREQUEST with Option 60 set to another class. dnsmasq ACKs, keeps the IP, and applies that class's options.

Kea and dhcpd NAK the same packet.

See `attacker_client.py`.

**Expected:** NAK (or ignore class) when the class does not match the lease's pool.
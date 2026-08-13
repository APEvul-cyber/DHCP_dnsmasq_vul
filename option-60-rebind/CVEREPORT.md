# dnsmasq: REBINDING with a new Option 60 changes pool options

**Affected:** dnsmasq 2.90 (Alpine 3.19), `dhcp-vendorclass` pools.  
**CWE:** CWE-863

ISC Kea 2.4.1 and ISC dhcpd 4.4.3-P1 NAK a REBINDING request whose vendor class maps to another pool. dnsmasq ACKs it, keeps the same IP, and applies the other pool's DNS/domain/routes.

A guest lease can pick up corp-pool options with one DHCPREQUEST. No DISCOVER/OFFER, no new address.

Full DORA with a forged Option 60 works on all three servers (unauthenticated DHCP). The extra bug is the single-packet reclass on an existing lease.

## Reproduce

Guest pool vs corp pool keyed by Option 60 `CORP-LAPTOP`. See `attacker_client.py` / `run_poc.sh`.

1. DORA, no Option 60 → guest IP + guest DNS/domain.
2. REBINDING, same `ciaddr`, Option 60 = `CORP-LAPTOP`.
3. dnsmasq: ACK, same IP, corp DNS/domain. Kea/dhcpd: NAK.

## Fix

Do not re-run vendor-class pool selection on REBINDING. If the class no longer matches the lease's pool, NAK. Optionally pin class to MAC/client-id.

## References

- RFC 2131 §4.3.2, RFC 2132 §9.13
- https://github.com/APEvul-cyber/DHCP_dnsmasq_vul/tree/main/option-60-rebind
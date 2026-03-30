# dnsmasq: Silent Pool Reclassification via Forged DHCP Option 60

## 1. Summary

dnsmasq re-evaluates Option 60 (Vendor Class Identifier, RFC 2132 §9.13) on a REBINDING DHCPREQUEST and silently applies a different pool's configuration to an existing lease. This allows an attacker holding a guest-pool lease to obtain privileged network configuration (DNS, domain, routes) without releasing the lease or performing a full DORA exchange.

This behavior is unique to dnsmasq. Under identical configuration, both ISC Kea and ISC dhcpd respond with DHCPNAK when a REBINDING request carries a vendor class that maps to a different pool, preventing the reclassification.

## 2. Affected Software

| Software | Version Tested | Behavior |
|----------|---------------|----------|
| **dnsmasq** | 2.90 (Alpine 3.19) | Re-evaluates vendor class on REBINDING, silently applies different pool options |
| ISC Kea | 2.4.1 (Ubuntu 24.04) | NAK on cross-pool REBINDING (correct) |
| ISC dhcpd | 4.4.3-P1 (Ubuntu 22.04) | NAK on cross-pool REBINDING (correct) |

All versions of dnsmasq using `dhcp-vendorclass` for pool segregation are expected to be affected.

## 3. Vulnerability Details

### 3.1 Context

Option 60 (Vendor Class Identifier) is commonly used in enterprise networks to segregate DHCP pools by device type — e.g., VoIP phones, corporate laptops, printers, and guest devices each receive different IP ranges, DNS servers, domain suffixes, and routes based on the Option 60 value they advertise.

### 3.2 Full DORA Bypass (all servers, including dnsmasq)

All three tested servers unconditionally trust the client-supplied Option 60 during a full DORA exchange. An attacker can release a guest lease, then perform a new DHCPDISCOVER with a forged Option 60 (e.g., `CORP-LAPTOP`) and receive the privileged pool configuration. This is a known limitation of unauthenticated DHCP.

### 3.3 dnsmasq-Specific: Single-REQUEST Reclassification

dnsmasq exhibits additional behavior not shared by Kea or dhcpd:

1. Attacker holds a valid guest-pool lease (IP = 10.102.0.208, DNS = 8.8.8.8, domain = guest.external)
2. Attacker sends a single DHCPREQUEST (REBINDING) with:
   - `ciaddr` = 10.102.0.208 (current guest IP)
   - Option 60 = "CORP-LAPTOP"
3. dnsmasq responds with DHCPACK containing:
   - IP = 10.102.0.208 (**same** — no new allocation)
   - DNS = 10.0.0.53 (**changed** to corp pool)
   - domain = corp.internal (**changed** to corp pool)

This means dnsmasq re-evaluates vendor-class tags at renewal time and allows an existing lease's configuration to be silently upgraded to a different pool's parameters.

### 3.4 Why This Matters

The single-REQUEST reclassification:
- Requires only **one packet** — a single DHCPREQUEST, not a full DORA exchange
- Produces no IP address change — no ARP or address conflict
- No DHCPDISCOVER/DHCPOFFER exchange — often the primary target of DHCP monitoring
- Resembles normal lease renewal traffic — low detection probability
- Both Kea and dhcpd correctly reject this with DHCPNAK under the same configuration

## 4. Verified Results

### 4.1 dnsmasq 2.90 — Full Test Output

```
Phase 1 (Guest):  IP=10.102.0.208  DNS=8.8.8.8      Domain=guest.external
Phase 2 (Rebind): IP=10.102.0.208  DNS=10.0.0.53     Domain=corp.internal
Phase 3 (Corp):   IP=10.102.0.108  DNS=10.0.0.53     Domain=corp.internal
```

Phase 2 demonstrates the single-REQUEST reclassification: same IP, changed DNS and domain, from a single REBINDING DHCPREQUEST with forged Option 60.

### 4.2 ISC Kea 2.4.1 — Comparison

```
Phase 1 (Guest):  IP=10.101.0.200  DNS=8.8.8.8      Domain=guest.external
Phase 2 (Rebind): DHCPNAK
Phase 3 (Corp):   IP=10.101.0.100  DNS=10.0.0.53     Domain=corp.internal
```

Kea rejects the cross-pool REBINDING with NAK, requiring a full DORA for pool change.

### 4.3 ISC dhcpd 4.4.3-P1 — Comparison

```
Phase 1 (Guest):  IP=10.103.0.200  DNS=8.8.8.8      Domain=guest.external
Phase 2 (Rebind): DHCPNAK
Phase 3 (Corp):   IP=10.103.0.100  DNS=10.0.0.53     Domain=corp.internal
```

dhcpd also rejects the cross-pool REBINDING with NAK.

## 5. Security Impact

An attacker on a guest VLAN/pool can obtain:
- DNS server of the internal network (enabling zone enumeration)
- Domain search list of the corporate domain (enabling short-name resolution attacks)
- Routes intended for trusted devices
- Boot/TFTP parameters exposing PXE infrastructure

The single-REQUEST variant leaves minimal log footprint: no DHCPDISCOVER/DHCPOFFER, no IP change, only a DHCPREQUEST → DHCPACK pair indistinguishable from routine renewal.

## 6. Suggested Fix

When processing a REBINDING DHCPREQUEST on an existing lease, dnsmasq should not re-evaluate vendor-class tags for pool selection. If the vendor class in the REBINDING request maps to a different pool than the one that originally allocated the lease, dnsmasq should respond with DHCPNAK (consistent with Kea and dhcpd behavior).

Alternatively, provide a configuration option to make client classification "sticky" per MAC/client-id, so that subsequent requests with a different Option 60 are rejected or logged.

## 7. Reproduction

### Configuration

Two pools segregated by `dhcp-vendorclass`:
- Guest pool: 10.102.0.200–250, DNS=8.8.8.8, domain=guest.external
- Corp pool: 10.102.0.100–150, DNS=10.0.0.53, domain=corp.internal, requires Option 60 = "CORP-LAPTOP"

### Steps

```bash
docker compose up -d
bash DHCPDISCOVER_Option_60_Vendor_Class_Identifier_response/run_poc.sh
```

The `attacker_client.py` script (Scapy, Python 3) performs three phases:
1. Normal DORA without Option 60 (guest lease)
2. Single REBINDING DHCPREQUEST with Option 60 = "CORP-LAPTOP" (reclassification attempt)
3. Full DORA with Option 60 = "CORP-LAPTOP" (full bypass)

### Files

| File | Description |
|------|-------------|
| `attacker_client.py` | Scapy-based attack script (3 phases) |
| `run_poc.sh` | Orchestration script |
| `logs/dnsmasq.log` | dnsmasq test output |
| `pcap/dnsmasq.pcap` | Packet capture |

## 8. References

- RFC 2131 — Dynamic Host Configuration Protocol (§4.2, §4.3.2)
- RFC 2132 — DHCP Options and BOOTP Vendor Extensions (§9.13 — Vendor Class Identifier)
- CWE-863 — Incorrect Authorization

## 9. Related Reports

- **This repository**: https://github.com/APEvul-cyber/DHCP_dnsmasq_vul

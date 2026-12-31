# Cisco Config Checker

[![tests](https://github.com/yaseenselemane/cisco-config-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/yaseenselemane/cisco-config-checker/actions/workflows/tests.yml)

A small Python script that reads Cisco router and switch configs, lists weak security settings, and prints the IOS commands to fix each one. It only reads text files and never connects to a device. No packages to install.

There is also a small web page. Run `python -m http.server` in this folder and open http://localhost:8000. It runs the same Python script with [Pyodide](https://pyodide.org) (needs internet to load), and your config never leaves your computer.

## Run it

```
python cisco_check.py samples/weak-switch.txt
```

To check your own device, save the output of `show running-config` to a text file and pass that file. You can pass several files at once.

```
=== samples/weak-switch.txt: 14 findings (6 high, 6 medium, 2 low) ===

3. [HIGH] Telnet is not blocked, so logins can cross the network in clear text
   Where: line vty 0 4
   Fix:
     line vty 0 4
      transport input ssh
```

## What it checks

| Area | Checks |
|---|---|
| Passwords | Missing `enable secret`, users with `password` instead of `secret`, plain-text passwords |
| Remote access | Telnet allowed, login without a password, no `access-class`, SSH version 2 not enforced, sessions that never time out |
| Services | Default SNMP communities, SNMP write access, HTTP server on, no login banner |
| Switch ports | Access ports without port security, trunks on native VLAN 1, active ports with no fixed mode |

## Results on my own labs

I ran it on the configs from my [Packet Tracer labs](https://github.com/yaseenselemane/cisco-packet-tracer-labs):

| Device | High | Medium | Low | Main result |
|---|---|---|---|---|
| R1 | 1 | 0 | 1 | No `enable secret` |
| SW1 | 1 | 0 | 2 | Passed the port security check, because lab 5 set it up |
| SW2 | 1 | 1 | 2 | Two access ports have no port security |

The labs focus on VLANs, routing, NAT and ACLs, so device hardening was never done. These files have no `line vty` section, and the script says so instead of assuming remote access is safe.

## Before you apply a fix

- **SSH:** set up a local user, a domain name and RSA keys first, or you can lock yourself out.
- **Native VLAN:** change both ends of the trunk together.
- **Port security:** check how many devices use the port. An IP phone with a PC behind it needs more than one.

## Limits

- It expects full commands as shown by `show running-config`, not short forms such as `sw mo acc`.
- It judges settings, not design. It can't tell whether an ACL matches what the business needs.

## Tests

```
python -m unittest -v
```

`samples/weak-switch.txt` triggers every check except SSH version 2, which has its own test. `samples/hardened-switch.txt` must come back clean. GitHub Actions runs the tests on every push.

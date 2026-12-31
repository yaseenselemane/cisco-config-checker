"""Check Cisco IOS configs for common security weaknesses and print the fix for each one.

Usage: python cisco_check.py R1.txt SW1.txt
"""
import re
import sys

SHORT_NAMES = {"fastethernet": "fa", "gigabitethernet": "gi", "tengigabitethernet": "te", "ethernet": "eth",
               "fa": "fa", "f": "fa", "gi": "gi", "g": "gi", "te": "te", "eth": "eth", "e": "eth"}
PHYSICAL = re.compile(r"^(fa|gi|te|eth)[\d/]+$")


def port_names(text):
    """'range fa0/3 - 5, g0/1' -> ['fa0/3', 'fa0/4', 'fa0/5', 'gi0/1']"""
    ports = []
    for part in re.sub(r"^range\s+", "", text.strip().lower()).split(","):
        match = re.match(r"([a-z-]+)\s*([\d/.]*?)(\d+)(?:\s*-\s*(\d+))?$", part.strip())
        if not match:
            ports.append(part.strip())
            continue
        kind, prefix, first, last = match.groups()
        kind = SHORT_NAMES.get(kind, kind)
        ports += [f"{kind}{prefix}{n}" for n in range(int(first), int(last or first) + 1)]
    return ports


def parse(text):
    """Split a config into global commands, interfaces and lines (console, vty)."""
    config = {"global": [], "interfaces": {}, "lines": {}}
    current, banner_end = [], None
    for raw in text.splitlines():
        if banner_end:  # banner text is free text, not commands
            if banner_end in raw:
                banner_end = None
            continue
        command = " ".join(raw.split())
        if not command or command.startswith("!"):
            continue
        lower = command.lower()
        if raw[0].isspace():
            for section in current:
                section.append(lower)
            continue
        current = []
        config["global"].append(lower)
        if lower.startswith("interface "):
            current = [config["interfaces"].setdefault(p, []) for p in port_names(lower[10:])]
        elif lower.startswith("line "):
            current = [config["lines"].setdefault(lower, [])]
        elif lower.startswith("banner "):
            body = command.split(" ", 2)[2] if command.count(" ") > 1 else ""
            mark = body[:2] if body.startswith("^") else body[:1]
            if mark and mark not in body[len(mark):]:
                banner_end = mark
    return config


def has(commands, *starts):
    return any(c.startswith(starts) for c in commands)


def check(config):
    """Return findings as (severity, problem, where, fix)."""
    top, ports, lines = config["global"], config["interfaces"], config["lines"]
    found = []

    def add(severity, problem, where, *fix):
        found.append((severity, problem, where, list(fix)))

    # Passwords
    if not has(top, "enable secret"):
        add("HIGH", "No 'enable secret', so admin mode is not protected by a hashed password", "global",
            "enable secret <strong-password>", "no enable password")
    users = [c.split()[1] for c in top if re.match(r"username \S+ .*\bpassword\b", c)]
    if users:
        add("HIGH", "User accounts use 'password' (readable or reversible) instead of 'secret'", ", ".join(users),
            *[f"username {u} secret <strong-password>" for u in users])
    every_command = top + [c for body in lines.values() for c in body]
    if any(re.search(r"\bpassword (?!7 )\S", c) for c in every_command if not c.startswith("no ")) \
            and not has(top, "service password-encryption"):
        add("MEDIUM", "Passwords are stored in plain text in the config", "global", "service password-encryption")

    # Remote access
    vty = {name: body for name, body in lines.items() if name.startswith("line vty")}
    for name, body in vty.items():
        if "transport input ssh" not in body and "transport input none" not in body:
            add("HIGH", "Telnet is not blocked, so logins can cross the network in clear text", name,
                name, " transport input ssh")
        if "no login" in body:
            add("HIGH", "Remote login needs no password", name, name, " login local")
        if not has(body, "access-class"):
            add("MEDIUM", "Any IP address may try to log in remotely", name,
                "access-list 10 permit <admin-network> <wildcard>", name, " access-class 10 in")
    if any("transport input ssh" in body for body in vty.values()) and "ip ssh version 2" not in top:
        add("LOW", "SSH version 2 is not enforced", "global", "ip ssh version 2")
    for name, body in lines.items():
        if has(body, "exec-timeout 0 0") or "exec-timeout 0" in body:
            add("MEDIUM", "Idle sessions never log out", name, name, " exec-timeout 5 0")

    # Services
    for command in top:
        match = re.match(r"snmp-server community (\S+)(.*)", command)
        if match and match[1] in ("public", "private"):
            add("HIGH", f"Default SNMP community '{match[1]}' is easy to guess", "global",
                f"no snmp-server community {match[1]}")
        elif match and re.search(r"\brw\b", match[2]):
            add("HIGH", "An SNMP community can change the config (RW)", "global",
                "no snmp-server community <name>", "snmp-server community <name> RO")
    if "ip http server" in top:
        add("MEDIUM", "The unencrypted web interface is on", "global", "no ip http server")
    if not has(top, "banner motd", "banner login"):
        add("LOW", "No warning banner at login", "global", "banner motd #Authorised access only#")

    # Switch ports
    active = {p: body for p, body in ports.items() if PHYSICAL.match(p) and "shutdown" not in body}
    is_switch = any(has(body, "switchport") for body in ports.values())
    open_ports = [p for p, b in active.items() if "switchport mode access" in b and "switchport port-security" not in b]
    if open_ports:
        add("MEDIUM", "Access ports without port security accept any device", ", ".join(open_ports),
            *[line for p in open_ports for line in
              (f"interface {p}", " switchport port-security", " switchport port-security maximum 1",
               " switchport port-security violation shutdown")])
    native = [p for p, b in active.items() if "switchport mode trunk" in b
              and (not has(b, "switchport trunk native vlan") or "switchport trunk native vlan 1" in b)]
    if native:
        add("LOW", "Trunks use the default native VLAN 1 (VLAN hopping risk; change both ends together)",
            ", ".join(native),
            *[line for p in native for line in (f"interface {p}", " switchport trunk native vlan 999")])
    unset = [p for p, b in active.items() if is_switch and not has(b, "switchport mode", "ip address", "no switchport")]
    if unset:
        add("MEDIUM", "Switch ports are on with no fixed mode (shut them down if unused)", ", ".join(unset),
            *[line for p in unset for line in (f"interface {p}", " shutdown")])

    return sorted(found, key=lambda f: ("HIGH", "MEDIUM", "LOW").index(f[0]))


def report(name, config, findings):
    counts = ", ".join(f"{sum(f[0] == s for f in findings)} {s.lower()}" for s in ("HIGH", "MEDIUM", "LOW"))
    print(f"\n=== {name}: {len(findings)} findings ({counts}) ===")
    if not any(n.startswith("line vty") for n in config["lines"]):
        print("Note: no 'line vty' section in this file, so remote login settings were not checked.")
    for number, (severity, problem, where, fix) in enumerate(findings, 1):
        print(f"\n{number}. [{severity}] {problem}\n   Where: {where}\n   Fix:")
        for line in fix:
            print(f"     {line}")


def main(paths):
    if not paths:
        print(__doc__)
        return 2
    status = 0
    for path in paths:
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as file:
                config = parse(file.read())
        except OSError as error:
            print(f"Cannot read {path}: {error.strerror}", file=sys.stderr)
            status = 2
            continue
        if not has(config["global"], "hostname", "interface", "line "):
            print(f"{path} does not look like a Cisco IOS config", file=sys.stderr)
            status = 2
            continue
        findings = check(config)
        report(path, config, findings)
        if findings:
            status = max(status, 1)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

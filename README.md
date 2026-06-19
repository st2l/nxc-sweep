# nxc-sweep

Run a curated set of [NetExec](https://github.com/Pennyw0rth/NetExec) enumeration
modules across one or more protocols against a target, in one shot.

Stop typing thirty `nxc -M ...` commands from memory on every box. Define the
modules you care about once, then sweep any host, CIDR, or host-list with a
single command.

Output is **linpeas-style**: findings are highlighted (critical = red, worth
checking = yellow, success = green), and every high-signal hit prints a
`┗━►` hint telling you the next command to run (crack the hash, relay the
signing-off DC, abuse the writable ACL, etc.). Results go to **stdout by
default** — pass `-o <dir>` if you also want saved logs.

## Why only some modules

The script runs **read-only / enumeration modules only** — no exploits, no
auth-coercion, no file-write modules. Things like `zerologon`, `nopac`,
`ms17-010`, `petitpotam`, and `coerce_plus` are deliberately left out: they can
crash a DC or fire callbacks, and they need a human decision, not a blind loop.

Everything that runs is safe to point at a target you're authorized to test.
Edit the arrays at the top of the script to add or remove modules — run
`nxc <proto> -L` to see what's available.

## Requirements

- [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) in `PATH`
- Bash 4.3+ (uses namerefs)

## Usage

```
./nxc-sweep.sh -t <target> [-u user] [-p pass | -H hash] [-d domain] [opts]

  -t  target: host, IP, CIDR, or file with one host per line   (required)
  -u  username                                                 (default: '')
  -p  password
  -H  NT hash (use instead of -p)
  -d  domain / realm
  -P  protocols, comma-separated: ldap,smb,winrm,mssql   (default: ldap,smb)
  -o  ALSO save clean per-proto logs + roast hashes here (default: stdout only)
  -M  modules only - skip the native --flag checks (roast/delegation/etc.)
  -k  use Kerberos auth (-k)
  -C  disable colors (also honored: NO_COLOR env var)
  -x  extra args passed verbatim to every nxc call (quote them)
  -h  help
```

## Examples

```bash
# authenticated LDAP + SMB sweep
./nxc-sweep.sh -t 10.10.10.5 -u svc -p 'Passw0rd!' -d corp.local

# pass-the-hash across three protocols, reading from a host list
./nxc-sweep.sh -t hosts.txt -u user -H aad3b...:31d6... -P ldap,smb,winrm

# null-session SMB sweep across a subnet
./nxc-sweep.sh -t 10.10.10.0/24 -P smb

# modules only, skip the roast/delegation native flags
./nxc-sweep.sh -t dc01.corp.local -u svc -p 'pw' -d corp.local -M

# also save clean logs to ./loot (stdout stays colored)
./nxc-sweep.sh -t 10.10.10.5 -u svc -p 'pw' -d corp.local -o loot
```

## What it runs

**LDAP** — `maq`, `adcs`, `ldap-checker`, `get-desc-users`, `user-desc`,
`find-delegation`, `pso`, `enum_trusts`, `daclread`, `group-mem`, `whoami`,
`subnets`, `laps`, plus native `--asreproast`, `--kerberoasting`,
`--trusted-for-delegation`, `--admin-count`, `--gmsa`.

**SMB** — `gpp_password`, `gpp_autologin`, `spider_plus`, `pre2k`, `enum_av`,
`veeam`, `winscp`, `putty`, plus native `--shares --users --groups --pass-pol
--rid-brute`.

**MSSQL** — `mssql_priv`.

By default everything prints to stdout (colored). With `-o <dir>`, clean
(no-color) output is also saved per-protocol to `<dir>/<proto>.txt`, and roast
hashes land in `<dir>/asrep.txt` / `<dir>/kerb.txt`. Without `-o`, roast hashes
still print to stdout (the temp files used for them are auto-removed).

## Disclaimer

For authorized security testing and lab/CTF use only. You are responsible for
having permission to test the targets you point this at.

# nxc-sweep

Run a curated set of [NetExec](https://github.com/Pennyw0rth/NetExec) enumeration
modules across one or more protocols against a target, in one shot.

Stop typing thirty `nxc -M ...` commands from memory on every box. Define the
modules you care about once, then sweep any host, CIDR, or host-list with a
single command.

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
  -o  output directory                          (default: nxc-sweep-<target>)
  -M  modules only - skip the native --flag checks (roast/delegation/etc.)
  -k  use Kerberos auth (-k)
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

Output is written per-protocol to `<outdir>/<proto>.txt`, and roast hashes land
in `asrep.txt` / `kerb.txt`.

## Disclaimer

For authorized security testing and lab/CTF use only. You are responsible for
having permission to test the targets you point this at.

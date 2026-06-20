# nxc-sweep

Run a curated set of [NetExec](https://github.com/Pennyw0rth/NetExec) enumeration
modules across one or more protocols against a target, in one shot.

Stop typing thirty `nxc -M ...` commands from memory on every box. Define the
modules you care about once, then sweep any host, CIDR, or host-list with a
single command.

Output is **linpeas-style** and built to read at a glance:

- a boxed **config banner** up top — target, auth, domain, protocols, timeout,
  output — so it's clear *what* is running *where*;
- per-protocol section rules (`━━ LDAP @ host ━━`) and a one-line description
  next to every module, so each check says what it is;
- findings are highlighted (critical = red, worth checking = yellow, success =
  green), and every high-signal hit prints a `┗━►` hint with the next command to
  run (crack the hash, relay the signing-off DC, abuse the writable ACL, etc.);
- a **findings recap** at the end collects every actionable lead in one place,
  so you don't scroll back through the full sweep.

Results go to **stdout by default** — pass `-o <dir>` if you also want saved logs.

## Why only some modules

The script runs **read-only / enumeration modules only** — no exploits, no
file-write modules. Things like `zerologon`, `nopac`, and `ms17-010` are
deliberately left out: they can crash a DC and need a human decision, not a
blind loop.

The one coercion entry, `coerce_plus`, runs **check-only**: with no `LISTENER`
option NetExec never sends a callback — it just reports which coercion vectors
(DFSCoerce, PetitPotam, ShadowCoerce, PrinterBug, MSEven) the target answers to.
The recap then tells you how to actually relay it if you choose to.

Everything that runs is safe to point at a target you're authorized to test.
Edit the arrays at the top of the script to add or remove modules — run
`nxc <proto> -L` to see what's available.

## Requirements

- [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) in `PATH` — module and
  flag names are verified against **NetExec 1.5.1**
- Bash 4.3+ (uses namerefs), `timeout` (coreutils)

## Usage

```
./nxc-sweep.sh -t <target> [-u user] [-p pass | -H hash] [-d domain] [opts]

  -t  target: host, IP, CIDR, or file with one host per line   (required)
  -u  username                                                 (default: '')
  -p  password
  -H  NT hash (use instead of -p)
  -d  domain / realm   (use the KERBEROS realm for roasting — see note below)
  -P  protocols, comma-separated: ldap,smb,winrm,mssql   (default: ldap,smb)
  -o  ALSO save clean per-proto logs + roast hashes here (default: stdout only)
  -T  per-check timeout in seconds                       (default: 120)
  -M  modules only - skip the native --flag checks (roast/delegation/etc.)
  -k  use Kerberos auth (-k)
  -C  disable colors (also honored: NO_COLOR env var)
  -x  extra args passed verbatim to every nxc call (quote them)
  -h  help
```

Each check is wrapped in `timeout` so a slow/hanging module (e.g. `enum_av`)
can't stall the whole sweep — it's killed after `-T` seconds and the sweep
continues. NetExec's noisy Python tracebacks (e.g. from a Kerberos realm
mismatch) are stripped to a one-line error.

> **Kerberos realm note:** roasting (`--asreproast`/`--kerberoasting`) needs the
> real Kerberos realm in `-d`, which can differ from the DNS name you use to
> reach the host. A `KDC_ERR_WRONG_REALM` means `-d` is wrong — check the domain
> shown in the SMB banner and re-run with that.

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

**LDAP** — native: `--find-delegation`, `--trusted-for-delegation`,
`--password-not-required`, `--admin-count`, `--groups`, `--pso`, `--gmsa`,
`--dc-list`, then isolated roasting (`--asreproast` + `--kerberoasting`);
modules: `maq`, `adcs`, `get-desc-users`, `user-desc`, `whoami`, `subnets`,
`laps`, `pre2k`.

**SMB** — native: `--shares --users --pass-pol --rid-brute`; modules:
`gpp_password`, `gpp_autologin`, `spider_plus`, `enum_av`, `veeam`, `winscp`,
`putty`, `coerce_plus` (coercion vectors — check-only, no `LISTENER`).

**MSSQL** — `mssql_priv`.

> Built for NetExec 1.5.x: delegation/PSO/signing checks are native flags now,
> and `pre2k` is an LDAP module. Edit the `*_MODULES` / `*_NATIVE` arrays at the
> top of the script to adjust; run `nxc <proto> -L` and `nxc <proto> --help` to
> see what your installed version supports.

By default everything prints to stdout (colored). With `-o <dir>`, clean
(no-color) output is also saved per-protocol to `<dir>/<proto>.txt`, and roast
hashes land in `<dir>/asrep.txt` / `<dir>/kerb.txt`. Without `-o`, roast hashes
still print to stdout (the temp files used for them are auto-removed).

## Disclaimer

For authorized security testing and lab/CTF use only. You are responsible for
having permission to test the targets you point this at.

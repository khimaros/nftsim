# nftsim

an unprivileged simulation and testing tool for nftables firewall rulesets using User-Mode Linux (UML).

```text
host (nftsim) --[Unix socketpairs]--> UML guest (real Linux kernel + nftables + nft monitor trace)
```

status: active | rust, linux, nftables, uml

testing nftables rulesets normally requires root privileges and risks breaking host networking. `nftsim` boots a minimal UML kernel as a regular user, injects Ethernet/IP/TCP/UDP/ICMP frames over Unix socketpairs, and validates per-hook verdicts, output interfaces, and NAT directly from `nft monitor trace`.

## features

- **unprivileged testing**: runs a real Linux kernel in UML without root
- **protocol support**: TCP, UDP, ICMP, and IPv6 with payloads, valid checksums, and connection tracking
- **NAT validation**: checks SNAT, DNAT, and masquerade (masquerade addresses are read from the guest's conntrack table)
- **multi-zone and dual-stack**: supports arbitrary interfaces and multiple IPv4/IPv6 addresses per interface
- **nftables coverage**: sets, maps, counters, quotas, rate limiting, and custom chain names (resolved to hooks via `chains.json`)
- **fail-closed instrumentation**: aborts if the guest never signals `READY`, the trace monitor dies, or trace output contains unrecognized lines

## quick start

install prerequisites (Rust 1.70+, Linux kernel source `linux-source`, `debootstrap`, `make`, `gcc`, `flex`, `bison`, `bc`, and `sudo` for one-time bootstrap), then build and bootstrap the UML kernel and Debian bookworm rootfs:

```bash
make
./target/release/nftsim bootstrap
./target/release/nftsim test testdata/01_basics.nft testdata/01_basics.toml
```

bootstrap writes `$HOME/.local/share/nftsim/` (`linux/linux`, cached `linux/` tree, `rootfs.img`, and `rootfs-cache/`). test runs attach a throwaway copy-on-write overlay (`rootfs.cow`), so concurrent runs share one read-only `rootfs.img`.

## usage

```bash
# single suite with explicit ruleset
./target/release/nftsim test testdata/01_basics.nft testdata/01_basics.toml

# self-contained suite (sets `ruleset = "..."` in the TOML file)
./target/release/nftsim test path/to/suite.toml

# ruleset with embedded `# !` test directives
./target/release/nftsim test testdata/27_gateway_embedded.nft

# JSON report for CI or wrapper scripts
./target/release/nftsim test testdata/01_basics.nft testdata/01_basics.toml --report report.json

# all 26 test suites (321 test cases) or a subset
./test.sh
./test.sh 01_basics 08_nat 22_ipv6
```

a minimal suite file (see [TESTDATA.md](TESTDATA.md) for the full TOML reference):

```toml
[network]
interfaces = [
  { name = "eth0", ip = "192.0.2.1/24" },
  { name = "eth1", ip = "198.51.100.1/24" },
]
routes = [
  { destination = "0.0.0.0/0", via = "198.51.100.2" },
]

[guest_setup]
sysctls = { "net.ipv4.ip_forward" = "1" }

[[tests]]
name = "allow HTTP from internal to external"

[[tests.packets]]
packet = { on_interface = "eth0", source_ip = "192.0.2.50", dest_ip = "203.0.113.8", tcp = { source_port = 40000, dest_port = 80, flags = ["SYN"] } }
expect = [ { hook = "forward", verdict = "accept", to_interface = "eth1" } ]
```

## architecture

1. **orchestrator (`nftsim`)**: creates one Unix socketpair per interface, boots UML with `vec<N>:transport=fd` and a per-run `rootfs.cow` overlay, injects frames with `pnet_packet`, and validates `nft monitor trace` output.
2. **guest harness (`res/harness.sh`)**: loads the ruleset, records base-chain hooks to `chains.json`, inserts `meta nftrace set 1` in every chain, waits for netlink trace subscription, and serves host `EXEC`/`SHUTDOWN` commands.

limitations: Linux-only (requires UML); loopback (`127.0.0.1`) and IPv6 link-local (`fe80::/64`) routing are not supported in UML; bootstrap pins Debian bookworm because UML `hostfs` does not yet support the new mount API. see [DESIGN.md](DESIGN.md) for details.

## development

```bash
mise install
make build
make precommit
make test
make test-e2e
```

- [TESTDATA.md](TESTDATA.md) - TOML test format reference
- [DESIGN.md](DESIGN.md) - architecture and implementation details
- [CONTRIBUTING.md](CONTRIBUTING.md) - development workflow, test suites, and pitfalls
- [ROADMAP.md](ROADMAP.md) - known limitations and planned work
- [LICENSE](LICENSE) - project license

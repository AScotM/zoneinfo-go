# zoneinfo-go 2.0.0

Distributed Linux temporal integrity auditor. GPLv3. Go 1.27 target, standard library only. Requires Bash locally and remotely, and OpenSSH for remote inspection. No remote script installation required.

## Build and run

```sh
go build -o zoneinfo-go .
./zoneinfo-go
./zoneinfo-go --hosts-file hosts.txt
./zoneinfo-go --hosts-file hosts.txt --strict
./zoneinfo-go --hosts-file hosts.txt --json
./zoneinfo-go --workers 4 --timeout 5 --global-timeout 120 host1 host2
```

Host file: one SSH hostname or user@hostname per line. Establish and verify SSH host keys independently before running. Strict host key checking is enabled by default. SSH options are trusted operator input. Flags must precede positional hosts.

The embedded probe reports timezone, hashes, NTP state, remote Go and tzdata versions. Offset is remote timestamp minus controller command midpoint; uncertainty is half the complete command duration. This is a conservative interval assuming stable clocks, not an NTP measurement. Controller accuracy is not established. Missing data is not treated as consistent. Hash differences may reflect distribution packaging, not tampering.

Strict mode returns 2 for unreachable/incompatible hosts, 3 for warnings or incomplete consistency checks, otherwise 0. Non-strict mode reports findings without a failure status. JSON retains raw probe fields and command logs; protect reports as infrastructure inventory.

Tests: `go test -race ./...`. Tested locally with Go 1.23.2 in module-off mode. Remote SSH not tested. Watch mode, baseline comparison, chrony-specific telemetry and adaptive dashboard are not implemented.

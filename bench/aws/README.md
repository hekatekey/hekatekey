# The benchmark on AWS

The same comparison as [`bench/`](../README.md), Hekatekey against Keycloak,
on hardware anybody can rent again. One command creates the hosts, runs every
scenario on each target in turn, brings the results home and destroys what it
created.

```sh
npm ci                                          # once, in bench/aws
./bench.sh run                                  # hekatekey, keycloak, hekatekey-mldsa at HEAD
./bench.sh run --targets hekatekey,keycloak --ref v0.2.1
./bench.sh run --on-demand                      # skip Spot
./bench.sh destroy                              # cleanup by hand (run already does it on exit)
./bench.sh report results/<run-id>              # re-render the tables
```

Needs the AWS CLI with a session for the account that pays for the run
(`AWS_PROFILE`, default `hekatekey`), Docker (builds the linux/arm64 image
locally), Node 22 and Python 3, and an account where `npx cdk bootstrap` was
run once in us-east-1. One run at a time: two would share the stack, and the
first to end would destroy the hosts of the other. The server measured is the commit given by
`--ref`; the harness itself comes from the working tree.

## What it builds

Two CDK stacks in us-east-1 (the cheapest region checked):

- `HekatekeyBenchAccount` (persistent): the results bucket (private,
  SSE-S3, TLS only, lifecycle: `results/` 90 days, `artifacts/` 2 days,
  `runtime/` 1 day) and a US$ 20/month cost budget with e-mail alerts at
  50% and 100% actual and 100% forecast. The alert address is taken from
  the SSO session (or `BUDGET_EMAIL`) at deploy time; it is not in the repo.
- `HekatekeyBenchRun` (ephemeral, destroyed by a `trap` on every exit):
  a VPC with one public subnet and **no NAT gateway**, one security group
  with **no inbound rule from outside** (only 8080 from members of the same
  group, for load generator to target), and two Amazon Linux 2023 arm64
  instances reached only through SSM Session Manager / Run Command:
  - target `c7g.xlarge` (4 vCPU, 8 GiB): the server under test pinned to
    cores 0-1 with 2 GiB, its PostgreSQL 17 pinned to cores 2-3 with 1 GiB.
    Same host, like the laptop harness, so the database round trip stays
    a loopback hop and both targets see exactly the same database setup;
    a second database instance would add a network hop and another source
    of variance for no benefit to the comparison.
  - load generator `c7g.large` (2 vCPU): k6 2.4.0 in Docker, host network.
  - one role for each instance, with `AmazonSSMManagedInstanceCore` (which
    also reads the account's SSM parameters: keep no secret there) and the
    prefixes of the bucket that it needs.
  - Spot one-time requests by default, falling back to on demand
    automatically if the launch is refused (new accounts get "Max spot
    instance count exceeded").
  - Safety: user data runs `shutdown -h +180` and the instances have
    `InstanceInitiatedShutdownBehavior=terminate`, so no instance outlives
    three hours even if the laptop dies mid-run.

## Secrets

None in the repository, none on the laptop, no GitHub token on the hosts.

- The image is built locally from `git archive <ref>` and shipped as a
  `docker save` tarball through the bucket (`artifacts/<run>/`, deleted at
  the end of the run).
- The PostgreSQL password, unseal passphrase, user and operator password and
  Keycloak admin password are generated on the target with `openssl rand` at
  run time (mode 0600, never leave the host).
- The k6 config (client id and secret, user password) goes from target to
  load generator through `runtime/<run>/` (SSE, private), deleted at the end
  of the run and expired by lifecycle after a day; it is never downloaded to
  the laptop.

## Method

Scenarios, k6 scripts, configuration and report are the ones of `bench/`
(`k6/`, `keycloak/`, `setup.py`, `report.py`). What this run adds:

- Keycloak is pinned (`KEYCLOAK_VERSION`, default 26.8.4), and k6 too (2.4.0).
- Cold start: 5 restarts of the server container, time from `docker run`
  to discovery answering 200; RSS 2 s after.
- Memory and CPU: `docker stats` sampled continuously on the target, sliced
  by each run's window (`runs.tsv`). The load generator's own busy CPU is
  reported too, to show when k6 is the bottleneck.
- `hekatekey-mldsa`: Hekatekey with ML-DSA-65 access tokens, scenarios
  jwks, client_credentials, introspection, refresh, userinfo, authcode.
- Hekatekey accepts an `http` issuer only on a loopback host, so the load
  generator talks to `127.0.0.1:8080` and the kernel forwards it to the
  target (DNAT, no proxy process). Both targets are reached the same way.

Differences from the laptop: real network between two hosts in one subnet
(instead of loopback), Graviton3 instead of M4 Pro, cores pinned with
`--cpuset-cpus` instead of `--cpus` quotas, and a 2-vCPU load generator
(the laptop gave k6 4 CPUs).

## Cost per run

us-east-1 on-demand prices from the Pricing API (2026-12-24): c7g.xlarge
US$ 0.145/h, c7g.large US$ 0.0725/h (Spot was US$ 0.065 and 0.027).
A full run (three targets) keeps the hosts about 75 minutes:
~US$ 0.28 on demand (~US$ 0.12 on Spot), plus 46 GiB gp3 for that time
(< US$ 0.01), public IPv4 (2 x US$ 0.005/h) and negligible S3/SSM. Under
US$ 0.30 a run. No NAT gateway, no load balancer, nothing left running.

## Results

Every run's raw files and `report.md` stay in `s3://<bucket>/results/<run-id>/`
(90 days) and in `results/<run-id>/` here (ignored by git). A k6 that writes
no summary ends the run: the targets measured before it stay in the bucket.

When a run is interrupted and its output is no longer read (Ctrl-C through
`| tee`), the teardown writes to `teardown.log`.

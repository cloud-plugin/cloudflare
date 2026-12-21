# Cloudflare providers for Spitzli Cloud

Cloudflare DNS, proxy and tunnel provider plus an EU-jurisdiction R2 bucket
provider for [Spitzli Cloud Core](https://github.com/spitzli/cloud). Each
provider is an independent binary with its own manifest, listener and
credentials, served by Core's shared Tonic and Axum `plugin-server`. Only
Core's trusted provisioning worker (or a runner such as
[dedicated-vm](https://github.com/cloud-plugin/dedicated-vm)) calls the typed
gRPC services; the operator status route uses a separate credential.

| Provider | Binary | Manifest and settings | gRPC service |
| --- | --- | --- | --- |
| Cloudflare DNS | `cloudflare-provider` | [plugin](manifests/cloudflare/plugin.yml) · [settings](manifests/cloudflare/config.example.yml) | `spitzli.provider.dns.v1.Dns` |
| Cloudflare R2 | `r2-provider` | [plugin](manifests/r2/plugin.yml) · [settings](manifests/r2/config.example.yml) | `spitzli.provider.bucket.v1.Buckets` |

## Build and run

The crate pins Core's `wire` and `plugin-server` crates to a Git revision and
talks to Cloudflare through the official `cloudflare` SDK.

```sh
cargo build --locked --release
target/release/cloudflare-provider --config /etc/spitzli/cloudflare.yml
target/release/r2-provider --config /etc/spitzli/r2.yml
```

Keep the listeners on loopback or behind a private, TLS-verified proxy, and
run one write-owning provider per Core installation. Give the worker and the
operator gateway distinct credentials; the operator credential is 32 random
bytes as lowercase hex. The Cloudflare API token lives in its own file, which
the provider rereads on every request: replace it atomically to rotate it.

```yaml
transport:
  listen: 127.0.0.1:8793
  rpc_token_file: /run/cloudflare/rpc
  operator_token_file: /run/cloudflare/operator
naming:
  prefix: spitzli-   # resource names are <prefix><instance>
  owner: core-eu1    # identifies this Core installation
token_file: /run/spitzli/vendor/cloudflare-api
zone: "<zone id>"
suffix: apps.example.com
features: [address, records]
```

## DNS, proxy and tunnels

Creation validates the current host label and refuses foreign records at
the requested name. Teardown searches the configured zone by exact comment
(`spitzli:<owner>:<instance>`) and verifies it locally. `DeleteAddress` removes
all matching A and AAAA records by ID, including those under old names.
`DeleteTunnel` finds active tunnels in the zone's account by owner and instance
metadata and removes the matching tunnel CNAMEs and tunnels by ID. Both
operations ignore foreign resources at the same name, even after a prefix or
suffix change. `DeleteRecord` still targets a specific name and type.

**Keep `owner` stable.** Changing it makes existing records and tunnels
undiscoverable. Clean up with the original owner, zone and account before
switching them. Failed lookups, missing pagination data or searches requiring
more than 1,000 pages block cleanup.

| Feature | Default | RPCs | Notes |
| --- | --- | --- | --- |
| `address` | on | `EnsureAddress`, `DeleteAddress` | A record, plus AAAA when `public_ipv6` is set |
| `records` | off | `EnsureRecord`, `ListRecords`, `DeleteRecord` | A, AAAA, CNAME, TXT, MX, CAA, SRV; one owned record per name and type |
| `proxy` | off | `proxied = true` on the above | A, AAAA and CNAME only; automatic TTL |
| `tunnel` | off | `EnsureTunnel`, `DeleteTunnel` | Remotely managed tunnel `<prefix><instance>` with ingress for the address and a proxied CNAME; returns the connector token |

A tunnel CNAME and address records cannot share a name. Use a token with Zone
DNS Edit and Zone Read on the zone, plus Account Cloudflare Tunnel Edit when
`tunnel` is on.

## Live DNS settings

For operator-managed DNS, set `SPITZLI_CLOUDFLARE_LIVE` on
`cloudflare-provider` to an absolute path such as
`/run/cloudflare-live/current.json`. Mount the entire private tmpfs directory
read-only in the provider. Give only the trusted operator write access. Use
the provider UID, mode 0600 and an atomic rename within that directory.
The provider pins the directory and opens the file anew for each DNS RPC
and status probe. Single-file bind mounts can remain on the old inode.

```json
{
  "revision": 0,
  "zone": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "suffix": "apps.example.com",
  "features": ["address"],
  "token": null
}
```

All five keys are required. The revision is a nonnegative JSON-safe integer.
The writer owns concurrency checks and revision history. The zone is a
lowercase 32-digit hexadecimal ID. The suffix must be a DNS name in that
zone. Keep `address` enabled and include each optional feature at most once.
An explicit null uses the deployment's token file. An inline replacement token
is private to this in-memory document. Never store it in Git, logs or a
ConfigMap. Keep the startup YAML and its fallback token valid.

Each mutation obtains the shared writer lock before reading its configuration.
Already running requests finish with their selected settings. An absent,
unsafe or invalid file fails closed, and the status probe reports unavailable.
To roll back, atomically publish a complete previous document. Keep the
original zone and account until all affected records have been migrated.
The operator must prevent changes that would leave existing instances
unreachable. Omitting the environment variable retains startup configuration.
The R2 process is independent.

## R2 buckets

Every bucket is created in the EU jurisdiction (location hint `weur`), and only
that jurisdiction is ever looked up. R2 buckets carry no labels, so ownership
is the exact name `<prefix><instance>-<name>` (at most 63 characters); keep the
account dedicated to Spitzli buckets.

| Feature | Default | RPCs | Notes |
| --- | --- | --- | --- |
| `buckets` | on | `EnsureBucket`, `ListBuckets`, `DeleteBucket` | A non-empty bucket gets a one-day expiry rule; repeat `DeleteBucket` until the list is empty |
| `credentials` | off | `CreateCredential`, `RevokeCredential` | Account API token limited to one bucket (read or write); the secret is returned once, a repeated create rotates it |
| `cors` | off | `SetCors` | Replaces the rules; no origins removes them |
| `lifecycle` | off | `SetLifecycle` | One expiry rule, optionally per prefix; 0 days removes it |

Use an account token with Workers R2 Storage Write, plus Account API Tokens
Write when `credentials` is on.

## Operator status

`GET /v1/operator/status` (operator credential) returns
`{"contract": "spitzli.operator-status.v1", "id", "title", "status"}`.

## Licence

Apache-2.0

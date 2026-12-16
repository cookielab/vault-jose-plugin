# Vault JWT Secrets Plugin

A HashiCorp Vault secrets plugin that signs and validates JWTs. Based on the
proposal in https://github.com/hashicorp/vault/issues/1986, supporting JWT only
(not JWE or JWS as the proposal outlines).

This is a fork of [naveego/vault-jose-plugin](https://github.com/naveego/vault-jose-plugin),
which stopped receiving changes in 2020. It exists to keep the plugin loadable
by current Vault releases.

## Why fork

The upstream plugin pins `hashicorp/vault/sdk` v0.1.13 (2019) and
`gopkg.in/square/go-jose.v2`, which is archived and carries a decompression bomb
advisory (GHSA-c5q2-7r4c-mv6g). It also depends on a pinned version of the SAP
HANA driver that no longer resolves, so the module cannot be built at all as it
stands. This fork moves to a supported dependency set.

## Requirements

- Go 1.27 or newer, required by `crypto/mldsa`

## Building

```sh
./build.sh
```

Produces `build/jose-plugin` and `build/jose-plugin.sha`. Set `GOOS` and `GOARCH`
to cross-compile.

Without a local Go toolchain:

```sh
docker run --rm -v "$PWD":/src -w /src golang:1.27 \
  sh -c 'CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "-s -w" -o build/jose-plugin .'
```

## Vault compatibility

Verified against Vault 2.0.4. The plugin speaks plugin protocol v5, so it should
load on any Vault release that still supports v5.

## Installing

Place the binary in Vault's `plugin_directory`, then register and mount it:

```sh
vault plugin register \
  -sha256="$(cat jose-plugin.sha)" \
  -command=jose-plugin \
  secret jose-plugin

vault secrets enable -path=jwt-issuer jose-plugin
```

See also https://developer.hashicorp.com/vault/docs/plugins.

## Save-error diagnostics

Version 2.0.1 preserves wrapped storage errors and logs key-set and role save
failures at error level. Save failures return the underlying error instead of
masking it with a generic logical error response. Logs do not include role
payloads or signing keys.

When upgrading an existing installation, deploy the new binary, update its
SHA-256 in the Vault plugin catalog, and reload the plugin. Existing keys and
roles do not need to be recreated.

## Usage

Create a key set with one key in it. The first path segment names the key set,
the second names the key:

```sh
vault write jwt-issuer/jwks/my-app/my-app alg=RS256 use=sig
```

Create a role. `allowed_custom_claims` lists the claims a caller may supply at
issue time; `claims` are fixed values the role always stamps on the token:

```sh
vault write jwt-issuer/roles/my-app - <<'JSON'
{
  "key_set": "my-app",
  "type": "jwt",
  "token_ttl": 3600,
  "allowed_custom_claims": ["uid", "tid"],
  "claims": {
    "iss": "https://vault.example.com/v1/jwt-issuer/jwks/my-app/my-app",
    "env": "dev"
  }
}
JSON
```

Issue a token:

```sh
vault write -field=token jwt-issuer/jwt/issue/my-app - <<'JSON'
{"claims": {"uid": "u-123", "tid": "t-456"}}
JSON
```

Validate one:

```sh
vault write jwt-issuer/jwt/validate/my-app token="$TOKEN"
# is_valid    true
```

The public keys of a key set are readable at `jwt-issuer/jwks/<key set>`, which
is what the `iss` claim above points at.

## Key rotation and Ed25519

`alg=EdDSA` generates an Ed25519 key (`kty: OKP`, `crv: Ed25519`). A key set
holds any mix of keys; `kid` is unique within the set.

Reading `jwks/<key set>/<kid>` returns `jwk` (that one public key, base64 JSON,
as before) and `jwks` (`{"keys": [...]}` with every public key in the set).

A role signs with its key set's `active_kid`, or with `signing_kid` when the
role sets one. A role write replaces the whole role, so send the full
definition each time. The one exception is `signing_kid`: it is kept when the
write omits it, and `signing_kid=""` clears it.

Deleting a key that a role still signs with (through `signing_kid`, or through
`active_kid` for roles without one) is refused, and the error lists the roles.

Rollout from RSA to Ed25519:

```sh
# 1. publish both, keep signing with RSA
vault write jwt-issuer/jwks/my-app/ed alg=EdDSA use=sig
# wait longer than the verifiers' JWKS cache TTL
# 2. switch signing per role; to roll back, set signing_kid back to the RSA kid
vault write jwt-issuer/roles/my-app @role.json signing_kid=ed
#    or for every role of the key set at once
vault write jwt-issuer/jwks/my-app active_kid=ed
# 3. once the longest-lived RSA token has expired, drop the RSA key
#    (refused while any role still signs with it)
vault delete jwt-issuer/jwks/my-app/my-app
```

## ML-DSA (post-quantum)

`alg=ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` generates an ML-DSA key (RFC 9964,
`kty: AKP`). Signing and validation work like any other `alg`.

- Put ML-DSA keys in their own key set. Verifiers with an older JOSE library
  reject the whole JWKS when it contains an `AKP` key, and a plugin build
  before this one cannot load a key set that holds one, so a downgrade would
  break every key in that set.
- Tokens are big: about 3.3 KB for ML-DSA-44 and 4.5 KB for ML-DSA-65, against
  under 0.5 KB for RS256. Check cookie and header size limits on the way.

## Behaviour differences from upstream

Token parsing now accepts only the signature algorithms declared by the keys in
the role's key set. Upstream accepted whatever algorithm the token itself
declared, which is the shape of an algorithm confusion attack. A key set that
declares no algorithms is rejected rather than falling back to permitting
everything.

## Tools

- `./build.sh` builds the plugin and writes its SHA-256 next to it
- `./docker.sh` builds a Vault image with the plugin already registered and runs
  it in dev mode on port 8200 with a root token of `root`
- `./smoke/smoke.sh` builds, installs into Vault and exercises signing

Note that the dev image puts only the binary in the plugin directory. Vault's
`-dev-plugin-dir` tries to register every file it finds there, so a stray `.sha`
alongside it aborts startup.

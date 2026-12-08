# Choose a signing key

crawl-signer signs with an Ed25519 key that lives in one of two places. Whoever can use the key can sign as your
bot from anywhere, so choose by where the key is safest in your setup.

| | A private key | A Transit key |
| --- | --- | --- |
| Where the key is | In crawl-signer's memory | In OpenBao or Vault; crawl-signer only asks for signatures |
| What a compromise of the host gives | The key itself, usable anywhere until you replace it | Signatures, for as long as the attacker keeps the host |
| Cost per signature | None | One HTTP round trip per authority every 30 seconds while it is crawled |
| Runs without | Anything else | A reachable OpenBao or Vault, which holds signing up when it's down |
| `keyid` | Computed | You compute and configure it |

Both are configured under [`signing_key`](../reference/config.md#signing_key).

## A private key

Generate it:

```bash
openssl genpkey -algorithm ed25519 -out key.pem
```

Then deliver it the way your platform delivers secrets. crawl-signer reads it from a
[data source](../reference/config.md#data-sources), as Envoy reads its own secrets:

| Delivered as | Configuration |
| --- | --- |
| A file: systemd `LoadCredential`, a Kubernetes Secret volume, Vault Agent or OpenBao Agent templates, the Secrets Store CSI driver | `{"private_key": {"filename": "/run/credentials/crawl-signer.service/key.pem"}}` |
| An environment variable: a container platform's secret injection, `op run`, `doppler run` | `{"private_key": {"environment_variable": "CRAWL_SIGNER_KEY"}}` |
| Inline in the configuration, for tests | `{"private_key": {"inline_string": "-----BEGIN PRIVATE KEY-----\n..."}}` |

The key may be PEM-encoded PKCS #8, as above, or a JWK with `x` and `d`. crawl-signer logs the key's `keyid` when it
starts.

Keep the file readable by crawl-signer's user alone. With systemd's `LoadCredential`, keep it readable by root
alone: systemd hands crawl-signer a copy only it can read.

## A Transit key

Create an Ed25519 key, and a policy that can sign with it, read its public part and do nothing else:

```bash
bao secrets enable transit
bao write -f transit/keys/web-bot-auth type=ed25519
bao policy write crawl-signer - <<'EOF'
path "transit/sign/web-bot-auth" {
  capabilities = ["update"]
}
path "transit/keys/web-bot-auth" {
  capabilities = ["read"]
}
EOF
```

crawl-signer reads the public part once at startup, to check the `keyid` and for the key directory. It doesn't start
while Transit doesn't answer; the [systemd unit](deploy-with-envoy.md) restarts it every second until Transit does.

`vault` takes the same commands. Give crawl-signer a token with this policy in one of two ways:

- **Behind a proxy.** Run [OpenBao Proxy](https://openbao.org/docs/agent-and-proxy/proxy/) or Vault Agent on the same
  host with auto-auth and `api_proxy { use_auto_auth_token = "force" }`, listening on a Unix socket only
  crawl-signer's group can open. crawl-signer then holds no token at all:

  ```json
  "signing_key": {
    "keyid": "<thumbprint>",
    "transit": { "address": "unix:///run/crawl-signer-bao/bao.sock", "key": "web-bot-auth", "version": 1 }
  }
  ```

- **With a token.** Give crawl-signer the token as a data source. It doesn't renew the token, so use a periodic
  token or one that outlives the process, and restart crawl-signer with a new one:

  ```json
  "transit": {
    "address": "https://openbao.example.com:8200", "key": "web-bot-auth", "version": 1,
    "token": { "filename": "/run/credentials/crawl-signer.service/bao-token" }
  }
  ```

Compute the `keyid` once, from the public key Transit reports; crawl-signer refuses to start if it's wrong. The
same commands give the `x` you publish in your [key directory](become-a-verified-bot.md):

```bash
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
x=$(bao read -field=keys -format=json transit/keys/web-bot-auth | jq -r '.["1"].public_key' |
  openssl base64 -d -A | b64url)
printf '{"crv":"Ed25519","kty":"OKP","x":"%s"}' "$x" | openssl dgst -sha256 -binary | b64url; echo
```

Replace `"1"` with the key version you sign with.

## Rotate the key

A new key must be in your key directory before crawl-signer signs with it, because verifiers look up each
signature's `keyid` there:

1. Create the new key: a new file, or `bao write -f transit/keys/web-bot-auth/rotate`.
2. List it in [`published_keys`](../reference/config.md#published_keys) and reload crawl-signer:
   `systemctl reload crawl-signer`. The directory now lists both keys, each signing it, and requests are still signed
   with the old one. Wait until verifiers have the new key; Cloudflare asks you to contact them for a key rotation.
3. Swap them: the new key becomes `signing_key`, the old one moves to `published_keys`. Reload.
4. Once no signature with the old `keyid` is valid, 60 seconds later, remove it from `published_keys` and reload.

A [reload](../reference/config.md#reload) keeps the robots.txt cache and each origin's pacing, which a restart
[forgets](../explanation/limitations.md#restarts) without a state file. After each one, check the log:
`crawl-signer reloaded its keys and Signature-Agent forms` names the `keyid` now signing, and
`reload failed; the running keys and Signature-Agent forms stay` gives the reason nothing changed.

Where nothing can send the signal, such as a container image without a shell, or where a secret manager replaces the
key file on its own schedule, set
[`reload_interval_seconds`](../reference/config.md#reload_interval_seconds). crawl-signer then reloads by itself when
the configuration file or a key file changes.

A reload reads files again, not the environment, so restart instead when the key is in an environment variable. When
systemd hands the key over with `LoadCredential`, it copies the file when the service starts, and a reload reads that
copy. From systemd 260, `RefreshOnReload=credentials` in the unit makes `systemctl reload` copy the file again; it
isn't the default, and with an older systemd a new key file needs a restart.

crawl-signer needs each published key's private part, or its Transit version, because every key in the directory
signs it, as the directory draft asks.

## Check it works

crawl-signer logs the `keyid` it signs with at startup and after a reload:

```bash
journalctl -u crawl-signer -n 5 -o cat | grep keyid
```

It must equal the thumbprint of the key in your directory. Every request's `Signature-Input` names it, and
`crawl_signer_sign_total{result="error"}` stays at 0 while signing works.

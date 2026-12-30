# File types for Dekopon

Gives a [Dekopon](https://github.com/dekopon-agents/dekopon) agent the command `file`. It says what kind of
file somebody put in the chat, from the file's first bytes and not from its name.

## Install

### Local starter

Keep the local `cli-probe` in Dekopon's [starter](https://github.com/dekopon-agents/dekopon#try-it).
It has no published image. Run these steps in the directory `render.py` made.

1. Download the plugin and check it.

   ```sh
   cd providers
   base=https://github.com/dekopon-agents/dekopon-provider-file/releases/latest/download
   curl -fsSLO "$base/file-provider.wasm"
   curl -fsSLO "$base/file-provider.wasm.sha256"
   chmod go-w file-provider.wasm
   shasum -a 256 -c file-provider.wasm.sha256
   cd ..
   ```

   Add this under `providers:` in `broker.yaml`.

   ```yaml
     - providers/file-provider.wasm
   ```

2. Add this under `capabilities:` in `broker.yaml`, with its indentation.

   ```yaml
     file:
       constraints: {timeoutMs: 30000}
       capabilities:
         file.identify: {}
   ```

3. Add this to `policies.cedar`. It lets `alice` use the command through the agent `starter`.

   ```cedar
   @id("starter-file")
   permit(principal == Dekopon::Principal::"alice",
          action == Dekopon::Action::"file.identify",
          resource == Dekopon::Provider::"file")
   when { context has via && context.via == "dekopon-gatewayd"
        && context has agent && context.agent == "starter" };
   ```

4. In `catalog.yaml`, the agent's `instructions` say it has one command
   and nothing else. Change both: it can also run `file`,
   starting with `file --help`.

5. Run `dekopon-brokerd check broker.yaml`, start the broker and the gateway as the starter shows, then ask.

   ```sh
   dekopon-gatewayd fauxlack post --from alice --in dalice --file providers/file-provider.wasm 'What kind of file is this?'
   ```

### By digest

If all your providers have published images, add `ghcr.io/dekopon-agents/provider-file`
[by digest](https://dekopon-agents.github.io/providers/ship/#install) to your full `providers.yaml`.
In `broker.yaml`, use
`providerSet: {lockPath: providers.lock.yaml, storePath: store}` in place of `providers:`.
Follow only steps 2–4 above, adapting the policy and instructions to your principal and agent.

Check with a private directory separate from the live store.

```sh
dekopon-brokerd check broker.yaml --provider-set providers.yaml --store ./check-store
```

Sync the live store before starting the broker.

```sh
dekopon-brokerd provider --provider-set providers.yaml --lock-file providers.lock.yaml --store store sync
```

## What it leaves open

The answer is a hint, not a check. A file with a forged header passes for what it claims to be, and a file
it names can still be broken or harmful.

## Licence

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), as you choose.

Report a security hole
[privately, in the main repository](https://github.com/dekopon-agents/dekopon/security/advisories/new),
not in a public issue.

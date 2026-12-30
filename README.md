# File types for Dekopon

Gives a [Dekopon](https://github.com/dekopon-agents/dekopon) agent the command `file`. It says what kind of
file somebody put in the chat, from the file's first bytes and not from its name.

## Install

These steps add it to Dekopon's [starter](https://github.com/dekopon-agents/dekopon#try-it). Run them in the
directory `render.py` made.

1. To [install by digest](https://dekopon-agents.github.io/providers/ship/#install), add
   `ghcr.io/dekopon-agents/provider-file` to your full `providers.yaml` alongside the starter's `cli-probe`.
   In `broker.yaml`, replace the entire `providers:` list with
   `providerSet: {lockPath: providers.lock.yaml, storePath: store}` and skip to step 2.

   For a local install, download the plugin and check it.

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

2. For either install, add this under `capabilities:` in `broker.yaml`, with its indentation.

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

5. For a local install, run `dekopon-brokerd check broker.yaml`.
   With `providerSet`, use a private check directory separate from the live store.

   ```sh
   dekopon-brokerd check broker.yaml --provider-set providers.yaml --store ./check-store
   ```

   Start the broker and the gateway as the starter shows, then ask.
   If you installed by digest, attach `providers/cli-probe-provider.wasm` instead.

   ```sh
   dekopon-gatewayd fauxlack post --from alice --in dalice --file providers/file-provider.wasm 'What kind of file is this?'
   ```

## What it leaves open

The answer is a hint, not a check. A file with a forged header passes for what it claims to be, and a file
it names can still be broken or harmful.

## Licence

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), as you choose.

Report a security hole
[privately, in the main repository](https://github.com/dekopon-agents/dekopon/security/advisories/new),
not in a public issue.

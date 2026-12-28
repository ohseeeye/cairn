# Cairn + Tailscale + Caddy (Internal Custom Domain)

This example runs **Cairn** behind a minimal **Caddy** + **Tailscale** sidecar pod with:

- A clean, internal-only custom domain (for example `registry.internal.example.com`) with real Let's Encrypt TLS via **DNS-01** — no ports exposed to the public internet.
- **Zero-password access for Tailscale users** across the Web UI, Docker/OCI, Git, Go, npm, PyPI, Cargo, NuGet, and APT, with **per-user repository-scoped permissions** in `cairn.yaml` (`auth.proxy`).
- **Scoped machine/CI tokens** (`auth.tokens`) that take strict precedence whenever a client sends `Authorization` or `X-NuGet-ApiKey`, so tagged CI runners and servers work cleanly alongside human tailnet access.

## Architecture

All three containers share one network namespace (`network_mode: service:tailscale`):

```text
Tailnet client
  └─ HTTPS (443) ──► Caddy (DNS-01 TLS + tailscale_auth via tailscaled.sock)
                       └─ HTTP (127.0.0.1:5000) ──► Cairn (auth.proxy + auth.tokens)
```

Because Cairn listens only on `127.0.0.1:5000` and trusts `Tailscale-User-Login` strictly from `trusted_cidrs: ["127.0.0.1/32", "::1/128"]`, identity headers cannot be spoofed from outside the pod.

## Quick Start

1. **Configure `.env` and `cairn.yaml`:**

   ```bash
   cp .env.example .env
   ```

   Edit `.env` with your `DOMAIN`, `TS_AUTHKEY`, and `CF_API_TOKEN`, then update `server.external_url` and `auth.proxy.users` in `cairn.yaml` with your Tailscale login emails (for example `alice@example.com`).

2. **Start the stack:**

   ```bash
   docker compose up -d --build
   ```

3. **Point your custom domain at the sidecar's Tailscale IP:**

   Find the `100.x.y.z` Tailscale IP of the `cairn` node:

   ```bash
   docker compose exec tailscale tailscale ip -4
   ```

   Create an `A` record for `registry.internal.example.com` pointing to that `100.x.y.z` address (either in your DNS provider like Cloudflare with proxy **disabled / DNS-only**, or in your internal Split DNS server).

4. **Verify:**

   From any Tailscale-connected device signed in as a user listed in `auth.proxy.users`:

   ```bash
   curl -fsS https://registry.internal.example.com/healthz
   curl -fsS https://registry.internal.example.com/v2/
   ```

   Open `https://registry.internal.example.com/` in your browser — you are signed in automatically with no login prompt.

## Machine & CI Tokens

Tagged Tailscale nodes (for example `tag:ci`) and non-interactive automation can authenticate with scoped `cairn_...` tokens without needing a human Tailscale user identity:

1. Generate a token and its `$sha256$` hash:

   ```bash
   docker compose run --rm cairn generate-token
   ```

2. Add the token under `auth.tokens` in `cairn.yaml` with repository-scoped `permissions`, then restart Cairn (`docker compose restart cairn`).
3. Send the token as `Authorization: Bearer <token>` (or `docker login -u __token__`, `X-NuGet-ApiKey`, raw Cargo `Authorization`, etc.). Caddy strips any `Tailscale-User-Login` header and forwards the request directly to Cairn for strict token verification.

## Optional: Scaling to Multi-Node High Availability

To run multiple Cairn pods behind the same internal custom domain with automatic failover:

1. Switch `storage:` in `cairn.yaml` from `sqlite` to shared `s3` (see [`../s3.yaml`](../s3.yaml)) and share a persistent APT signing key (`packages.apt.signing_key_file`) across nodes if you use `/pkg/apt`.
2. Pick a private virtual IP (for example `10.255.0.1/32`), bind it to `lo` inside each node's Tailscale namespace, and advertise `--advertise-routes=10.255.0.1/32` from every replica (approved in the Tailscale admin console as a High Availability subnet router).
3. Point your DNS `A` record for `registry.internal.example.com` at `10.255.0.1`. Tailscale automatically routes traffic to a healthy replica and fails over if one goes down.

# Dyad Relay — Home Assistant Add-on

Run a private, zero-knowledge Dyad relay on your Home Assistant host and reach it over Tailscale. All payloads remain end-to-end encrypted; the relay stores only ciphertext under `/data` and never logs keys or message contents.

## Local Install (from `dyad-relay-addon.zip`)

1. Unzip `dyad-relay-addon.zip` and copy the `dyad_relay` folder into your Home Assistant `/addons/` directory (so `/addons/dyad_relay/config.yaml` exists).
2. In Home Assistant, open **Settings > Add-ons > Add-on Store**.
3. Click the three-dot menu (top right) and choose **Check for updates**.
4. Scroll to **Local add-ons**, open **Dyad Relay**, and click **Install**.
5. Open the **Configuration** tab:
   - `port`: `8787` (default)
   - `public_base_url`: your Tailscale URL, e.g. `http://homeassistant.<tailnet>.ts.net:8787` or `http://100.x.y.z:8787` (or `https://…` if you provide Tailscale TLS certs)
   - `max_file_mb`: `25` (default)
   - `retention_days`: `30` (default)
   - `tls_cert` / `tls_key`: optional paths to PEM files (e.g. `/ssl/fullchain.pem`, `/ssl/privkey.pem`) for HTTPS. Plain HTTP over Tailscale is safe because Tailscale encrypts transport and Dyad payloads are E2E-encrypted.
6. Click **Save**, then **Start** the add-on.

## Configure Dyad on Your Phone

1. Ensure Tailscale is connected on your phone.
2. In Dyad, open **Settings > Server**.
3. Choose **My server** (or **Both** for failover with the hosted relay).
4. Enter your Tailscale relay URL (e.g. `http://homeassistant.<tailnet>.ts.net:8787` or `http://100.x.y.z:8787`).
5. Tap **Test connection** and confirm it reports OK.

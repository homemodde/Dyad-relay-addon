# Changelog

## 1.8.27
- Ported Sealed Sender (`POST /v1/delivery-tokens`, anonymous `POST /v1/sealed`) and anonymous sealed media/file relay endpoints (`PUT/GET /v1/sealed-blobs/:id/:index`, `POST /v1/sealed-files`, `PUT/GET /v1/sealed-files/:id/:index`) to match the Cloudflare Worker at Dyad 1.8.27.
- Preserved instant delivered receipts (`1.6.49`), existing authenticated endpoints for backward compatibility, the Ingress clear-messages page, and the `state.json` persistence format.

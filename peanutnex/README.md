# Peanut Nex — Nextendo OAuth

This directory contains Peanut Nex-only Android overlays. The official Peanuts Native source is checked out fresh during CI and is never modified in its upstream repository.

The first integration milestone is OAuth 2.0 Authorization Code with PKCE:
- Authorization Code + S256 PKCE; no client secret is embedded in the APK.
- Random state validation and one-time verifier.
- HTTPS token exchange using Android's default TLS certificate and hostname validation.
- Access/refresh tokens are encrypted with an Android Keystore AES-GCM key before storage.

OAuth provider settings:
- Client ID: nxc_tyoR3Ige6Igh
- Redirect URI registered in the provider: http://127.0.0.1:47823/callback
- Authorization endpoint: https://nextendo.network/oauth/authorize
- Token endpoint: https://nextendo.network/oauth/token

Provider callback compatibility and the provider's exact token response are verified by the build and subsequent device test. No access token is logged or displayed.

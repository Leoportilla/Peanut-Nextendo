# Peanut-Nextendo

Android overlay for Peanuts Native with Nextendo OAuth account linking.

## Verified behavior and limits

- The app uses the public OAuth 2.0 PKCE flow, stores OAuth credentials encrypted with Android Keystore, refreshes the session, and requests a game token with `game.matchmaking`.
- BAAS `id_token` claims and the default throwaway RSA signing-key behavior follow the Ryujinx-Nextendo `ManagerServer` reference. An app-private `nextendo_baas.pem` can supply a matching key for games that verify the published BAAS signing key locally; no official key is bundled or claimed.
- The `nn::account` symbol names used by the overlay match the current Peanuts Native `dm/host/hle_account.c` handlers. This confirms the hook identifiers, not that the rest of online play is implemented.
- Peanuts Native still cuts network-service account methods and networking services to offline behavior upstream. More importantly, Nextendo's v1.8.6/v1.8.7 changelog makes registered emulator application identity, required application headers, and cryptographic client attestation mandatory for online endpoints. This repository does not contain the registered identity or attestation credentials, and the public docs do not provide them. The online path therefore cannot be represented as working, even when OAuth succeeds and a BAAS token is generated.

Do not add guessed application headers, attestation keys, or client identity values. Obtain the official build integration through the Nextendo developer process before enabling online requests.

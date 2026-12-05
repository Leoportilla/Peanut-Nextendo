# Peanut-Nextendo

Android overlay for Peanuts Native with Nextendo OAuth account linking.

## Verified behavior and limits

- The developer portal confirms this app is a public OAuth client, and its registered ID, `peanutnex://oauth/callback` redirect, and `game.matchmaking` scope match the app. The app uses OAuth 2.0 PKCE, stores OAuth credentials encrypted with Android Keystore, refreshes the session, and requests a game token.
- BAAS `id_token` claims and the default throwaway RSA signing-key behavior follow the Ryujinx-Nextendo `ManagerServer` reference. An app-private `nextendo_baas.pem` can supply a matching key for games that verify the published BAAS signing key locally; no official key is bundled or claimed.
- The `nn::account` symbol names used by the overlay match the current Peanuts Native `dm/host/hle_account.c` handlers. This confirms the hook identifiers, not that the rest of online play is implemented.
- Peanuts Native still cuts networking services to offline behavior upstream. More importantly, Nextendo's v1.8.6/v1.8.7 changelog requires a registered emulator client identity, application headers, and cryptographic client attestation. The public OAuth client registered for Peanut Fork is not itself that emulator attestation. This repository does not contain the official emulator identity or attestation signing material, and the public docs do not provide it. The online path therefore cannot be represented as working, even when OAuth succeeds and a BAAS token is generated.

Do not add guessed application headers, attestation keys, or client identity values. Obtain the official build integration through the Nextendo developer process before enabling online requests.

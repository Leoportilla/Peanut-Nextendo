package dev.nxnative.android;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.FileOutputStream;
import java.io.File;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.UUID;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

final class NextendoLogin {
    static final String CLIENT_ID = "nxc_tyoR3Ige6Igh";
    static final String REDIRECT_URI = "peanutnex://oauth/callback";
    private static final String AUTH_URL = "https://nextendo.network/api/oauth/authorize";
    private static final String TOKEN_URL = "https://nextendo.network/api/oauth/token";
    private static final String NEX_URL = "https://nextendo.network/api/nex-token";
    private static final String PREFS = "nextendo_oauth";
    private static final String KEY_ALIAS = "peanutnex_nextendo";
    private static final String SCOPES = "identity friends presence game.matchmaking";

    private NextendoLogin() {}

    static String status(Context c) {
        android.content.SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return prefs.contains("nex_token")
                ? "Connected · Nextendo account authorized" : "Not connected · Tap to sign in";
    }

    static void start(Activity activity) {
        try {
            android.content.SharedPreferences saved = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            if (saved.contains("nex_token")) {
                android.widget.Toast.makeText(activity, "Already connected to Nextendo.", android.widget.Toast.LENGTH_SHORT).show();
                return;
            }
            byte[] bytes = new byte[32];
            new SecureRandom().nextBytes(bytes);
            String verifier = b64url(bytes);
            String challenge = b64url(MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
            byte[] stateBytes = new byte[24];
            new SecureRandom().nextBytes(stateBytes);
            String state = b64url(stateBytes);
            activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                    .putString("pending_verifier", verifier).putString("pending_state", state).commit();

            Uri auth = Uri.parse(AUTH_URL).buildUpon()
                    .appendQueryParameter("client_id", CLIENT_ID)
                    .appendQueryParameter("response_type", "code")
                    .appendQueryParameter("redirect_uri", REDIRECT_URI)
                    .appendQueryParameter("code_challenge", challenge)
                    .appendQueryParameter("code_challenge_method", "S256")
                    .appendQueryParameter("scope", SCOPES)
                    .appendQueryParameter("state", state).build();
            activity.startActivity(new Intent(Intent.ACTION_VIEW, auth));
        } catch (Exception e) {
            android.widget.Toast.makeText(activity, "Could not start Nextendo login: " + message(e), android.widget.Toast.LENGTH_LONG).show();
        }
    }

    static void callback(Context context, Uri uri, java.util.function.Consumer<String> done) {
        new Thread(() -> {
            try {
                android.content.SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
                String expectedState = prefs.getString("pending_state", null);
                String verifier = prefs.getString("pending_verifier", null);
                String state = uri.getQueryParameter("state");
                String code = uri.getQueryParameter("code");
                String error = uri.getQueryParameter("error");
                if (error != null) throw new Exception("Authorization refused: " + error);
                if (expectedState == null || verifier == null || code == null || state == null
                        || !MessageDigest.isEqual(expectedState.getBytes(StandardCharsets.UTF_8), state.getBytes(StandardCharsets.UTF_8)))
                    throw new Exception("Invalid or expired OAuth callback. Please sign in again.");

                JSONObject oauth = postForm(TOKEN_URL, "grant_type", "authorization_code",
                        "client_id", CLIENT_ID, "code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier);
                String access = oauth.getString("access_token");
                String refresh = oauth.optString("refresh_token", "");
                JSONObject nex = getJson(NEX_URL, access);
                String nexToken = nex.getString("nex_token");
                persistGameAccount(context, nex);

                android.content.SharedPreferences.Editor edit = prefs.edit()
                        .putString("access_token", encrypt(access)).putString("nex_token", encrypt(nexToken))
                        .putLong("access_expires_at", System.currentTimeMillis() + oauth.optLong("expires_in", 3600) * 1000L)
                        .putLong("nex_expires_at", System.currentTimeMillis() + nex.optLong("expires_in", 86400) * 1000L)
                        .remove("pending_state").remove("pending_verifier");
                if (!refresh.isEmpty()) edit.putString("refresh_token", encrypt(refresh));
                if (!edit.commit()) throw new Exception("Could not securely save Nextendo credentials.");
                done.accept("Connected to Nextendo. Game login token is ready.");
            } catch (Exception e) {
                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove("pending_state").remove("pending_verifier").apply();
                done.accept("Nextendo connection failed: " + message(e));
            }
        }, "PeanutNex-Nextendo-OAuth").start();
    }

    private static void persistGameAccount(Context context, JSONObject nex) throws Exception {
        long pid = nex.optLong("pid", 0);
        String username = clean(nex.optString("username", ""));
        String friendCode = clean(nex.optString("friend_code", ""));
        String token = clean(nex.getString("nex_token"));
        if (pid <= 0 || token.isEmpty()) throw new Exception("Nextendo did not return a valid game identity.");
        String data = "pid=" + pid + "\nusername=" + username + "\nfriend_code=" + friendCode + "\nnex_token=" + token + "\n";
        try (FileOutputStream out = context.openFileOutput("nextendo_account.txt", Context.MODE_PRIVATE)) { out.write(data.getBytes(StandardCharsets.UTF_8)); out.flush(); out.getFD().sync(); }
    }
    private static String clean(String value) { return value == null ? "" : value.replace("\n", "").replace("\r", "").replace("=", ""); }
    static void maintain(Context context) {
        new Thread(() -> {
            try {
                android.content.SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
                String savedRefresh = prefs.getString("refresh_token", ""); if (savedRefresh.isEmpty()) return;
                long now = System.currentTimeMillis(); String access = decrypt(prefs.getString("access_token", ""));
                if (prefs.getLong("access_expires_at", 0) <= now + 120000) {
                    JSONObject renewed = postForm(TOKEN_URL, "grant_type", "refresh_token", "client_id", CLIENT_ID, "refresh_token", decrypt(savedRefresh));
                    access = renewed.getString("access_token"); String rotated = renewed.optString("refresh_token", "");
                    android.content.SharedPreferences.Editor e = prefs.edit().putString("access_token", encrypt(access)).putLong("access_expires_at", now + renewed.optLong("expires_in", 3600) * 1000L);
                    if (!rotated.isEmpty()) e.putString("refresh_token", encrypt(rotated));
                    if (!e.commit()) throw new Exception("Could not save refreshed Nextendo session.");
                }
                if (prefs.getLong("nex_expires_at", 0) <= now + 120000) {
                    JSONObject nex = getJson(NEX_URL, access); String token = nex.getString("nex_token"); persistGameAccount(context, nex);
                    if (!prefs.edit().putString("nex_token", encrypt(token)).putLong("nex_expires_at", now + nex.optLong("expires_in", 86400) * 1000L).commit()) throw new Exception("Could not save refreshed game token.");
                }
            } catch (Exception e) { android.util.Log.e("PeanutNex", "Nextendo session renewal failed", e); }
        }, "PeanutNex-Nextendo-Renew").start();
    }
    private static String decrypt(String stored) throws Exception {
        if (stored == null || stored.isEmpty()) return ""; int split = stored.indexOf(':');
        if (split <= 0) throw new Exception("Stored Nextendo credential is invalid.");
        byte[] iv = Base64.decode(stored.substring(0, split), Base64.NO_WRAP); byte[] encrypted = Base64.decode(stored.substring(split + 1), Base64.NO_WRAP);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.DECRYPT_MODE, key(), new javax.crypto.spec.GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
    }
    // Mirrors Ryujinx-Nextendo's BAAS signing behavior: use a provisioned key when
    // present, otherwise create a throwaway RSA key. The throwaway key is sufficient
    // for the standard NEX flow; titles that locally verify the published BAAS key
    // (notably Splatoon 2) still need the matching official key.
    static void writeBaasIdToken(Context context, String installedVersion, String programId) throws Exception {
        File keyFile = new File(context.getFilesDir(), "nextendo_baas.pem");
        PrivateKey privateKey;
        if (keyFile.isFile()) {
            String pem = new String(java.nio.file.Files.readAllBytes(keyFile.toPath()), StandardCharsets.UTF_8)
                    .replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
            byte[] der = Base64.decode(pem, Base64.DEFAULT);
            privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } else {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048, new SecureRandom());
            KeyPair pair = generator.generateKeyPair();
            privateKey = pair.getPrivate();
        }
        JSONObject header = new JSONObject().put("alg", "RS256").put("kid", "nextendo-baas-key-1").put("typ", "JWT");
        byte[] a = new byte[16], b = new byte[16], d = new byte[16], sub = new byte[16];
        SecureRandom random = new SecureRandom(); random.nextBytes(a); random.nextBytes(b); random.nextBytes(d); random.nextBytes(sub);
        android.content.SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String nex = decrypt(prefs.getString("nex_token", ""));
        if (nex.isEmpty()) throw new Exception("Nextendo NEX token is unavailable.");
        JSONObject claims = new JSONObject()
                .put("jku", "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com/1.0.0/certificates")
                .put("jti", UUID.randomUUID().toString()).put("di", hex(a)).put("sn", "XAW10000000000")
                .put("bs:did", hex(b)).put("hm", true).put("nnex", nex)
                .put("iss", "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com")
                .put("aud", "ed9e2f05d286f7b8").put("sub", hex(sub))
                .put("iat", System.currentTimeMillis() / 1000L).put("exp", System.currentTimeMillis() / 1000L + 10800L);
        if (installedVersion != null && !installedVersion.isEmpty()) claims.put("tv", installedVersion);
        if (programId != null && (programId.equalsIgnoreCase("0100A3D008C5C000") || programId.equalsIgnoreCase("0100559011740000"))) claims.put("app_id", programId.toUpperCase(java.util.Locale.ROOT));
        String unsigned = b64url(header.toString().getBytes(StandardCharsets.UTF_8)) + "." + b64url(claims.toString().getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance("SHA256withRSA"); signer.initSign(privateKey); signer.update(unsigned.getBytes(StandardCharsets.US_ASCII));
        String jwt = unsigned + "." + b64url(signer.sign());
        try (FileOutputStream out = context.openFileOutput("nextendo_id_token.txt", Context.MODE_PRIVATE)) { out.write(jwt.getBytes(StandardCharsets.US_ASCII)); out.flush(); out.getFD().sync(); }
    }
    private static String hex(byte[] bytes) { StringBuilder s = new StringBuilder(); for (byte v : bytes) s.append(String.format(java.util.Locale.ROOT, "%02x", v & 255)); return s.toString(); }
    private static JSONObject postForm(String endpoint, String... pairs) throws Exception {
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < pairs.length; i += 2) {
            if (body.length() > 0) body.append('&');
            body.append(enc(pairs[i])).append('=').append(enc(pairs[i + 1]));
        }
        HttpURLConnection c = (HttpURLConnection) new URL(endpoint).openConnection();
        c.setRequestMethod("POST"); c.setConnectTimeout(15000); c.setReadTimeout(20000); c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded"); c.setRequestProperty("Accept", "application/json");
        byte[] data = body.toString().getBytes(StandardCharsets.UTF_8); c.setFixedLengthStreamingMode(data.length);
        try (OutputStream out = c.getOutputStream()) { out.write(data); }
        return readJson(c);
    }

    private static JSONObject getJson(String endpoint, String access) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(endpoint).openConnection();
        c.setRequestMethod("GET"); c.setConnectTimeout(15000); c.setReadTimeout(20000);
        c.setRequestProperty("Authorization", "Bearer " + access); c.setRequestProperty("Accept", "application/json");
        return readJson(c);
    }

    private static JSONObject readJson(HttpURLConnection c) throws Exception {
        int code = c.getResponseCode();
        InputStream in = code >= 200 && code < 300 ? c.getInputStream() : c.getErrorStream();
        StringBuilder text = new StringBuilder();
        if (in != null) try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line; while ((line = r.readLine()) != null) text.append(line);
        }
        c.disconnect();
        JSONObject json = new JSONObject(text.toString());
        if (code < 200 || code >= 300)
            throw new Exception(json.optString("error_description", json.optString("message", json.optString("error", "HTTP " + code))));
        return json;
    }

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return kg.generateKey();
    }

    private static String encrypt(String value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, key());
        return Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":"
                + Base64.encodeToString(cipher.doFinal(value.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    private static String b64url(byte[] b) { return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING); }
    private static String enc(String s) throws Exception { return URLEncoder.encode(s, "UTF-8"); }
    private static String message(Exception e) { return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(); }
}

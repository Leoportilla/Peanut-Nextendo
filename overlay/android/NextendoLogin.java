package dev.nxnative.android;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Nextendo OAuth Authorization Code + PKCE using an available loopback port. */
final class NextendoLogin {
    private static final String CLIENT_ID = "nxc_tyoR3Ige6Igh";
    private static final String LOOPBACK = "http://127.0.0.1";
    private static final String AUTH_URL = "https://nextendo.network/oauth/authorize";
    private static final String TOKEN_URL = "https://nextendo.network/oauth/token";
    private static final String PREFS = "nextendo_oauth";
    private static final String KEY_ALIAS = "peanutnex_nextendo_token";
    private static final Object LOCK = new Object();
    private static ServerSocket callbackServer;
    private static boolean loginInProgress;

    private NextendoLogin() {}

    static String status(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).contains("token")
                ? "Token saved on this device" : "Not connected";
    }

    static void start(Activity activity) {
        synchronized (LOCK) {
            if (loginInProgress) {
                show(activity, "Nextendo login is already in progress. Finish the browser step first.");
                return;
            }
            loginInProgress = true;
        }

        ServerSocket server = null;
        try {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            String verifier = Base64.encodeToString(random,
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            String challenge = Base64.encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)),
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            String state = UUID.randomUUID().toString();

            // The redirect URI must match the exact URI registered in the Nextendo
            // developer application. Keep the registered loopback port; a random port
            // lets authorization succeed in the browser but sends the callback elsewhere.
            server = new ServerSocket();
            server.setReuseAddress(false);
            server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 47823), 1);
            server.setSoTimeout(180000);
            final ServerSocket listeningServer = server;
            final String redirectUri = LOOPBACK + ":47823/callback";
            synchronized (LOCK) {
                callbackServer = server;
            }

            Uri authorize = Uri.parse(AUTH_URL).buildUpon()
                    .appendQueryParameter("client_id", CLIENT_ID)
                    .appendQueryParameter("redirect_uri", redirectUri)
                    .appendQueryParameter("response_type", "code")
                    .appendQueryParameter("code_challenge", challenge)
                    .appendQueryParameter("code_challenge_method", "S256")
                    .appendQueryParameter("state", state)
                    .build();

            Toast.makeText(activity, "Complete the Nextendo login in your browser.", Toast.LENGTH_LONG).show();
            activity.startActivity(new Intent(Intent.ACTION_VIEW, authorize));

            Thread callback = new Thread(
                    () -> awaitCallback(activity, listeningServer, redirectUri, state, verifier),
                    "PeanutNex-Nextendo-OAuth");
            callback.setDaemon(true);
            callback.start();
        } catch (Exception e) {
            closeServer(server);
            finishLogin(server);
            show(activity, "Could not start Nextendo login: " + safeMessage(e));
        }
    }

    private static void awaitCallback(Activity activity, ServerSocket server, String redirectUri,
                                      String expectedState, String verifier) {
        try (Socket socket = server.accept()) {
            socket.setSoTimeout(15000);
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            String request = reader.readLine();
            while (true) {
                String header = reader.readLine();
                if (header == null || header.isEmpty()) break;
            }

            String[] requestParts = request == null ? new String[0] : request.split(" ", 3);
            String target = requestParts.length >= 2 ? requestParts[1] : "/";
            Uri callback = Uri.parse(LOOPBACK + ":" + server.getLocalPort() + target);
            String code = callback.getQueryParameter("code");
            String state = callback.getQueryParameter("state");
            String error = callback.getQueryParameter("error");

            byte[] body = ("<!doctype html><meta charset=utf-8><title>Peanut Fork</title>"
                    + "<p>Nextendo login received. You can return to Peanut Fork.</p>")
                    .getBytes(StandardCharsets.UTF_8);
            OutputStream out = socket.getOutputStream();
            out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                    + "Content-Length: " + body.length + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.write(body);
            out.flush();

            if (!"/callback".equals(callback.getPath()) || error != null || code == null
                    || state == null || !MessageDigest.isEqual(
                    expectedState.getBytes(StandardCharsets.UTF_8), state.getBytes(StandardCharsets.UTF_8))) {
                show(activity, "Nextendo login was cancelled or could not be verified.");
                return;
            }

            JSONObject token = exchange(code, verifier, redirectUri);
            String accessToken = token.getString("access_token");
            String refreshToken = token.optString("refresh_token", null);
            long expiresIn = token.optLong("expires_in", 0L);
            saveToken(activity, accessToken, refreshToken, expiresIn);
            show(activity, "Nextendo connected successfully. Reopen Settings to refresh the account status.");
        } catch (Exception e) {
            show(activity, "Nextendo login failed: " + safeMessage(e));
        } finally {
            closeServer(server);
            finishLogin(server);
        }
    }

    private static JSONObject exchange(String code, String verifier, String redirectUri) throws Exception {
        String body = "grant_type=authorization_code"
                + "&client_id=" + Uri.encode(CLIENT_ID)
                + "&code=" + Uri.encode(code)
                + "&redirect_uri=" + Uri.encode(redirectUri)
                + "&code_verifier=" + Uri.encode(verifier);
        HttpURLConnection connection = (HttpURLConnection) new URL(TOKEN_URL).openConnection();
        connection.setRequestMethod("POST");
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(20000);
        connection.setDoOutput(true);
        connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        connection.setRequestProperty("Accept", "application/json");
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        connection.setFixedLengthStreamingMode(bytes.length);
        try (OutputStream output = connection.getOutputStream()) {
            output.write(bytes);
        }
        int status = connection.getResponseCode();
        InputStream stream = status >= 200 && status < 300
                ? connection.getInputStream() : connection.getErrorStream();
        StringBuilder response = new StringBuilder();
        if (stream != null) {
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) response.append(line);
            }
        }
        connection.disconnect();
        JSONObject json = new JSONObject(response.toString());
        if (status < 200 || status >= 300 || !json.has("access_token")) {
            throw new Exception(json.optString("error_description",
                    json.optString("error", "Token endpoint returned HTTP " + status)));
        }
        return json;
    }

    private static SecretKey getKey() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) store.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build());
        return generator.generateKey();
    }

    private static String encrypt(String value) throws Exception {
        if (value == null || value.isEmpty()) return null;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getKey());
        byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":"
                + Base64.encodeToString(encrypted, Base64.NO_WRAP);
    }

    private static void saveToken(Context context, String accessToken, String refreshToken,
                                  long expiresIn) throws Exception {
        android.content.SharedPreferences.Editor editor =
                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                        .putString("token", encrypt(accessToken));
        if (refreshToken != null && !refreshToken.isEmpty()) {
            editor.putString("refresh_token", encrypt(refreshToken));
        }
        if (expiresIn > 0) editor.putLong("expires_at", System.currentTimeMillis() + expiresIn * 1000L);
        if (!editor.commit()) throw new Exception("Could not persist Nextendo credentials.");
    }

    private static void show(Activity activity, String message) {
        activity.runOnUiThread(() -> Toast.makeText(activity, message, Toast.LENGTH_LONG).show());
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        return message == null ? e.getClass().getSimpleName() : message;
    }

    private static void closeServer(ServerSocket server) {
        if (server != null) {
            try { server.close(); } catch (Exception ignored) {}
        }
    }

    private static void finishLogin(ServerSocket server) {
        synchronized (LOCK) {
            if (server == null || callbackServer == server) {
                callbackServer = null;
                loginInProgress = false;
            }
        }
    }
}

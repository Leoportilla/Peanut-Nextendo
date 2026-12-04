package dev.nxnative.android;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.Socket;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Nextendo OAuth 2.0 Authorization Code + PKCE. TLS verification remains enabled. */
public final class NextendoAuthActivity extends Activity {
    private static final String CLIENT_ID = "nxc_tyoR3Ige6Igh";
    private static final String REDIRECT_URI = "http://127.0.0.1:47823/callback";
    private static final String AUTH_URL = "https://nextendo.network/oauth/authorize";
    private static final String TOKEN_URL = "https://nextendo.network/oauth/token";
    private static final String PREFS = "nextendo_auth";
    private static final String KEY_ALIAS = "PeanutNexNextendoToken";
    private TextView status;
    private Button login;
    private volatile ServerSocket callbackServer;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        render();
        if (getIntent() != null && getIntent().getData() != null) handleCallback(getIntent().getData());
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent.getData() != null) handleCallback(intent.getData());
    }

    private void render() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        root.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText("Nextendo Online");
        title.setTextSize(26);
        root.addView(title);
        status = new TextView(this);
        status.setText(isSignedIn() ? "Conta conectada neste aparelho." : "Conecte sua conta Nextendo para habilitar os recursos online.");
        status.setTextSize(16);
        status.setPadding(0, 24, 0, 24);
        root.addView(status);
        login = new Button(this);
        login.setText(isSignedIn() ? "Reconectar conta" : "Entrar com Nextendo");
        login.setOnClickListener(v -> beginLogin());
        root.addView(login);
        if (isSignedIn()) {
            Button logout = new Button(this);
            logout.setText("Desconectar");
            logout.setOnClickListener(v -> { getSharedPreferences(PREFS, MODE_PRIVATE).edit().clear().apply(); status.setText("Conta desconectada."); login.setText("Entrar com Nextendo"); });
            root.addView(logout);
        }
        setContentView(root);
    }

    private void beginLogin() {
        try {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            String verifier = b64(random);
            String challenge = b64(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
            byte[] stateBytes = new byte[24];
            new SecureRandom().nextBytes(stateBytes);
            String state = b64(stateBytes);
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                    .putString("pkce_verifier", verifier).putString("oauth_state", state).apply();
            Uri uri = Uri.parse(AUTH_URL).buildUpon()
                    .appendQueryParameter("response_type", "code")
                    .appendQueryParameter("client_id", CLIENT_ID)
                    .appendQueryParameter("redirect_uri", REDIRECT_URI)
                    .appendQueryParameter("code_challenge", challenge)
                    .appendQueryParameter("code_challenge_method", "S256")
                    .appendQueryParameter("state", state).build();
            startCallbackListener();
            startActivity(new Intent(Intent.ACTION_VIEW, uri));
            status.setText("Finalize a autorização no navegador e retorne ao Peanut Nex.");
        } catch (Exception e) { status.setText("Não foi possível iniciar o login: " + e.getMessage()); }
    }

    private void startCallbackListener() {
        new Thread(() -> {
            try (ServerSocket server = new ServerSocket(47823, 1, java.net.InetAddress.getByName("127.0.0.1"))) {
                callbackServer = server;
                server.setSoTimeout(180000);
                try (Socket socket = server.accept()) {
                    BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                    String request = reader.readLine();
                    String line; while ((line = reader.readLine()) != null && !line.isEmpty()) { }
                    String[] parts = request == null ? new String[0] : request.split(" ");
                    Uri callback = Uri.parse("http://127.0.0.1:47823" + (parts.length > 1 ? parts[1] : "/callback"));
                    byte[] response = "<!doctype html><meta charset=utf-8><title>Peanut Nex</title><p>Autorização recebida. Você pode voltar ao Peanut Nex.</p>".getBytes(StandardCharsets.UTF_8);
                    socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: " + response.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().write(response); socket.getOutputStream().flush();
                    runOnUiThread(() -> handleCallback(callback));
                }
            } catch (Exception e) {
                runOnUiThread(() -> { if (!isFinishing()) status.setText("Não foi possível receber o retorno do navegador: " + e.getMessage()); });
            } finally { callbackServer = null; }
        }).start();
    }

    private void handleCallback(Uri uri) {
        String error = uri.getQueryParameter("error");
        if (error != null) { status.setText("Autorização cancelada ou recusada: " + error); return; }
        String code = uri.getQueryParameter("code");
        String state = uri.getQueryParameter("state");
        String expected = getSharedPreferences(PREFS, MODE_PRIVATE).getString("oauth_state", null);
        String verifier = getSharedPreferences(PREFS, MODE_PRIVATE).getString("pkce_verifier", null);
        if (code == null || state == null || expected == null || verifier == null || !constantTimeEquals(state, expected)) {
            status.setText("Retorno de login inválido. Tente novamente.");
            return;
        }
        status.setText("Autorização recebida. Conectando...");
        login.setEnabled(false);
        new Thread(() -> exchange(code, verifier)).start();
    }

    private void exchange(String code, String verifier) {
        HttpURLConnection connection = null;
        try {
            URL url = new URL(TOKEN_URL);
            connection = (HttpURLConnection) url.openConnection(); // Default platform TLS certificate and hostname validation.
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(20000);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            String body = "grant_type=authorization_code"
                    + "&client_id=" + enc(CLIENT_ID)
                    + "&code=" + enc(code)
                    + "&redirect_uri=" + enc(REDIRECT_URI)
                    + "&code_verifier=" + enc(verifier);
            try (OutputStream out = connection.getOutputStream()) { out.write(body.getBytes(StandardCharsets.UTF_8)); }
            int response = connection.getResponseCode();
            InputStream in = response >= 200 && response < 300 ? connection.getInputStream() : connection.getErrorStream();
            String payload = readAll(in);
            if (response < 200 || response >= 300) throw new IllegalStateException("Servidor recusou o login (HTTP " + response + ").");
            JSONObject json = new JSONObject(payload);
            String access = json.optString("access_token", "");
            if (access.isEmpty()) throw new IllegalStateException("Resposta sem access_token.");
            saveEncrypted(access);
            String refresh = json.optString("refresh_token", "");
            if (!refresh.isEmpty()) saveEncryptedRefresh(refresh);
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().remove("pkce_verifier").remove("oauth_state").apply();
            runOnUiThread(() -> { status.setText("Conta Nextendo conectada com sucesso."); login.setEnabled(true); login.setText("Reconectar conta"); });
        } catch (Exception e) {
            runOnUiThread(() -> { status.setText("Falha ao conectar: " + e.getMessage()); login.setEnabled(true); });
        } finally { if (connection != null) connection.disconnect(); }
    }

    private boolean isSignedIn() { return getSharedPreferences(PREFS, MODE_PRIVATE).contains("access_iv"); }
    private static String enc(String value) throws Exception { return URLEncoder.encode(value, "UTF-8"); }
    private static String b64(byte[] value) { return Base64.getUrlEncoder().withoutPadding().encodeToString(value); }
    private static boolean constantTimeEquals(String a, String b) { return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8)); }
    private static String readAll(InputStream in) throws Exception {
        if (in == null) return "";
        try (InputStream input = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) { byte[] buf = new byte[4096]; int n; while ((n=input.read(buf))!=-1) out.write(buf,0,n); return out.toString("UTF-8"); }
    }
    private SecretKey secretKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) return ((KeyStore.SecretKeyEntry)ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setRandomizedEncryptionRequired(true).build());
        return gen.generateKey();
    }
    private void saveEncrypted(String token) throws Exception { saveEncryptedValue("access", token); }
    private void saveEncryptedRefresh(String token) throws Exception { saveEncryptedValue("refresh", token); }
    private void saveEncryptedValue(String prefix, String value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, secretKey());
        byte[] ciphertext = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(prefix + "_iv", b64(cipher.getIV())).putString(prefix + "_token", b64(ciphertext)).apply();
    }
}

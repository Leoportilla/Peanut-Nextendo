package dev.nxnative.android;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Toast;

public final class NextendoCallbackActivity extends Activity {
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Uri uri = getIntent() == null ? null : getIntent().getData();
        if (uri == null || !"peanutnex".equals(uri.getScheme())
                || !"oauth".equals(uri.getHost()) || !"/callback".equals(uri.getPath())) {
            Toast.makeText(this, "Invalid Nextendo callback.", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        NextendoLogin.callback(getApplicationContext(), uri, message -> runOnUiThread(() -> {
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            Intent back = new Intent(this, MainActivity.class);
            back.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(back);
            finish();
        }));
    }
}

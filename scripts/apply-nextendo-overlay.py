#!/usr/bin/env python3
from pathlib import Path
import sys

repo = Path(__file__).resolve().parents[1]
source = Path(sys.argv[1] if len(sys.argv) > 1 else "source").resolve()
main = source / "android/app/src/main"
package = main / "java/dev/nxnative/android"
package.mkdir(parents=True, exist_ok=True)

(package / "NextendoLogin.java").write_bytes((repo / "overlay/android/NextendoLogin.java").read_bytes())
(package / "NextendoCallbackActivity.java").write_bytes((repo / "overlay/android/NextendoCallbackActivity.java").read_bytes())

manifest = main / "AndroidManifest.xml"
manifest_text = manifest.read_text()
callback_activity = '''        <activity android:name=".NextendoCallbackActivity" android:exported="true" android:launchMode="singleTop" android:noHistory="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="peanutnex" android:host="oauth" android:path="/callback" />
            </intent-filter>
        </activity>
'''
if "NextendoCallbackActivity" not in manifest_text:
    marker = '    </application>'
    if marker not in manifest_text:
        raise SystemExit("Could not find application end in AndroidManifest.xml")
    manifest_text = manifest_text.replace(marker, callback_activity + marker, 1)
    manifest.write_text(manifest_text)

activity = package / "MainActivity.java"
content = activity.read_text()
anchor = '        Ui.add(content, Ui.section(this, "Display"), Ui.SECTION_GAP);'
addition = '''        Ui.add(content, Ui.section(this, "Nextendo Online"), Ui.SECTION_GAP);
        LinearLayout nextendo = settingsCard(content);
        nextendo.addView(new Ui.Setting(this, "🌐", "Nextendo account", v -> NextendoLogin.start(this))
                .value(NextendoLogin.status(this)).chevron(this).view);

'''
if "Nextendo account" not in content:
    if anchor not in content:
        raise SystemExit("Could not find Settings insertion point in MainActivity.java")
    content = content.replace(anchor, addition + anchor, 1)

resume_anchor = '''    @Override protected void onResume() {
        super.onResume();
        resumed = true;'''
resume_replacement = '''    @Override protected void onResume() {
        super.onResume();
        NextendoLogin.maintain(this);
        // Refresh the Settings page after the Nextendo OAuth callback saves the account.
        if (settingsPage && settingsGame == null && !advancedOpen) build();
        resumed = true;'''
if "Refresh the Settings page after the Nextendo OAuth callback" not in content:
    if resume_anchor not in content:
        raise SystemExit("Could not find MainActivity.onResume() insertion point")
    content = content.replace(resume_anchor, resume_replacement, 1)

activity.write_text(content)

# Pass the app-private Nextendo account bridge into the native game process.
game_activity = source / "android/app/src/main/java/dev/nxnative/android/GameActivity.java"
game_content = game_activity.read_text()
launch_anchor = '            String[] args = {"nxhost", packDir.getPath()};'
launch_replacement = '''            try {
                NextendoLogin.writeBaasIdToken(this, pack.version, id);
            } catch (Exception nextendoTokenError) {
                Native.note("[Nextendo] BAAS id_token not ready; online account login unavailable: " + nextendoTokenError.getMessage());
            }
            env.add("DM_NEXTENDO_ACCOUNT_FILE=" + new File(getFilesDir(), "nextendo_account.txt").getPath());
            env.add("DM_NEXTENDO_ID_TOKEN_FILE=" + new File(getFilesDir(), "nextendo_id_token.txt").getPath());
            String[] args = {"nxhost", packDir.getPath()};'''
if "DM_NEXTENDO_ACCOUNT_FILE=" not in game_content:
    if launch_anchor not in game_content:
        raise SystemExit("Could not find Native.start() environment insertion point in GameActivity.java")
    game_content = game_content.replace(launch_anchor, launch_replacement, 1)
    game_activity.write_text(game_content)

# Replace the upstream's offline-only account stubs with the linked Nextendo identity.
account_c = source / "dm/host/hle_account.c"
account_text = account_c.read_text()
cut_start = account_text.index("// ---------- Online accounts: cut ----------")
cut_end = account_text.index("// ---------- Account interfaces used by newer SDKs", cut_start)
nextendo_account_impl = r'''
// ---------- Nextendo Network account bridge ----------
static int nx_read_value(const char *path, const char *key, char *out, size_t cap) {
    if (!path || !*path || !out || cap < 2) return 0;
    FILE *f = fopen(path, "r"); if (!f) return 0;
    char line[8192]; size_t klen = strlen(key); int found = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, key, klen) && line[klen] == '=') {
            char *v = line + klen + 1; v[strcspn(v, "\r\n")] = 0;
            snprintf(out, cap, "%s", v); found = 1; break;
        }
    }
    fclose(f); return found;
}
static int nx_account(char *pid_text, size_t pid_cap, char *token, size_t token_cap) {
    const char *path = getenv("DM_NEXTENDO_ACCOUNT_FILE");
    return nx_read_value(path, "pid", pid_text, pid_cap) && nx_read_value(path, "nex_token", token, token_cap);
}
static int nx_identity(uint64_t *pid, char *token, size_t token_cap) {
    char p[64] = {0}; if (!nx_account(p, sizeof p, token, token_cap)) return 0;
    char *end = NULL; unsigned long long n = strtoull(p, &end, 10);
    if (!end || *end || n == 0) return 0; if (pid) *pid = (uint64_t)n; return token[0] != 0;
}
static int nx_id_token(char *out, size_t cap) {
    const char *path = getenv("DM_NEXTENDO_ID_TOKEN_FILE");
    if (!path || !*path || !out || cap < 2) return 0;
    FILE *f = fopen(path, "r"); if (!f) return 0;
    size_t n = fread(out, 1, cap - 1, f); int extra = fgetc(f); fclose(f);
    if (!n || extra != EOF) { out[0] = 0; return 0; } out[n] = 0;
    return strchr(out, '.') != NULL;
}
HLE_FORCE("_ZN2nn7account36EnsureNetworkServiceAccountAvailableERKNS0_10UserHandleE", "Nextendo linked account availability", Result, h_acc_EnsureNsa, const UserHandle *h) {
    (void)h; uint64_t pid = 0; char token[4096] = {0}; return nx_identity(&pid, token, sizeof token) ? RES_OK : RES_FAIL;
}
HLE_FORCE("_ZN2nn7account26GetNetworkServiceAccountIdEPNS0_23NetworkServiceAccountIdERKNS0_10UserHandleE", "Nextendo persistent PID as network service account id", Result, h_acc_GetNsaId, void *id, const UserHandle *h) {
    (void)h; uint64_t pid = 0; char token[4096] = {0}; if (!id || !nx_identity(&pid, token, sizeof token)) return RES_FAIL; *(uint64_t *)id = pid; return RES_OK;
}
HLE_FORCE("_ZN2nn7account37LoadNetworkServiceAccountIdTokenCacheEPmPcmRKNS0_10UserHandleE", "Nextendo signed BAAS id_token cache", Result, h_acc_LoadTok, uint64_t *n, char *buf, uint64_t sz, const UserHandle *h) {
    (void)h; char jwt[16384] = {0}; if (n) *n = 0; if (!nx_id_token(jwt, sizeof jwt)) return RES_FAIL;
    size_t len = strlen(jwt) + 1; if (!buf || sz < len) { if (n) *n = len; return RES_FAIL; }
    memcpy(buf, jwt, len); if (n) *n = len; return RES_OK;
}
HLE_FORCE("_ZN2nn7account40ShowLicenseRequirementsForNetworkServiceERKNS0_10UserHandleE", "Nextendo account has online access", Result, h_acc_ShowLic, const UserHandle *h) {
    (void)h; char jwt[16384] = {0}; return nx_id_token(jwt, sizeof jwt) ? RES_OK : RES_FAIL;
}
HLE_FORCE("_ZN2nn7account44EnsureNetworkServiceAccountIdTokenCacheAsyncEPNS0_12AsyncContextERKNS0_10UserHandleE", "Nextendo BAAS token cache availability", Result, h_acc_EnsureTokAsync, void *ctx, const UserHandle *h) {
    (void)ctx; (void)h; char jwt[16384] = {0}; return nx_id_token(jwt, sizeof jwt) ? RES_OK : RES_FAIL;
}
HLE_FORCE("_ZN2nn7account12AsyncContext9GetResultEv", "Nextendo BAAS token cache result", Result, h_acc_AcGetRes, void *self) {
    (void)self; char jwt[16384] = {0}; return nx_id_token(jwt, sizeof jwt) ? RES_OK : RES_FAIL;
}

'''
if "Nextendo persistent PID as network service account id" not in account_text:
    account_text = account_text[:cut_start] + nextendo_account_impl + "\n" + account_text[cut_end:]
    account_c.write_text(account_text)

print("Peanut Nex Nextendo login overlay applied.")

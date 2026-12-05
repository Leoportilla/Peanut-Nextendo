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

print("Peanut Nex Nextendo login overlay applied.")

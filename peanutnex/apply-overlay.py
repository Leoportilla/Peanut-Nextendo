#!/usr/bin/env python3
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve()
repo = Path(__file__).resolve().parent
java_dir = root / "android/app/src/main/java/dev/nxnative/android"
java_dir.mkdir(parents=True, exist_ok=True)
(java_dir / "NextendoAuthActivity.java").write_text((repo / "NextendoAuthActivity.java").read_text(), encoding="utf-8")

main = java_dir / "MainActivity.java"
text = main.read_text(encoding="utf-8")
anchor = '        dev.peanuts.ui.BottomScreen.home(this, () -> page(true));'
insert = '''        Button nextendoButton = new Button(this);
        nextendoButton.setText("Nextendo Online");
        nextendoButton.setOnClickListener(v -> startActivity(new Intent(this, NextendoAuthActivity.class)));
        content.addView(nextendoButton);
'''
if 'new Button(this);\n        nextendoButton.setText("Nextendo Online")' not in text:
    if anchor not in text:
        raise SystemExit("Could not find stable MainActivity home insertion point")
    text = text.replace(anchor, insert + anchor, 1)
    main.write_text(text, encoding="utf-8")

manifest = root / "android/app/src/main/AndroidManifest.xml"
xml = manifest.read_text(encoding="utf-8")
anchor = '        <activity\n            android:name=".MainActivity"'
activity = '        <activity android:name=".NextendoAuthActivity" android:label="Nextendo Online" android:exported="false" android:theme="@style/Theme.Banana" />\n'
if 'android:name=".NextendoAuthActivity"' not in xml:
    if anchor not in xml:
        raise SystemExit("Could not find stable manifest activity insertion point")
    xml = xml.replace(anchor, activity + anchor, 1)
    manifest.write_text(xml, encoding="utf-8")

print("Peanut Nex OAuth overlay applied.")

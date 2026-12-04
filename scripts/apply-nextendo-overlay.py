#!/usr/bin/env python3
from pathlib import Path
import sys

repo = Path(__file__).resolve().parents[1]
source = Path(sys.argv[1] if len(sys.argv) > 1 else "source").resolve()
main = source / "android/app/src/main"
package = main / "java/dev/nxnative/android"
package.mkdir(parents=True, exist_ok=True)

(package / "NextendoLogin.java").write_bytes((repo / "overlay/android/NextendoLogin.java").read_bytes())

activity = package / "MainActivity.java"
content = activity.read_text()
anchor = '        Ui.add(content, Ui.section(this, "Display"), Ui.SECTION_GAP);'
addition = '''        Ui.add(content, Ui.section(this, "Nextendo Online"), Ui.SECTION_GAP);
        LinearLayout nextendo = settingsCard(content);
        nextendo.addView(new Ui.Setting(this, "🌐", "Nextendo account", v -> NextendoLogin.start(this))
                .value(NextendoLogin.status(this) + " · Sign in to connect online features").chevron(this).view);

'''
if "Nextendo account" not in content:
    if anchor not in content:
        raise SystemExit("Could not find Settings insertion point in MainActivity.java")
    content = content.replace(anchor, addition + anchor, 1)
    activity.write_text(content)

print("Peanut Nex Nextendo login overlay applied.")

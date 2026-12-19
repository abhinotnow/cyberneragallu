"""Live Google Play check (network). Run manually:  python tests/live_google_check.py

Exercises verify_google_play() against the real Play Store for the three outcomes
used in the demo. Not part of the offline pytest suite.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.google_play import verify_google_play  # noqa: E402

CASES = [
    ("org.wikipedia", "Wikipedia", "exact_package_listing_found"),
    ("com.android.sys.update.messenger", "WhatsApp", "possible_brand_impersonation"),
    ("com.cudacartel.demo.notes", "Cartel Notes Demo", "no_matching_listing"),
]

ok = True
for pkg, name, expected in CASES:
    r = verify_google_play(pkg, name, has_local_icon=True)
    cand = r.candidate
    print(f"{pkg:40s} -> {r.status:32s} ({r.duration_ms} ms) candidate={cand.app_id if cand else None!r} "
          f"title={cand.title if cand else None!r} dev={cand.developer if cand else None!r} icon={'yes' if cand and cand.icon else 'no'}")
    if r.status != expected:
        ok = False
        print(f"   expected {expected}: {r.message}")
print("LIVE CHECK", "PASSED" if ok else "DIFFERENCES FOUND")

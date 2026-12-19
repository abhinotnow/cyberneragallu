"""Optional Google Play cross-verification (Owner: Developer 2).

verify_google_play(package_name, app_name) compares the uploaded APK's identity
with public Google Play metadata. It never raises: failures return
status="verification_unavailable" and the rest of the pipeline continues.

Rules enforced here:
- A listing is not proof the APK is authentic (signing certs are not public).
- A name/package mismatch is an indicator, never proof of malware.
- No listing found does not add risk.
- Search results are "candidates", never "verified".
"""
from __future__ import annotations

import concurrent.futures
import difflib
import re
import time
from typing import Optional

from .config import settings
from .schemas import Finding, GooglePlayVerification, IdentityComparison, PlayListing

try:
    from google_play_scraper import app as gp_app
    from google_play_scraper import search as gp_search
    from google_play_scraper.exceptions import NotFoundError

    LIBRARY_AVAILABLE = True
except Exception:  # pragma: no cover
    LIBRARY_AVAILABLE = False
    NotFoundError = Exception  # type: ignore

_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="gplay")
BASE_LIMITATIONS = [
    "Google Play does not publish signing certificates, so the APK's signer cannot be matched to the official publisher.",
    "A matching listing does not prove this APK file is the authentic build distributed by Google Play.",
    "Listing metadata is fetched from the public Play Store website and may change or be region-specific.",
]


class LookupUnavailable(RuntimeError):
    pass


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def name_similarity(a: str, b: str) -> float:
    na, nb = _norm(a), _norm(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    ratio = difflib.SequenceMatcher(None, na, nb).ratio()
    # "WhatsApp" vs "WhatsApp Messenger": containment of a reasonably long name is a strong match.
    if min(len(na), len(nb)) >= 4 and (na in nb or nb in na):
        ratio = max(ratio, 0.85)
    return round(ratio, 2)


def _call(fn, *args, **kwargs):
    if settings.google_play_force_fail:
        raise LookupUnavailable("Google Play lookup disabled by GOOGLE_PLAY_FORCE_FAIL (test mode).")
    timeout = settings.google_play_timeout
    future = _EXECUTOR.submit(fn, *args, **kwargs)
    try:
        return future.result(timeout=timeout + 2)
    except concurrent.futures.TimeoutError as exc:
        raise LookupUnavailable(f"Google Play did not respond within {timeout}s.") from exc


def _listing(d: dict) -> PlayListing:
    desc = re.sub(r"<[^>]+>", " ", str(d.get("description") or d.get("summary") or ""))
    desc = re.sub(r"\s+", " ", desc).strip()
    app_id = str(d.get("appId") or "")
    return PlayListing(
        title=str(d.get("title") or ""),
        app_id=app_id,
        developer=str(d.get("developer") or ""),
        icon=d.get("icon"),
        genre=str(d.get("genre") or ""),
        description=desc[:500],
        url=str(d.get("url") or (f"https://play.google.com/store/apps/details?id={app_id}" if app_id else "")),
        installs=str(d.get("installs") or ""),
        score=round(float(d["score"]), 2) if isinstance(d.get("score"), (int, float)) else None,
        version=str(d.get("version") or ""),
    )


def _lookup_package(package_name: str) -> Optional[PlayListing]:
    try:
        data = _call(gp_app, package_name, lang=settings.google_play_lang, country=settings.google_play_country,
                     timeout=settings.google_play_timeout)
    except NotFoundError:
        return None
    except LookupUnavailable:
        raise
    except Exception as exc:
        raise LookupUnavailable(f"Google Play lookup failed: {type(exc).__name__}: {str(exc)[:150]}") from exc
    if not data or not data.get("appId"):
        return None
    return _listing(data)


def _search(name: str) -> list[PlayListing]:
    # Google occasionally serves a result page the scraper parses as empty; retry once before concluding "no results".
    results: list = []
    for attempt in range(2):
        try:
            results = _call(gp_search, name, n_hits=5, lang=settings.google_play_lang, country=settings.google_play_country,
                            timeout=settings.google_play_timeout) or []
        except LookupUnavailable:
            raise
        except Exception as exc:
            raise LookupUnavailable(f"Google Play search failed: {type(exc).__name__}: {str(exc)[:150]}") from exc
        if any(r and r.get("appId") for r in results):
            break
        if attempt == 0:
            time.sleep(0.8)
    return [_listing(r) for r in results if r and r.get("appId")]


def _usable_name(name: str) -> bool:
    n = _norm(name)
    return len(n) >= 3 and not name.startswith("@")


def verify_google_play(package_name: str, app_name: str, cert_subject: str = "", has_local_icon: bool = False) -> GooglePlayVerification:
    started = time.monotonic()
    result = GooglePlayVerification(status="inconclusive", limitations=list(BASE_LIMITATIONS))

    def done(r: GooglePlayVerification) -> GooglePlayVerification:
        r.duration_ms = int((time.monotonic() - started) * 1000)
        return r

    if not LIBRARY_AVAILABLE:
        result.status = "verification_unavailable"
        result.message = "google-play-scraper is not installed."
        return done(result)

    base_cmp = dict(uploaded_name=app_name, uploaded_package=package_name, apk_certificate_subject=cert_subject)

    # 1. Exact package lookup ------------------------------------------------
    try:
        listing = _lookup_package(package_name)
    except LookupUnavailable as exc:
        result.status = "verification_unavailable"
        result.message = f"Google Play verification unavailable: {exc}"
        result.limitations.append("No identity comparison was performed because the lookup failed.")
        return done(result)

    if listing:
        sim = name_similarity(app_name, listing.title) if _usable_name(app_name) else None
        listing.name_similarity = sim
        result.lookup_method = "package_id"
        result.candidate = listing
        cmp = IdentityComparison(
            **base_cmp, package_match=True, name_similarity=sim, listing_name=listing.title,
            listing_package=listing.app_id, listing_developer=listing.developer,
            icons_available=bool(listing.icon and has_local_icon),
        )
        if sim is None:
            cmp.name_verdict = "APK app name could not be resolved; only the package ID was compared."
            result.status = "exact_package_listing_found"
            result.message = "A Google Play listing exists for this exact package ID."
        elif sim >= 0.6:
            cmp.name_verdict = "App name is consistent with the listing."
            result.status = "exact_package_listing_found"
            result.message = "A Google Play listing exists for this exact package ID and the app name is consistent."
        else:
            cmp.name_verdict = "App name differs from the listing for the same package ID."
            result.status = "possible_identity_mismatch"
            result.message = "The package ID exists on Google Play, but the APK's app name does not match the listing."
            result.inconsistencies.append(
                f'APK name "{app_name}" differs from Play listing name "{listing.title}" for package {package_name} (similarity {sim:.2f}).'
            )
            result.findings.append(Finding(
                evidence_id="ID-001", type="identity", severity="medium", source="google_play", capability="identity",
                title="App name differs from the Play listing of the same package",
                description="The APK uses a package ID that exists on Google Play, but shows a different app name. This can indicate a modified/repackaged build, or simply a renamed or regional version.",
                technical_evidence=[f"APK: {app_name} ({package_name})", f"Play: {listing.title} ({listing.app_id})", f"name similarity {sim:.2f}"],
            ))
        result.comparison = cmp
        result.limitations.append("Version and signing data of the Play build were not compared (not available from public metadata).")
        return done(result)

    # 2. Package not on Play: search by app name ------------------------------
    if not _usable_name(app_name):
        result.status = "inconclusive"
        result.message = "No Play listing for this package ID, and the APK's app name could not be resolved for a name search."
        result.comparison = IdentityComparison(**base_cmp, package_match=False)
        return done(result)

    try:
        candidates = _search(app_name)
    except LookupUnavailable as exc:
        result.status = "verification_unavailable"
        result.lookup_method = "package_id"
        result.message = f"No listing for the exact package ID; the name search was unavailable: {exc}"
        result.comparison = IdentityComparison(**base_cmp, package_match=False)
        return done(result)

    result.lookup_method = "app_name_search"
    for c in candidates:
        c.name_similarity = name_similarity(app_name, c.title)
    candidates.sort(key=lambda c: c.name_similarity or 0, reverse=True)
    best = candidates[0] if candidates else None
    result.other_candidates = candidates[1:4]
    result.limitations.append("Name-search results are unverified candidates, not confirmed identities.")

    if best is None or (best.name_similarity or 0) < 0.6:
        result.status = "no_matching_listing"
        result.message = "No Google Play listing was found for this package ID or app name. Many legitimate apps are distributed outside Google Play; this alone does not indicate risk."
        result.candidate = None  # weak search hits are not presented as the app's listing
        result.other_candidates = candidates[:3]
        result.comparison = IdentityComparison(**base_cmp, package_match=False,
                                               name_verdict="No Play listing with a sufficiently similar name.")
        return done(result)

    cmp = IdentityComparison(
        **base_cmp, package_match=False, name_similarity=best.name_similarity, listing_name=best.title,
        listing_package=best.app_id, listing_developer=best.developer,
        icons_available=bool(best.icon and has_local_icon),
    )
    result.candidate = best
    result.comparison = cmp
    if (best.name_similarity or 0) >= 0.85:
        cmp.name_verdict = "Same/near-identical name as a Play listing published under a different package ID."
        result.status = "possible_brand_impersonation"
        result.message = (f'The APK is named "{app_name}", like the Play app "{best.title}" by {best.developer or "an unknown developer"}, '
                          f"but uses a different package ID ({package_name} vs {best.app_id}).")
        result.inconsistencies.append(f"Package ID {package_name} is not on Google Play, but a listing named \"{best.title}\" exists under {best.app_id}.")
        result.findings.append(Finding(
            evidence_id="ID-001", type="identity", severity="high", source="google_play", capability="identity",
            title="Possible brand impersonation",
            description="The APK uses the same (or nearly the same) name as an app on Google Play, but a different package ID that is not on Google Play. Fake copies of popular apps use this trick; it can also be an unofficial or regional build.",
            technical_evidence=[f"APK: {app_name} ({package_name})", f"Play candidate: {best.title} ({best.app_id}) by {best.developer}",
                                f"name similarity {best.name_similarity:.2f}"],
        ))
    else:
        cmp.name_verdict = "Partially similar name to a Play listing with a different package ID."
        result.status = "inconclusive"
        result.message = f'No listing for this package ID. The closest Play result "{best.title}" ({best.app_id}) is only partially similar.'
    return done(result)


def skipped() -> GooglePlayVerification:
    return GooglePlayVerification(status="skipped", lookup_method="none",
                                  message="Google Play cross-verification was turned off for this analysis. No Google services were contacted.")

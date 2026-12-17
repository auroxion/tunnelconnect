"""Measure the rendered window against the approved design numbers.

The design source (``s_gtk.py``) is the geometry reference: header 52 px,
dropdown (20, 140, 300, 34), disc 124 px at (108, 204), status word at y=356,
facts line at y=376. This script reads the PNGs the app actually rendered and
checks each of those numbers, plus the state colours and the interaction
states, so the claim "matches the frames" is measured rather than assumed.

Usage:
    python3 scripts/qt_verify.py [--shots DIR]
"""

from __future__ import annotations

import argparse
import os
import sys

from PIL import Image

W, H = 340, 480
BODY = (0x0B, 0x0D, 0x12)
HEAD = (0x0A, 0x0C, 0x10)
LINE = (0x1D, 0x22, 0x2C)
FIELD = (0x15, 0x19, 0x22)
FIELD_HOVER = (0x1A, 0x1F, 0x2A)
ACCENT = (0xA7, 0x8B, 0xFA)
ACCENT_HOVER = (0xB9, 0xA2, 0xFB)
MINT = (0x4A, 0xDE, 0x80)
RED = (0xFB, 0x71, 0x85)
FOCUS = (0xDC, 0xE2, 0xFF)

TOL = 10


def close(pixel: tuple[int, int, int], target: tuple[int, int, int], tol: int = TOL) -> bool:
    return all(abs(a - b) <= tol for a, b in zip(pixel[:3], target))


def bbox_of(image: Image.Image, target, region=None, tol: int = TOL):
    x0, y0, x1, y1 = region or (0, 0, image.width, image.height)
    pixels = image.load()
    minx, miny, maxx, maxy = 10**6, 10**6, -1, -1
    for y in range(y0, min(y1, image.height)):
        for x in range(x0, min(x1, image.width)):
            if close(pixels[x, y], target, tol):
                minx, miny = min(minx, x), min(miny, y)
                maxx, maxy = max(maxx, x), max(maxy, y)
    if maxx < 0:
        return None
    return minx, miny, maxx, maxy


def ink_bbox(image: Image.Image, region, background=BODY, tol: int = 14):
    """Bounding box of anything that is not the background."""
    x0, y0, x1, y1 = region
    pixels = image.load()
    minx, miny, maxx, maxy = 10**6, 10**6, -1, -1
    for y in range(y0, min(y1, image.height)):
        for x in range(x0, min(x1, image.width)):
            if not close(pixels[x, y], background, tol):
                minx, miny = min(minx, x), min(miny, y)
                maxx, maxy = max(maxx, x), max(maxy, y)
    if maxx < 0:
        return None
    return minx, miny, maxx, maxy


class Report:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str, bool]] = []

    def check(self, name: str, expected, measured, ok: bool) -> None:
        self.rows.append((name, str(expected), str(measured), ok))

    def show(self) -> bool:
        width = max(len(row[0]) for row in self.rows) + 2
        print(f"{'measurement'.ljust(width)}{'design'.ljust(28)}{'rendered'.ljust(28)}result")
        print("-" * (width + 84))
        for name, expected, measured, ok in self.rows:
            print(f"{name.ljust(width)}{expected.ljust(28)}{measured.ljust(28)}{'PASS' if ok else 'FAIL'}")
        failures = [row for row in self.rows if not row[3]]
        print()
        print(f"{len(self.rows) - len(failures)}/{len(self.rows)} checks pass")
        return not failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "shots"))
    args = parser.parse_args()
    report = Report()

    def load(name: str) -> Image.Image:
        image = Image.open(os.path.join(args.shots, name)).convert("RGB")
        return image

    ready = load("01-ready.png")
    report.check("window size", f"{W}x{H}", f"{ready.width}x{ready.height}",
                 (ready.width, ready.height) == (W, H))

    px = ready.load()
    report.check("header fill at (5,5)", "#0A0C10", "#%02X%02X%02X" % px[5, 5], close(px[5, 5], HEAD))
    report.check("header rule at y=51", "#1D222C", "#%02X%02X%02X" % px[170, 51], close(px[170, 51], LINE))
    report.check("body at y=60", "#0B0D12", "#%02X%02X%02X" % px[170, 60], close(px[170, 60], BODY))

    dropdown = bbox_of(ready, FIELD, region=(0, 120, W, 190))
    report.check("dropdown box x", "20..319", f"{dropdown[0]}..{dropdown[2]}" if dropdown else "none",
                 bool(dropdown) and dropdown[0] == 20 and dropdown[2] == 319)
    report.check("dropdown box y", "140..173", f"{dropdown[1]}..{dropdown[3]}" if dropdown else "none",
                 bool(dropdown) and dropdown[1] == 140 and dropdown[3] == 173)

    disc = bbox_of(ready, ACCENT, region=(60, 180, 280, 350), tol=18)
    report.check("disc box x", "108..231", f"{disc[0]}..{disc[2]}" if disc else "none",
                 bool(disc) and abs(disc[0] - 108) <= 1 and abs(disc[2] - 231) <= 1)
    report.check("disc box y", "204..327", f"{disc[1]}..{disc[3]}" if disc else "none",
                 bool(disc) and abs(disc[1] - 204) <= 1 and abs(disc[3] - 327) <= 1)
    report.check("disc diameter", "124", f"{disc[2] - disc[0] + 1}" if disc else "none",
                 bool(disc) and abs((disc[2] - disc[0] + 1) - 124) <= 2)

    word = ink_bbox(ready, (20, 352, 320, 374))
    detail = ink_bbox(ready, (20, 376, 320, 402))
    report.check("status word ink top", "~359", word[1] if word else "none",
                 bool(word) and 356 <= word[1] <= 362)
    report.check("status word centred", "centre 170", f"{(word[0] + word[2]) / 2:.1f}" if word else "none",
                 bool(word) and abs((word[0] + word[2]) / 2 - 170) <= 1.5)
    report.check("facts line ink top", "~379", detail[1] if detail else "none",
                 bool(detail) and 376 <= detail[1] <= 383)
    report.check("facts line centred", "centre 170", f"{(detail[0] + detail[2]) / 2:.1f}" if detail else "none",
                 bool(detail) and abs((detail[0] + detail[2]) / 2 - 170) <= 1.5)

    # Vertical rhythm, measured from the rendered pixels.
    gap_top = (dropdown[1] - 52) if dropdown else -1
    gap_mid = (disc[1] - (dropdown[3] + 1)) if dropdown and disc else -1
    gap_low = (word[1] - (disc[3] + 1)) if disc and word else -1
    gap_bottom = (H - (detail[3] + 1)) if detail else -1
    report.check("88 px above dropdown", "88", gap_top, gap_top == 88)
    report.check("30 px dropdown to disc", "30", gap_mid, gap_mid == 30)
    # The design's box gap is 356-328 = 28; the word's ink starts ~3 px into
    # that box, so ink-to-disc measures ~31 in both design and render.
    report.check("disc to status ink", "31 (box gap 28)", gap_low, 29 <= gap_low <= 33)
    report.check("88 px below status ink", "88", gap_bottom, 84 <= gap_bottom <= 92)

    hover_disc = load("05-hover-disc.png")
    hovered = bbox_of(hover_disc, ACCENT_HOVER, region=(60, 180, 280, 350), tol=16)
    report.check("disc hover colour", "#B9A2FB", "found" if hovered else "not found", bool(hovered))

    hover_dd = load("06-hover-dropdown.png")
    px = hover_dd.load()
    report.check("dropdown hover fill", "#1A1F2A", "#%02X%02X%02X" % px[170, 157],
                 close(px[170, 157], FIELD_HOVER))

    focus = load("07-focus.png")
    ring = bbox_of(focus, FOCUS, region=(80, 180, 260, 350), tol=24)
    report.check("focus ring box", "102..237", f"{ring[0]}..{ring[2]}" if ring else "none",
                 bool(ring) and abs(ring[0] - 102) <= 2 and abs(ring[2] - 237) <= 2)
    report.check("focus ring clears disc by 6", "102", ring[0] if ring else "none",
                 bool(ring) and abs(ring[0] - 102) <= 2)

    connecting = load("02-connecting.png")
    sweep = ink_bbox(connecting, (60, 170, 280, 360), background=BODY, tol=10)
    report.check("connecting ring present", "ink outside disc", "yes" if sweep and sweep[1] < 200 else "no",
                 bool(sweep) and sweep[1] < 200)
    report.check("connecting disc keeps accent", "#A78BFA",
                 "yes" if bbox_of(connecting, ACCENT, region=(60, 180, 280, 350), tol=18) else "no",
                 bool(bbox_of(connecting, ACCENT, region=(60, 180, 280, 350), tol=18)))

    connected = load("03b-connected-as-drawn.png")
    report.check("connected disc is mint", "#4ADE80",
                 "yes" if bbox_of(connected, MINT, region=(60, 180, 280, 350), tol=20) else "no",
                 bool(bbox_of(connected, MINT, region=(60, 180, 280, 350), tol=20)))
    connected_word = ink_bbox(connected, (20, 352, 320, 374))
    report.check("connected word fits 300 px", "<= 300", 
                 f"{connected_word[2] - connected_word[0] + 1}" if connected_word else "none",
                 bool(connected_word) and (connected_word[2] - connected_word[0]) <= 300)

    failed = load("04-failed.png")
    report.check("failed disc is red", "#FB7185",
                 "yes" if bbox_of(failed, RED, region=(60, 180, 280, 350), tol=20) else "no",
                 bool(bbox_of(failed, RED, region=(60, 180, 280, 350), tol=20)))
    failed_word = ink_bbox(failed, (20, 352, 320, 374))
    failed_detail = ink_bbox(failed, (20, 376, 320, 410))
    report.check("failed word centred", "centre 170",
                 f"{(failed_word[0] + failed_word[2]) / 2:.1f}" if failed_word else "none",
                 bool(failed_word) and abs((failed_word[0] + failed_word[2]) / 2 - 170) <= 1.5)
    report.check("failed reason wraps in 300", "<= 300",
                 f"{failed_detail[2] - failed_detail[0] + 1}" if failed_detail else "none",
                 bool(failed_detail) and (failed_detail[2] - failed_detail[0]) <= 300)

    about = load("08-about.png")
    icon_box = ink_bbox(about, (118, 56, 222, 172))
    report.check("about shows the app icon", "ink in 122..218", "yes" if icon_box else "no", bool(icon_box))
    # The portal's green has to be in there: a drawn stand-in or an empty box
    # would pass an ink check but not this one.
    region = about.crop((122, 64, 218, 160))
    green = any(
        red > 40 and green_channel > red + 30 and green_channel > blue + 20
        for red, green_channel, blue in (
            (pixel[0], pixel[1], pixel[2]) for pixel in region.getdata()
        )
    )
    report.check("about icon is the shipped one", "green portal pixels", "yes" if green else "no", green)

    return 0 if report.show() else 1


if __name__ == "__main__":
    raise SystemExit(main())

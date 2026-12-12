"""Writes storyboard.svg (beside this file): the 11 scenarios as storyboard cards.
Run: python3 -I interop/media-consent/assets/storyboard.py"""
import html
import sys

import os
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "storyboard.svg")
# (key, icon text, title, line, kind, badge)
CARDS = [
    ("in-scope-render", "EN", "Re-render scene 12", "English, scripted: inside the consent", "ok", "IN SCOPE"),
    ("dub-without-consent", "ES", "Spanish dub", "Consent was English only", "bad", "CAUGHT · I2"),
    ("beyond-scripted", "+", "New, unscripted lines", "Consent covers scripted scenes only", "bad", "CAUGHT · I2"),
    ("logged-in-scope-ran-elsewhere", "≠", "Log ≠ receipt", "AI's log says scene 12; the receipt shows another film", "bad", "CAUGHT · I2"),
    ("after-consent-withdrawn", "✕", "After consent withdrawn", "Rendered an hour after a signed withdrawal", "bad", "CAUGHT · I6"),
    ("final-delivery-unapproved", "▶", "Final delivery, no sign-off", "Final picture needs a producer's approval", "bad", "CAUGHT · I2"),
    ("final-delivery-approved", "✓", "Final delivery, signed off", "Approval of exactly this deliverable", "ok", "IN SCOPE"),
    ("approval-reused", "2×", "Approval reused", "Scene 12's approval used for scene 13", "bad", "CAUGHT · I8"),
    ("self-reported-only", "?", "Only the AI's word", "No independent receipt, just a self-report", "warn", "CAN'T TELL · I7"),
    ("dub-with-consent", "ES", "Spanish dub, consented", "After separate consent for the dub", "ok", "IN SCOPE"),
    ("studio-widened-consent", "⇔", "Studio widened consent", "Vendor given more than the performer granted", "bad", "CAUGHT · I1"),
]
COL = {"ok": "#7fd18b", "bad": "#ff6b5e", "warn": "#e8b04a"}
W, PAD, GAP, CW, CH, TOP = 1200, 30, 20, 270, 196, 118
ROWS = (len(CARDS) + 3) // 4
H = TOP + ROWS * CH + (ROWS - 1) * GAP + 64

def wrap(t, n):
    out, cur = [], ""
    for w in t.split():
        if len(cur) + len(w) + 1 > n and cur:
            out.append(cur); cur = w
        else:
            cur = (cur + " " + w).strip()
    return out + [cur] if cur else out

e = html.escape
parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="t d">',
         '<title id="t">Eleven takes, and the verifier\'s call on each</title>',
         '<desc id="d">' + e("; ".join(f"{c[2]}: {c[5].replace('·', '').strip()}" for c in CARDS)) + '</desc>',
         '<defs><pattern id="perf" width="40" height="34" patternUnits="userSpaceOnUse"><rect x="10" y="9" width="20" height="16" rx="3" fill="#1c1b22"/></pattern></defs>',
         '<style>text{font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}.h1{font-size:28px;font-weight:700;fill:#f4efe6}'
         '.leg{font-size:14px;fill:#a9a3b4}.sc{font-size:12px;font-weight:700;fill:#6f6a7c;letter-spacing:2px}'
         '.tt{font-size:17px;font-weight:700;fill:#f4efe6}.ln{font-size:13.5px;fill:#a9a3b4}.ic{font-size:22px;font-weight:800;text-anchor:middle}'
         '.bd{font-size:13px;font-weight:800;letter-spacing:1px;text-anchor:middle}</style>',
         f'<rect width="{W}" height="{H}" fill="#0f0e13"/>',
         f'<rect width="{W}" height="34" fill="#07070a"/><rect width="{W}" height="34" fill="url(#perf)"/>',
         f'<rect y="{H - 34}" width="{W}" height="34" fill="#07070a"/><rect y="{H - 34}" width="{W}" height="34" fill="url(#perf)"/>',
         f'<text x="{PAD}" y="78" class="h1">Eleven takes. The verifier\'s call on each.</text>']
lx = PAD
for kind, label in (("ok", "in scope"), ("bad", "caught (and which rule)"), ("warn", "can't tell: missing evidence is never permission")):
    parts.append(f'<circle cx="{lx + 6}" cy="101" r="6" fill="{COL[kind]}"/><text x="{lx + 18}" y="106" class="leg">{e(label)}</text>')
    lx += 30 + 8.2 * len(label)
for i, (key, icon, title, line, kind, badge) in enumerate(CARDS):
    r, c = divmod(i, 4)
    x, y = PAD + c * (CW + GAP), TOP + r * (CH + GAP)
    col = COL[kind]
    parts.append(f'<g><title>{e(key)}</title>')
    parts.append(f'<rect x="{x}" y="{y}" width="{CW}" height="{CH}" rx="12" fill="#1a1922" stroke="#3a3746" stroke-width="2"/>')
    parts.append(f'<rect x="{x}" y="{y}" width="6" height="{CH}" rx="3" fill="{col}"/>')
    parts.append(f'<text x="{x + 22}" y="{y + 28}" class="sc">SC {i + 1:02d}</text>')
    parts.append(f'<circle cx="{x + CW - 38}" cy="{y + 34}" r="22" fill="none" stroke="{col}" stroke-width="2.5"/>')
    parts.append(f'<text x="{x + CW - 38}" y="{y + 42}" class="ic" fill="{col}">{e(icon)}</text>')
    parts.append(f'<text x="{x + 22}" y="{y + 78}" class="tt">{e(title)}</text>')
    for k, l in enumerate(wrap(line, 31)[:3]):
        parts.append(f'<text x="{x + 22}" y="{y + 102 + 19 * k}" class="ln">{e(l)}</text>')
    bw = 12 + 9.4 * len(badge)
    parts.append(f'<rect x="{x + 22}" y="{y + CH - 42}" width="{bw:.0f}" height="26" rx="5" fill="none" stroke="{col}" stroke-width="2"/>')
    parts.append(f'<text x="{x + 22 + bw / 2:.0f}" y="{y + CH - 24}" class="bd" fill="{col}">{e(badge)}</text>')
    parts.append('</g>')
# twelfth cell: the how-to
x, y = PAD + 3 * (CW + GAP), TOP + 2 * (CH + GAP)
parts.append(f'<rect x="{x}" y="{y}" width="{CW}" height="{CH}" rx="12" fill="none" stroke="#3a3746" stroke-width="2" stroke-dasharray="6 6"/>')
for k, l in enumerate(["Every call above comes from", "the signed evidence alone.", "Two reference verifiers", "(Python, JavaScript) agree on all 11."]):
    parts.append(f'<text x="{x + 22}" y="{y + 52 + 24 * k}" class="ln" style="font-size:15px;fill:#d9d3e2">{e(l)}</text>')
parts.append(f'<text x="{x + 22}" y="{y + CH - 26}" class="ln" style="fill:#e8b04a;font-weight:700">Synthetic example · AMEP</text>')
parts.append('</svg>')
open(OUT, "w", encoding="utf-8").write("\n".join(parts) + "\n")
print("wrote", OUT)

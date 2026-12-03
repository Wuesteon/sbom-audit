"""Write the README diagrams: docs/assets/<name>-light.svg and <name>-dark.svg.

Run `python3 docs/assets/make_diagrams.py` after changing a diagram here. Static SVG, no web fonts (GitHub shows
README images through a proxy that loads no external resources), system font stacks only.
"""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent

THEMES = {
    "light": {"bg": "#FBF8F2", "edge": "#E1D8C8", "ink": "#1E1B17", "slate": "#6E675D", "card": "#FFFFFF",
              "accent": "#C8643F", "accent_soft": "#F2D9CC", "moss": "#4F7A5A", "amber": "#C4922A",
              "oxblood": "#9A2E2E", "rail": "#CFC4B1"},
    "dark": {"bg": "#14120F", "edge": "#2E2A24", "ink": "#EDE6DA", "slate": "#A39B8E", "card": "#1D1A16",
             "accent": "#E07A52", "accent_soft": "#3A2519", "moss": "#7DAA86", "amber": "#E0B04A",
             "oxblood": "#D46A6A", "rail": "#4A443B"},
}

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
SERIF = "'Iowan Old Style', 'Palatino Linotype', Georgia, serif"


def style(t: dict) -> str:
    return f"""<style>
  .bg {{ fill: {t['bg']}; stroke: {t['edge']}; }}
  .box {{ fill: none; stroke: {t['rail']}; stroke-dasharray: 3 3; }}
  .mc {{ font: 600 11px {MONO}; fill: {t['accent']}; }}
  .card {{ fill: {t['card']}; stroke: {t['edge']}; }}
  .hot {{ fill: {t['accent_soft']}; stroke: {t['accent']}; }}
  .t {{ font: 500 13px {SANS}; fill: {t['ink']}; }}
  .h {{ font: 600 11px {SANS}; fill: {t['slate']}; letter-spacing: .08em; text-transform: uppercase; }}
  .s {{ font: 400 11.5px {SANS}; fill: {t['slate']}; }}
  .m {{ font: 500 12px {MONO}; fill: {t['ink']}; }}
  .ma {{ font: 600 12px {MONO}; fill: {t['accent']}; }}
  .q {{ font: italic 400 14px {SERIF}; fill: {t['slate']}; }}
  .title {{ font: 600 15px {SANS}; fill: {t['ink']}; }}
  .rail {{ stroke: {t['rail']}; stroke-width: 1.5; fill: none; }}
  .arrow {{ fill: {t['rail']}; }}
  .acc {{ stroke: {t['accent']}; stroke-width: 1.5; fill: none; stroke-dasharray: 4 4; }}
  .acchead {{ fill: {t['accent']}; }}
  .dot-r {{ fill: {t['oxblood']}; }} .dot-a {{ fill: {t['amber']}; }} .dot-g {{ fill: {t['moss']}; }}
  .bar {{ fill: {t['accent']}; }}
  .barsoft {{ fill: {t['accent_soft']}; }}
</style>"""


def text(x, y, s, cls="t", anchor="start"):
    a = f' text-anchor="{anchor}"' if anchor != "start" else ""
    return f'<text class="{cls}" x="{x}" y="{y}"{a}>{escape(s)}</text>'


def card(x, y, w, h, cls="card"):
    return f'<rect class="{cls}" x="{x}" y="{y}" width="{w}" height="{h}" rx="7"/>'


def arrow(x1, y, x2):
    return (f'<line class="rail" x1="{x1}" y1="{y}" x2="{x2 - 7}" y2="{y}"/>'
            f'<path class="arrow" d="M{x2} {y} l-8 -4.5 v9 z"/>')


def hero(t: dict) -> str:
    W, H = 960, 400
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
           'aria-label="sbom-audit in one picture: your repositories, GitHub projects, servers and build SBOMs go '
           'through one run (Syft SBOMs, gitleaks, host check), every package is checked against OSV.dev, CISA KEV, '
           'FIRST EPSS, endoflife.date, the registries and optionally NVD, and the results land in a private '
           'security folder: AUDIT.md, ISSUES.md, REPORT.html, SECRETS.md and OpenVEX decisions, plus CRA reporting '
           'cases, CSAF advisories and technical documentation per release. Claude assesses the result and records '
           'decisions for the next run.">', style(t),
           f'<rect class="bg" x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="14"/>']

    # column 1: inputs
    x1, w1 = 28, 178
    out.append(text(x1, 44, "Your portfolio", "h"))
    inputs = [("git repositories", "every branch, git archive"), ("GitHub projects", 'github = "owner/repo"'),
              ("Linux servers", "Debian / Ubuntu, opt-in"), ("build SBOMs", "CycloneDX import, opt-in")]
    for i, (a, b) in enumerate(inputs):
        y = 60 + i * 56
        out += [card(x1, y, w1, 46), text(x1 + 14, y + 20, a), text(x1 + 14, y + 36, b, "s")]

    # column 2: one run, a container
    x2, w2, top, bottom = 238, 160, 56, 278
    out.append(text(x2, 44, "One run", "h"))
    out.append(f'<rect class="box" x="{x2}" y="{top}" width="{w2}" height="{bottom - top}" rx="10"/>')
    run = [("syft", "CycloneDX SBOMs"), ("osv-scanner", "audit, once per version"),
           ("gitleaks", "secrets, full history"), ("host check", "packages, logins, units")]
    for i, (a, b) in enumerate(run):
        y = top + 10 + i * 52
        out += [card(x2 + 10, y, w2 - 20, 44), text(x2 + 22, y + 19, a, "m"), text(x2 + 22, y + 35, b, "s")]
    out.append(arrow(x1 + w1 + 4, 167, x2 - 4))

    # column 3: checked against, a container
    x3, w3 = 430, 196
    out.append(text(x3, 44, "Checked against", "h"))
    out.append(f'<rect class="box" x="{x3}" y="{top}" width="{w3}" height="{bottom - top}" rx="10"/>')
    srcs = [("OSV.dev", "advisories"), ("CISA KEV", "exploited"), ("FIRST EPSS", "likelihood"),
            ("endoflife.date", "end of life"), ("registries", "majors behind"), ("NVD CPE", "C/C++, opt-in")]
    for i, (a, b) in enumerate(srcs):
        y = top + 10 + i * 35
        out += [card(x3 + 10, y, w3 - 20, 29), text(x3 + 20, y + 19, a, "t"),
                text(x3 + w3 - 20, y + 19, b, "s", "end")]
    out.append(arrow(x2 + w2 + 4, 167, x3 - 4))

    # column 4: security/
    x4, w4 = 658, 274
    out.append(text(x4, 44, "security/  (private git repo)", "h"))
    out.append(card(x4, top, w4, bottom - top))
    files = [("AUDIT.md", "KEV first, then CRITICAL/HIGH", "dot-r"), ("ISSUES.md", "work list, most urgent first", "dot-a"),
             ("REPORT.html", "management report", "dot-g"), ("SECRETS.md", "fingerprints, never values", "dot-a"),
             ("vex/", "your OpenVEX decisions", "dot-g")]
    for i, (a, b, d) in enumerate(files):
        y = top + 28 + i * 26
        out += [f'<circle class="{d}" cx="{x4 + 18}" cy="{y - 4}" r="4"/>', text(x4 + 30, y, a, "m"),
                text(x4 + w4 - 14, y, b, "s", "end")]
    out.append(f'<line class="rail" x1="{x4 + 14}" y1="{top + 158}" x2="{x4 + w4 - 14}" y2="{top + 158}"/>')
    out.append(text(x4 + 14, top + 178, "EU Cyber Resilience Act", "h"))
    cx = x4 + 14
    for a in ("cra case", "csaf build", "cra techdoc"):
        w = round(len(a) * 6.7 + 14)
        out += [f'<rect class="hot" x="{cx}" y="{top + 188}" width="{w}" height="24" rx="5"/>',
                text(cx + w / 2, top + 204, a, "mc", "middle")]
        cx += w + 7
    out.append(arrow(x3 + w3 + 4, 167, x4 - 4))

    # assessment loop
    y = 330
    out.append(card(x4, y - 22, w4, 50, "hot"))
    out += [text(x4 + 14, y, "Claude assesses the result", "title"),
            text(x4 + 14, y + 18, "a second agent challenges every “not affected”", "s")]
    out.append(f'<path class="acc" d="M{x4 + w4 / 2} {bottom + 2} V{y - 24}"/>')
    out.append(f'<path class="acchead" d="M{x4 + w4 / 2} {y - 22} l-4.5 -8 h9 z"/>')
    out.append(f'<path class="acc" d="M{x4} {y + 3} H{x2 + w2 / 2} V{bottom + 10}"/>')
    out.append(f'<path class="acchead" d="M{x2 + w2 / 2} {bottom + 2} l-4.5 8 h9 z"/>')
    out.append(text(x2 + w2 / 2 + 12, y - 8, "decisions carry into the next run", "s"))
    out.append(text(28, H - 22, "Reads the committed code, never your working copy. Its scripts send no source code, SBOM or secret value anywhere.", "q"))
    out.append("</svg>")
    return "\n".join(out)


def cra_timeline(t: dict) -> str:
    W, H = 960, 260
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
           'aria-label="CRA Article 14 deadlines that cra case tracks: aware at hour 0, early warning within 24 hours, '
           'notification within 72 hours, final report no later than 14 days after a fix is available for an '
           'actively exploited vulnerability, or one month after the notification for a severe incident.">',
           style(t), f'<rect class="bg" x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="14"/>',
           text(28, 40, "sbom-audit cra case  ·  Art. 14 reporting deadlines, computed and tracked", "h")]
    y = 118
    out.append(f'<line class="rail" x1="60" y1="{y}" x2="420" y2="{y}"/>')
    out.append(f'<line class="rail" x1="420" y1="{y}" x2="900" y2="{y}" stroke-dasharray="5 5"/>')
    out.append(text(590, y - 8, "not to scale", "s", "middle"))
    marks = [(60, "aware", "hour 0", "cra case open"), (230, "early warning", "within 24 h", "Art. 14(2)(a), (4)(a)"),
             (420, "notification", "within 72 h", "Art. 14(2)(b), (4)(b)"),
             (760, "final report", "14 days after the fix", "exploited vulnerability, Art. 14(2)(c)")]
    for x, a, b, c in marks:
        hot = a != "aware"
        out.append(f'<circle class="{"bar" if hot else "dot-g"}" cx="{x}" cy="{y}" r="7"/>')
        out += [text(x, y - 38, a, "title", "middle"), text(x, y - 20, b, "ma" if hot else "s", "middle"),
                text(x, y + 30, c, "s", "middle")]
    out.append(text(760, y + 47, "severe incident: 1 month after the notification, (4)(c)", "s", "middle"))
    out.append(f'<rect class="barsoft" x="580" y="{y + 66}" width="350" height="36" rx="6"/>')
    out.append(text(755, y + 89, "a copy-paste sheet with every ENISA SRP field", "t", "middle"))
    out.append(text(60, y + 84, "each step: done, due, overdue or waiting, in STATUS.md and CRA.md", "t"))
    out.append(text(60, y + 104, "Never decides whether a case is reportable; that stays with you.", "s"))
    out.append("</svg>")
    return "\n".join(out)


def main() -> None:
    for name, fn in (("overview", hero), ("cra-deadlines", cra_timeline)):
        for theme, palette in THEMES.items():
            (HERE / f"{name}-{theme}.svg").write_text(fn(palette) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Render docs/demo.gif.

The CLI really runs: every hash and every line of output in the animation comes
from dist/cli.js. Needs Pillow and a built project (npm run build).

    python scripts/render_demo.py
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "demo.gif"
WIDTH, HEIGHT, SCALE = 880, 480, 2
FRAME_MS = 60

GROUND, PANEL, RAISED, LINE = "#11161a", "#0c1013", "#202a30", "#36444d"
TEXT, MUTED, OK, BAD, BAD_FILL = "#dfe6e9", "#93a3ab", "#58c4a7", "#f0665b", "#3a2123"

FONTS = {
    "regular": ("consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"),
    "bold": ("consolab.ttf", "DejaVuSansMono-Bold.ttf", "Menlo.ttc"),
    "symbols": ("seguisym.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"),
}
MARKS = "✔✖✓✕"  # not in every monospace font
_cache = {}


def font(size, style="regular"):
    if (size, style) not in _cache:
        for name in FONTS[style]:
            try:
                _cache[size, style] = ImageFont.truetype(name, size * SCALE)
                break
            except OSError:
                continue
        else:
            raise SystemExit("no monospace font found; add one to FONTS")
    return _cache[size, style]


# --- run the real thing ---------------------------------------------------

TARGET = 4
EVENTS = [
    ("operator.login", "op.reyes", "HMI-02", {"workstation": "HMI-02", "method": "badge", "success": True}),
    ("alarm.acknowledged", "op.reyes", "SCADA-A", {
        "alarmId": "ALM-2041", "tag": "TT-101.DEV", "severity": "medium",
        "message": "Temperature deviation from setpoint", "raisedAt": "2025-12-22T06:04:10.000Z"}),
    ("safety.ppe", "ppe-detector", "CAM-14", {
        "camera": "CAM-14", "zone": "Press line 2", "item": "hard_hat", "compliant": True, "confidence": 0.97}),
    ("plc.setpoint_override", "op.lindqvist", "HMI-02", {
        "plc": "PLC-07", "tag": "TIC-101.SP", "unit": "°C", "oldValue": 72.5, "newValue": 74,
        "lowLimit": 40, "highLimit": 95}),
    ("ci.deployment", "ci-runner", "ci-gateway", {
        "pipeline": "hmi-screens", "commit": "a1b2c3d4", "environment": "line-2", "status": "succeeded",
        "approvedBy": "eng.okafor"}),
    ("operator.login", "op.adeyemi", "HMI-05", {"workstation": "HMI-05", "method": "mfa", "success": True}),
]
SHORT = {
    "ledger.genesis": ("Genesis", "Plant 4"),
    "operator.login": ("Login", None),
    "alarm.acknowledged": ("Alarm ack", "TT-101"),
    "safety.ppe": ("PPE", "hard hat"),
    "plc.setpoint_override": ("Setpoint", "74 °C"),
    "ci.deployment": ("Deploy", "line-2"),
}


def record():
    """Run the CLI in a scratch folder and collect entries and output."""
    with tempfile.TemporaryDirectory() as folder:
        def cli(*args, stdin=""):
            run = subprocess.run(["node", str(ROOT / "dist" / "cli.js"), *args], cwd=folder, input=stdin,
                                 capture_output=True, encoding="utf-8", check=False)
            return (run.stdout + run.stderr).rstrip().splitlines()

        ledger = Path(folder, "audit.jsonl")
        cli("keygen", "--out", ".")
        cli("init", "audit.jsonl", "--key", "tamperlog.key", "--site", "Plant 4")
        batch = "\n".join(json.dumps(dict(zip(("type", "actor", "source", "payload"), event))) for event in EVENTS)
        out = {"append": cli("append", "audit.jsonl", "--key", "tamperlog.key", "--stdin", stdin=batch)}
        verify = ("verify", "audit.jsonl", "--pubkey", "tamperlog.pub")
        out["intact"] = cli(*verify)

        good = ledger.read_text(encoding="utf-8")
        shutil.copy(ledger, Path(folder, "backup.jsonl"))
        ledger.write_bytes(good.replace('"newValue":74,', '"newValue":140,').encode("utf-8"))
        out["tampered"] = cli(*verify)
        shutil.copy(Path(folder, "backup.jsonl"), ledger)

        out["export"] = cli("export", "audit.jsonl", "--key", "tamperlog.key", "--out", "bundle.json")
        out["bundle"] = cli("verify", "--bundle", "bundle.json", "--pubkey", "tamperlog.pub")
        entries = [json.loads(line) for line in good.splitlines()]

    assert out["intact"][0].startswith("✔ INTACT"), out["intact"]
    assert "at #{}".format(TARGET) in out["tampered"][0], out["tampered"]
    assert out["bundle"][0].startswith("✔ AUTHENTIC"), out["bundle"]
    return entries, out


# --- drawing --------------------------------------------------------------


def mix(a, b, amount):
    a, b = (tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in (a, b))
    return "#{:02x}{:02x}{:02x}".format(*(round(x + (y - x) * amount) for x, y in zip(a, b)))


class Scene:
    def __init__(self, entries):
        self.entries = entries
        self.shown = 0.0  # number of blocks on screen; the fraction is the one arriving
        self.signatures = [None] * len(entries)
        self.value = None  # what #4 says after tampering
        self.shake = 0
        self.bundle = 0.0
        self.status = ("", MUTED)
        self.lines = []
        self.frames, self.durations = [], []

    def hold(self, ms=FRAME_MS):
        frame = self.draw()
        if self.frames and frame.tobytes() == self.frames[-1].tobytes():
            self.durations[-1] += ms
        else:
            self.frames.append(frame)
            self.durations.append(ms)

    def say(self, text, color=TEXT):
        self.lines.append((text, color))

    def type(self, command):
        self.lines.append(("$ ", TEXT))
        for end in range(0, len(command) + 1, 4):
            self.lines[-1] = ("$ " + command[:end] + "█", TEXT)
            self.hold(45)
        self.lines[-1] = ("$ " + command, TEXT)
        self.hold(250)

    def draw(self):
        image = Image.new("RGB", (WIDTH * SCALE, HEIGHT * SCALE), GROUND)
        pen = ImageDraw.Draw(image)
        s = SCALE

        def text(x, y, value, size=13, color=TEXT, bold=False, align_right=False):
            face = font(size, "bold" if bold else "regular")
            advance = face.getlength("0")
            left = x * s - (advance * len(value) if align_right else 0)
            baseline = y * s + face.getmetrics()[0]
            plain = "".join(" " if char in MARKS else char for char in value)
            pen.text((left, baseline), plain, font=face, fill=color, anchor="ls")
            for i, char in enumerate(value):
                if char in MARKS:
                    middle = left + (i + 0.5) * advance
                    pen.text((middle, baseline), char, font=font(size, "symbols"), fill=color, anchor="ms")

        def box(x, y, w, h, fill, outline, line=1):
            pen.rounded_rectangle((x * s, y * s, (x + w) * s, (y + h) * s), 5 * s, fill, outline, line * s)

        text(24, 20, "tamperlog", 20, bold=True)
        text(WIDTH - 24, 24, self.status[0], 15, self.status[1], True, align_right=True)

        # Chain
        w, h, gap, top = 104, 122, 16, 66
        for i, entry in enumerate(self.entries):
            arrival = min(1.0, max(0.0, self.shown - i))
            if arrival == 0:
                break
            state = self.signatures[i]
            x, y = 24 + i * (w + gap), top + round((1 - arrival) ** 2 * 26)
            if i == TARGET:
                x += self.shake
            fade = lambda color: mix(GROUND, color, arrival)  # noqa: E731
            if i > 0:
                broken = state is False
                color = fade(BAD if broken else OK if state else LINE)
                middle = (top + h / 2) * s
                left, right = (x - gap) * s, x * s
                if broken:
                    for dash in range(0, gap, 6):
                        pen.line((left + dash * s, middle, left + (dash + 3) * s, middle), color, 2 * s)
                else:
                    pen.line((left, middle, right, middle), color, 2 * s)
            outline = {None: LINE, True: OK, False: BAD}[state]
            box(x, y, w, h, fade(BAD_FILL if state is False else RAISED), fade(outline), 2 if state is False else 1)

            kind, detail = SHORT[entry["type"]]
            detail = detail or entry["payload"]["workstation"]
            changed = i == TARGET and self.value is not None
            text(x + 10, y + 9, "#{}".format(i), 15, fade(TEXT), True)
            text(x + 10, y + 34, kind, 13, fade(TEXT))
            text(x + 10, y + 52, self.value if changed else detail, 13, fade(BAD if changed else MUTED), changed)
            text(x + 10, y + 74, entry["hash"][:10], 12, fade(MUTED))
            label, color = {None: ("signed", MUTED), True: ("✓ Ed25519", OK), False: ("✕ hash", BAD)}[state]
            text(x + 10, y + 97, label, 13, fade(color), state is not None)

        # Terminal
        panel = 208
        box(24, panel, WIDTH - 48, HEIGHT - panel - 24, PANEL, LINE)
        for row, (line, color) in enumerate(self.lines[-11:]):
            text(40, panel + 13 + row * 20, line, 14, color)

        # Bundle leaving the ledger
        if self.bundle > 0:
            y = 330 - round((1 - self.bundle) ** 2 * 40)
            fade = lambda color: mix(PANEL, color, self.bundle)  # noqa: E731
            box(604, y, 232, 104, fade(RAISED), fade(OK), 2)
            text(620, y + 12, "bundle.json", 15, fade(TEXT), True)
            text(620, y + 36, "{} entries + proofs".format(len(self.entries)), 13, fade(MUTED))
            text(620, y + 54, "integrity report", 13, fade(MUTED))
            text(620, y + 76, "✓ signed, Ed25519", 13, fade(OK), True)
        return image.resize((WIDTH, HEIGHT), Image.LANCZOS)


def clip(line, limit=100):
    return line if len(line) <= limit else line[: limit - 1] + "…"


def render():
    entries, out = record()
    scene = Scene(entries)
    count = len(entries)

    # 1. Events arrive and extend the chain.
    scene.shown = 1.0
    scene.status = ("recording", MUTED)
    scene.hold(500)
    scene.type("tamperlog append audit.jsonl --key tamperlog.key --stdin < events.ndjson")
    for i in range(1, count):
        scene.say(clip(out["append"][i - 1], 88), MUTED)
        for step in range(1, 7):
            scene.shown = i + step / 6
            scene.hold()
        scene.hold(120)
    scene.hold(700)

    def sweep(bad=None):
        scene.signatures = [None] * count
        for i in range(count):
            scene.signatures[i] = i != bad
            scene.hold(130)

    # 2. Everything verifies.
    command = "tamperlog verify audit.jsonl --pubkey tamperlog.pub"
    scene.lines = []
    scene.status = ("verifying", MUTED)
    scene.type(command)
    sweep()
    scene.status = ("✓ intact", OK)
    scene.say(out["intact"][0], OK)
    for line in out["intact"][1:]:
        scene.say(clip(line), MUTED)
    scene.hold(1900)

    # 3. Someone edits the file.
    scene.lines = []
    scene.signatures = [None] * count
    scene.status = ("file changed on disk", BAD)
    scene.type("sed -i 's/\"newValue\":74,/\"newValue\":140,/' audit.jsonl   # PLC-07 setpoint")
    scene.value = "140 °C"
    for offset in (5, -5, 4, -4, 2, -2, 0):
        scene.shake = offset
        scene.hold()
    scene.hold(900)
    scene.type(command)
    sweep(bad=TARGET)
    scene.status = ("✕ tampered at #{}".format(TARGET), BAD)
    for line in out["tampered"]:
        if line:
            scene.say(clip(line), BAD if line.startswith("✖") or "error" in line else MUTED)
    scene.hold(3000)

    # 4. Restore and hand over a signed bundle.
    scene.lines = []
    scene.type("cp backup.jsonl audit.jsonl")
    scene.value = None
    scene.signatures = [True] * count
    scene.status = ("✓ intact", OK)
    scene.hold(500)
    scene.type("tamperlog export audit.jsonl --key tamperlog.key --out bundle.json")
    for line in out["export"]:
        scene.say(line, OK if line.startswith("✔") else MUTED)
    for step in range(1, 9):
        scene.bundle = step / 8
        scene.hold()
    scene.hold(700)
    scene.type("tamperlog verify --bundle bundle.json --pubkey tamperlog.pub")
    scene.say(out["bundle"][0], OK)
    scene.hold(3200)
    return scene


def build_palette():
    """The colours in use plus the steps between them that smooth edges need."""
    colors = []
    for back in (GROUND, PANEL, RAISED, BAD_FILL):
        for front in (TEXT, MUTED, OK, BAD, LINE, RAISED, BAD_FILL):
            colors += [mix(back, front, step / 8) for step in range(9)]
    unique = list(dict.fromkeys(colors))[:256]
    palette = Image.new("P", (1, 1))
    palette.putpalette([int(color[i:i + 2], 16) for color in unique for i in (1, 3, 5)])
    return palette


def main():
    scene = render()
    palette = build_palette()
    frames = [frame.quantize(palette=palette, dither=Image.NONE) for frame in scene.frames]
    OUT.parent.mkdir(exist_ok=True)
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=scene.durations, loop=0, optimize=False)
    print("{}: {} frames, {:.1f} s, {} KB".format(
        OUT.relative_to(ROOT), len(frames), sum(scene.durations) / 1000, OUT.stat().st_size // 1024
    ))


if __name__ == "__main__":
    main()

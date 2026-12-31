"""SHA-256 GUI Lab (Tkinter, standard library only). Keep beside integrity_checker.py."""
import contextlib
import hashlib
import io
import os
import struct
import tempfile
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk
import integrity_checker as ic

W, H = 960, 430
BLUE, GREEN, RED, GREY, YELLOW = "#1f5fbf", "#1b7f3b", "#c62828", "#e8eaed", "#ffd54f"
MONO = ("DejaVu Sans Mono", 10)
TITLE = ("DejaVu Sans", 14, "bold")
TEXT = ("DejaVu Sans", 11)


# ---------- SHA-256 written out, so the animation can show real round values ----------
def primes(n):
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out):
            out.append(k)
        k += 1
    return out


def iroot(x, r):
    lo, hi = 0, 1 << (x.bit_length() // r + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if mid ** r <= x else (lo, mid - 1)
    return lo


K = [iroot(p << 96, 3) & 0xFFFFFFFF for p in primes(64)]
H0 = [iroot(p << 64, 2) & 0xFFFFFFFF for p in primes(8)]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def pad(msg):
    return msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack(">Q", len(msg) * 8)


def rounds(block, state):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    history = []
    for i in range(64):
        t1 = (
            h
            + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25))
            + ((e & f) ^ (~e & g))
            + K[i]
            + w[i]
        ) & 0xFFFFFFFF
        t2 = (
            (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22))
            + ((a & b) ^ (a & c) ^ (b & c))
        ) & 0xFFFFFFFF
        a, b, c, d, e, f, g, h = (
            (t1 + t2) & 0xFFFFFFFF,
            a,
            b,
            c,
            (d + t1) & 0xFFFFFFFF,
            e,
            f,
            g,
        )
        history.append([a, b, c, d, e, f, g, h])
    return history


HISTORY = rounds(pad(b"abc"), H0)
DIGEST = "".join(f"{(x + y) & 0xFFFFFFFF:08x}" for x, y in zip(H0, HISTORY[-1]))
assert DIGEST == hashlib.sha256(b"abc").hexdigest()


def box(c, x, y, w, h, text, fill="white", outline="black", font=TEXT, fg="black"):
    c.create_rectangle(x, y, x + w, y + h, fill=fill, outline=outline, width=2)
    c.create_text(x + w / 2, y + h / 2, text=text, font=font, fill=fg, justify="center")


# ---------- animations: each draws one frame ----------
def anim_inside(c, s):
    """Inside SHA-256 for 'abc': 20 frames."""
    c.create_text(W / 2, 22, text="Inside SHA-256: what happens to 'abc'", font=TITLE)
    stage = 0 if s < 3 else 1 if s < 6 else 2 if s < 18 else 3
    for i, label in enumerate(["1. Message", "2. Pad to 512 bits", "3. 64 rounds", "4. Digest"]):
        box(c, 30 + i * 235, 48, 195, 44, label, fill=YELLOW if i == stage else GREY)
        if i < 3:
            c.create_line(225 + i * 235, 70, 265 + i * 235, 70, arrow="last", width=2)
    if stage == 0:
        for i, ch in enumerate("abc"):
            box(c, 340 + i * 95, 170, 80, 80, f"'{ch}'\n0x{ord(ch):02x}\n{ord(ch):08b}", font=MONO)
        c.create_text(W / 2, 300, text="3 characters = 3 bytes = 24 bits", font=TEXT)
    elif stage == 1:
        block = pad(b"abc")
        shown = [22, 44, 64][s - 3]
        for i in range(shown):
            x, y = 118 + (i % 16) * 45, 140 + (i // 16) * 42
            colour = "#bbdefb" if i < 3 else YELLOW if i == 3 else "#c8e6c9" if i >= 56 else GREY
            box(c, x, y, 41, 36, f"{block[i]:02x}", fill=colour, font=MONO)
        c.create_text(
            W / 2,
            340,
            text="blue = message    yellow = the 1 bit (0x80)    grey = zeros    green = length (24 bits = 0x18)",
            font=TEXT,
        )
    else:
        n = min(63, round((s - 6) * 63 / 11))
        values = HISTORY[n]
        c.create_text(W / 2, 130, text=f"Round {n + 1} of 64: eight 32-bit working values are mixed", font=TEXT)
        for i, (name, v) in enumerate(zip("abcdefgh", values)):
            box(c, 40 + i * 111, 160, 102, 58, f"{name}\n{v:08x}", fill="#fff3c4" if name in "ae" else "white", font=MONO)
        c.create_rectangle(40, 245, 920, 265, outline="black")
        c.create_rectangle(40, 245, 40 + 880 * (n + 1) / 64, 265, fill=BLUE, outline="")
        if stage == 3:
            c.create_text(W / 2, 305, text="Add the result to the starting values and join all eight:", font=TEXT)
            box(c, 120, 325, 720, 44, DIGEST, fill="#c8e6c9", font=("DejaVu Sans Mono", 12, "bold"))
            c.create_text(W / 2, 395, text="64 hex characters = 256 bits", font=TEXT)


def bits(text):
    n = int.from_bytes(hashlib.sha256(text.encode()).digest(), "big")
    return f"{n:0256b}"


def grid(c, x, y, values, other=None, upto=256, cell=9):
    for i, bit in enumerate(values):
        cx, cy = x + (i % 32) * cell, y + (i // 32) * cell
        fill = "#37474f" if bit == "1" else "white"
        if other and i < upto and other[i] != bit:
            fill = RED
        c.create_rectangle(cx, cy, cx + cell, cy + cell, fill=fill, outline="#b0bec5")


def anim_avalanche(c, s):
    """Avalanche effect: 9 frames."""
    a, b = bits("Pay Rs 1000 to Ravi"), bits("Pay Rs 9000 to Ravi")
    upto = min(256, s * 32)
    c.create_text(W / 2, 22, text="Avalanche effect: change one digit", font=TITLE)
    box(c, 90, 55, 300, 40, "Pay Rs 1000 to Ravi", font=MONO)
    box(c, 570, 55, 300, 40, "Pay Rs 9000 to Ravi", fill="#ffebee", font=MONO)
    grid(c, 96, 120, a)
    grid(c, 576, 120, b, a, upto)
    changed = sum(x != y for x, y in zip(a[:upto], b[:upto]))
    c.create_text(W / 2, 225, text="256-bit\nfingerprints", font=TEXT, justify="center")
    c.create_text(W / 2, 330, text=f"Compared {upto} bits: {changed} are different (red)", font=TITLE, fill=RED)


def anim_integrity(c, s):
    """Tamper detection: 16 frames."""
    c.create_text(W / 2, 22, text="Integrity check: a payment file on its way", font=TITLE)
    good = "T001,Ravi,1000\n"
    bad = "T001,Ravi,9000\n"
    h1 = hashlib.sha256(good.encode()).hexdigest()[:16]
    h2 = hashlib.sha256(bad.encode()).hexdigest()[:16]
    tampered = s >= 6
    box(c, 30, 90, 210, 90, "Bank system\nT001,Ravi,1000", fill="#e3f2fd", font=MONO)
    box(c, 720, 90, 210, 90, "Payment job", fill="#e3f2fd")
    box(c, 30, 230, 210, 60, f"Baseline hash\n{h1}...", fill="#c8e6c9", font=MONO)
    box(c, 375, 280, 210, 60, "Attacker", fill="#ffcdd2" if 5 <= s <= 8 else GREY)
    x = 250 + min(s, 10) * 33
    box(
        c,
        x - 5,
        105,
        140,
        60,
        (bad if tampered else good).strip().replace("T001,", "file\n"),
        fill="#ffebee" if tampered else "white",
        font=MONO,
    )
    if 5 <= s <= 8:
        c.create_line(480, 278, x + 65, 170, arrow="last", width=3, fill=RED)
        c.create_text(590, 230, text="1000 -> 9000", font=TITLE, fill=RED)
    if s >= 11:
        box(c, 720, 230, 210, 60, f"Re-computed\n{h2}...", fill="#ffcdd2", font=MONO)
    if s >= 13:
        c.create_line(240, 260, 720, 260, width=2, dash=(6, 4))
        box(c, 270, 370, 420, 45, "Hashes differ: STOP the payment", fill=RED, fg="white", font=TITLE)


ANIMATIONS = {
    "Inside SHA-256": (anim_inside, 20),
    "Avalanche effect": (anim_avalanche, 9),
    "Tamper detection": (anim_integrity, 16),
}

QUIZ = [
    ("How many hex characters does SHA-256 give?", ["32", "64", "256"], 1),
    ("One input character changes. About how much of the hash changes?", ["One character", "Half the bits", "Nothing"], 1),
    ("Can SHA-256 be decrypted?", ["Yes, with a key", "Yes, always", "No, it is not encryption"], 2),
    ("Why add HMAC to the baseline?", ["To stop a forged baseline", "To make hashing faster", "To shrink files"], 0),
    ("Which had a public collision in 2017?", ["SHA-256", "SHA-1", "SHA-3"], 1),
]


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SHA-256 Data Integrity Lab")
        self.geometry("1000x620")
        ttk.Style(self).theme_use("clam")
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True)
        self.job = None
        self.build_learn()
        self.build_text()
        self.build_files()
        self.build_quiz()

    def tab(self, name):
        frame = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(frame, text=name)
        return frame

    # ----- tab 1 -----
    def build_learn(self):
        f = self.tab("1. Learn (animated)")
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        self.topic = tk.StringVar(value="Inside SHA-256")
        for name in ANIMATIONS:
            ttk.Radiobutton(
                bar,
                text=name,
                value=name,
                variable=self.topic,
                command=lambda: self.show(0),
            ).pack(side="left", padx=8)
        ttk.Button(bar, text="Play", command=self.play).pack(side="right")
        ttk.Button(bar, text="Next step", command=lambda: self.show(self.step + 1)).pack(side="right", padx=6)
        self.canvas = tk.Canvas(f, width=W, height=H, bg="white", highlightthickness=0)
        self.canvas.pack(pady=10)
        self.show(0)

    def show(self, step):
        draw, total = ANIMATIONS[self.topic.get()]
        self.step = step % total
        self.canvas.delete("all")
        draw(self.canvas, self.step)

    def play(self):
        if self.job:
            self.after_cancel(self.job)

        def tick(i):
            self.show(i)
            if i < ANIMATIONS[self.topic.get()][1] - 1:
                self.job = self.after(600, tick, i + 1)

        tick(0)

    # ----- tab 2 -----
    def build_text(self):
        f = self.tab("2. Hash Text")
        self.msg = [tk.StringVar(value="Pay Rs 1000 to Ravi"), tk.StringVar(value="Pay Rs 9000 to Ravi")]
        self.out = [tk.StringVar(), tk.StringVar()]
        for i in range(2):
            ttk.Label(f, text=f"Message {'AB'[i]}", font=TEXT).pack(anchor="w")
            ttk.Entry(f, textvariable=self.msg[i], font=MONO, width=80).pack(anchor="w", pady=4)
            tk.Label(f, textvariable=self.out[i], font=MONO, bg=GREY).pack(anchor="w", pady=(0, 10))
            self.msg[i].trace_add("write", lambda *_: self.update_text())
        self.verdict = tk.Label(f, font=TITLE)
        self.verdict.pack(pady=4)
        self.bitmap = tk.Canvas(f, width=300, height=90, highlightthickness=0)
        self.bitmap.pack()
        ttk.Label(f, text="Task: make B equal to A, then add one space to B. What happens?", font=TEXT).pack(pady=8)
        self.update_text()

    def update_text(self):
        a, b = (v.get() for v in self.msg)
        for i, text in enumerate((a, b)):
            self.out[i].set(hashlib.sha256(text.encode()).hexdigest())
        changed = sum(x != y for x, y in zip(bits(a), bits(b)))
        self.verdict.config(
            text="MATCH: identical" if a == b else f"DIFFERENT: {changed} of 256 bits changed",
            fg=GREEN if a == b else RED,
        )
        self.bitmap.delete("all")
        grid(self.bitmap, 6, 6, bits(b), bits(a))

    # ----- tab 3 -----
    def build_files(self):
        f = self.tab("3. File Integrity")
        self.folder = tk.StringVar()
        self.key = tk.StringVar()
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="Folder").pack(side="left")
        ttk.Entry(row, textvariable=self.folder, width=62).pack(side="left", padx=6)
        ttk.Button(
            row,
            text="Browse",
            command=lambda: self.folder.set(filedialog.askdirectory() or self.folder.get()),
        ).pack(side="left")
        ttk.Label(row, text="Secret key").pack(side="left", padx=(16, 4))
        ttk.Entry(row, textvariable=self.key, show="*", width=16).pack(side="left")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=10)
        for label, cmd in [
            ("1 Create demo files", self.demo),
            ("2 Create baseline", self.baseline),
            ("3 Verify", self.verify),
            ("4 Simulate attack", self.attack),
            ("5 Forge baseline", self.forge),
        ]:
            ttk.Button(row, text=label, command=cmd).pack(side="left", padx=4)
        self.status = tk.Label(f, text="Press the buttons in order", font=TITLE, bg=GREY, pady=8)
        self.status.pack(fill="x")
        self.log = tk.Text(f, font=MONO, height=22)
        self.log.pack(fill="both", expand=True, pady=8)
        for tag, colour in [("bad", RED), ("good", GREEN)]:
            self.log.tag_config(tag, foreground=colour)

    def write(self, text):
        for line in text.splitlines():
            tag = (
                "bad"
                if any(k in line for k in ("FAIL", "ALERT", "MODIFIED", "DELETED", "ADDED"))
                else "good"
                if "PASS" in line
                else ""
            )
            self.log.insert("end", line + "\n", tag)
        self.log.see("end")

    def manifest(self):
        return str(Path(self.folder.get()).parent / "baseline.json")

    def run(self, func, *args):
        os.environ.pop("INTEGRITY_KEY", None)
        if self.key.get():
            os.environ["INTEGRITY_KEY"] = self.key.get()
        buffer, result = io.StringIO(), None
        try:
            with contextlib.redirect_stdout(buffer):
                result = func(*args)
        except (Exception, SystemExit) as error:
            buffer.write(f"ALERT: {error}\n")
        self.write(buffer.getvalue())
        return result

    def demo(self):
        demo = Path(tempfile.mkdtemp(prefix="lab_")) / "bank_data"
        demo.mkdir()
        (demo / "payments.csv").write_bytes(b"txn_id,payee,amount\nT001,Ravi,1000\nT002,Meena,2500\n")
        (demo / "config.ini").write_bytes(b"[server]\nport=8443\ndebug=false\n")
        (demo / "readme.txt").write_bytes(b"End-of-day batch files.\n")
        self.folder.set(str(demo))
        self.write("Demo folder created with 3 files")
        self.status.config(text="Demo files ready", bg=GREY, fg="black")

    def baseline(self):
        if not self.folder.get():
            return self.write("ALERT: choose a folder first")
        self.run(ic.create_baseline, self.folder.get(), self.manifest())
        self.status.config(text="Baseline saved", bg="#bbdefb", fg="black")

    def verify(self):
        if not self.folder.get():
            return self.write("ALERT: choose a folder first")
        ok = self.run(ic.verify, self.folder.get(), self.manifest())
        self.status.config(
            text="PASS: integrity intact" if ok else "FAIL: do not trust these files",
            bg=GREEN if ok else RED,
            fg="white",
        )

    def is_demo(self):
        p = Path(self.folder.get())
        if p.name == "bank_data" and p.parent.name.startswith("lab_"):
            return True
        self.write("ALERT: attack buttons work only on the demo folder (press 1 first)")
        return False

    def attack(self):
        if not self.is_demo():
            return
        demo = Path(self.folder.get())
        p = demo / "payments.csv"
        p.write_bytes(p.read_bytes().replace(b"Ravi,1000", b"Ravi,9000"))
        (demo / "readme.txt").unlink(missing_ok=True)
        (demo / "backdoor.sh").write_bytes(b"echo hacked\n")
        self.write("Attacker changed payments.csv, deleted readme.txt, added backdoor.sh")

    def forge(self):
        if not self.is_demo() or not Path(self.manifest()).exists():
            return self.write("ALERT: create a baseline first")
        import json

        record = json.loads(Path(self.manifest()).read_text())
        record["files"] = ic.scan(self.folder.get())
        Path(self.manifest()).write_text(json.dumps(record, indent=2))
        self.write("Attacker rewrote the hashes in baseline.json")

    # ----- tab 4 -----
    def build_quiz(self):
        f = self.tab("4. Skill Check")
        self.answers = []
        for n, (question, options, _) in enumerate(QUIZ, 1):
            ttk.Label(f, text=f"{n}. {question}", font=("DejaVu Sans", 11, "bold")).pack(anchor="w", pady=(8, 2))
            row = ttk.Frame(f)
            row.pack(anchor="w")
            var = tk.IntVar(value=-1)
            for i, option in enumerate(options):
                ttk.Radiobutton(row, text=option, variable=var, value=i).pack(side="left", padx=10)
            self.answers.append(var)
        ttk.Button(f, text="Check my score", command=self.score).pack(pady=14)
        self.result = tk.Label(f, font=TITLE)
        self.result.pack()

    def score(self):
        marks = sum(v.get() == q[2] for v, q in zip(self.answers, QUIZ))
        self.result.config(text=f"Score: {marks} / {len(QUIZ)}", fg=GREEN if marks >= 4 else RED)


if __name__ == "__main__":
    App().mainloop()

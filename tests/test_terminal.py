"""In a terminal the long lines are broken between words, and a pipe gets each in one line."""

import os
import re
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AWS = os.path.join(HERE, "samples", "aws")
RUNS = {
    "scan": ["scan", "--offline", os.path.join(AWS, "vulnerable.json")],
    "score": ["score", "--offline", os.path.join(AWS, "vulnerable.json")],
    "diff": ["diff", os.path.join(AWS, "vulnerable.json"), os.path.join(AWS, "clean.json")],
    "help": ["--help"],
}


def in_a_terminal(command, columns):
    """What a person sees there, without the colour codes."""
    import fcntl
    import struct
    import termios

    master, slave = os.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, columns, 0, 0))
    env = {k: v for k, v in os.environ.items() if k not in ("COLUMNS", "LINES")}
    run = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=dict(env, TERM="xterm"))
    os.close(slave)
    seen = b""
    while True:
        try:
            part = os.read(master, 65536)
        except OSError:  # Linux says so when the other end is closed
            break
        if not part:
            break
        seen += part
    run.wait()
    os.close(master)
    return re.sub("\033\\[[0-9;]*m", "", seen.decode()).replace("\r", "")


@unittest.skipUnless(shutil.which("jq") and hasattr(os, "openpty"), "needs jq and a terminal")
class TestTerminal(unittest.TestCase):
    def test_every_report_is_broken_between_words(self):
        for name, args in RUNS.items():
            command = ["bash", os.path.join(HERE, "raqib.sh"), *args]
            piped = subprocess.run(command, capture_output=True, text=True).stdout
            for columns in (50, 80):
                with self.subTest(report=name, columns=columns):
                    shown = in_a_terminal(command, columns)
                    self.assertEqual(shown.split(), piped.split())
                    self.assertLessEqual(max(map(len, shown.split("\n"))), columns)

    def test_a_pipe_gets_whole_lines(self):
        out = subprocess.run(["bash", os.path.join(HERE, "raqib.sh"), *RUNS["scan"]], capture_output=True, text=True).stdout
        self.assertGreater(max(map(len, out.split("\n"))), 100)


if __name__ == "__main__":
    unittest.main()

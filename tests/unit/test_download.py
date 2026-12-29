"""tools/sigma_test.py download(): a dropped connection is tried again, a wrong file is not."""
import hashlib
import http.client
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import sigma_test  # noqa: E402

DATA = b"events"
SHA = hashlib.sha256(DATA).hexdigest()


class Broken(io.BytesIO):
    def read(self, *_):
        raise http.client.IncompleteRead(b"eve", 3)


class Download(unittest.TestCase):
    def fetch(self, answers, sha=SHA):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(sigma_test.time, "sleep") as sleep, \
                mock.patch.object(sigma_test.urllib.request, "urlopen", side_effect=answers) as get:
            try:
                return sigma_test.download("https://x.test/f", sha, Path(tmp) / "a" / "f").read_bytes(), get.call_count
            finally:
                self.waits = [c.args[0] for c in sleep.call_args_list]
                self.left = (Path(tmp) / "a" / "f").exists()

    def test_a_dropped_connection_is_tried_again(self):
        self.assertEqual(self.fetch([Broken(), OSError("reset"), io.BytesIO(DATA)]), (DATA, 3))
        self.assertEqual(self.waits, [5, 20])

    def test_three_failures_are_an_error_and_leave_no_file(self):
        with self.assertRaises(http.client.IncompleteRead):
            self.fetch([Broken(), Broken(), Broken()])
        self.assertFalse(self.left)

    def test_a_wrong_file_is_not_tried_again(self):
        with self.assertRaisesRegex(RuntimeError, "want " + SHA):
            self.fetch([io.BytesIO(b"other")])
        self.assertEqual(self.waits, [])


if __name__ == "__main__":
    unittest.main()

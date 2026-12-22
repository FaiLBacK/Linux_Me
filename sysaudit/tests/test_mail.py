import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sysaudit import charts_mail, reports
from sysaudit.storage import EventLog


class MailTest(unittest.TestCase):
    @patch("sysaudit.mailer.send", return_value={})
    def test_latest(self, smtp):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            log = EventLog(str(root / "events.db"), str(root / "hmac.key"))
            try:
                log.add_events([{"type": str(i)} for i in range(101)])
                data = reports.collect(log)
                self.assertEqual(data["total"], 101)
                log.add_events(
                    [
                        {"type": kind, "pid": 42, "user": "alice"}
                        for kind in ("process_start", "process_exec")
                    ]
                )
                log.add_usage(
                    {("2026-01-01", "A", "alice"): (3, 5, 1), ("2026-01-01", "B", "alice"): (1, 5, 1)}
                )
                data = reports.collect(log, days=0, top=1)
                self.assertEqual(data["user_tasks"], [("alice", 1)])
                self.assertEqual(reports.cpu_shares(data), [("A", 75.0)])
                reports.save_charts(data, folder, ["cpu_share"])
                files = reports.save_charts(data, folder, ["app_time", "user_tasks"])
                log.add_events([{"type": "system", "summary": "новое", "details": "private"}])
                args = ("a@example.org", "", ["b@example.org"], files)
                charts_mail.send_charts(*args, eventlog=log)
                msg = smtp.call_args.args[5]
                parts = list(msg.iter_attachments())
                self.assertEqual(len(parts), 3)
                rows = [json.loads(line) for line in parts[-1].get_content().splitlines()]
                self.assertEqual([r["id"] for r in rows], list(range(104, 4, -1)))
                self.assertEqual(rows[0]["summary"], "новое")
                self.assertNotIn("details", rows[0])
                self.assertNotIn("chain", rows[0])
                inline = [p for p in msg.walk() if p.get_content_disposition() == "inline"]
                self.assertEqual(len(inline), 2)
                for part in inline:
                    self.assertIn(
                        "cid:" + part["Content-ID"][1:-1], msg.get_body(("html",)).get_content()
                    )
                charts_mail.send_charts(*args, attach=False)
                self.assertFalse(list(smtp.call_args.args[5].iter_attachments()))
            finally:
                log.close()

    def test_summary(self):
        text, body = charts_mail.compose([], {"total_events": 3}, host="a&b")
        self.assertRegex(text.splitlines()[2], r"Сформирован: \d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")
        self.assertIn("событий: 3", body)
        self.assertIn("a&amp;b", body)

    @patch("sysaudit.reports._is_human", side_effect=lambda user: user != "root")
    def test_user_totals(self, is_human):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            log = EventLog(str(root / "events.db"), str(root / "hmac.key"))
            try:
                log.add_usage(
                    {
                        ("2026-01-01", "app", "alice"): (3, 5, 2),
                        ("2026-01-01", "app", "bob"): (2, 4, 1),
                        ("2026-01-01", "app", "root"): (7, 9, 3),
                    }
                )
                data = reports.collect(log, days=0, human_only=True)
                self.assertEqual(data["user_tasks"], [("alice", 2), ("bob", 1)])
                self.assertEqual(data["apps_wall"], [{"app": "app", "cpu": 5, "wall": 9, "launches": 3}])
            finally:
                log.close()

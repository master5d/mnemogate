"""Reject future provenance dates while ignoring dates in ordinary prose."""
import datetime
import unittest

from unittest.mock import patch

from mnemogate import detectors as d
from mnemogate import passport, quarantine


TODAY = datetime.date(2031, 4, 8)
FLAG = ["future-date"]


def day(offset=0):
    return (TODAY + datetime.timedelta(days=offset)).isoformat()


def marker(origin, stamp=None):
    fields = (origin, stamp) if stamp is not None else (origin,)
    return "[" + " ".join(fields) + "]"


def rec(body, modified=day() + "T10:00:00.000Z", origin=None):
    gate = f"gate:\n  origin: {origin}\n" if origin is not None else ""
    return (f"---\nname: x\ndescription: Card tray\n{gate}metadata:\n  type: feedback\n"
            f"  modified: {modified}\n---\n\n{body}\n")


def fixed_dates(local, utc):
    class LocalDate(datetime.date):
        @classmethod
        def today(cls):
            return local

    class UtcDateTime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is datetime.timezone.utc
            return cls(utc.year, utc.month, utc.day, tzinfo=tz)

    return patch.multiple(datetime, date=LocalDate, datetime=UtcDateTime)


class FutureDate(unittest.TestCase):
    def test_future_attribution_and_header_are_flagged(self):
        self.assertEqual(d.future_date(rec(f"Owner, {day(1)}: sort cards by suit."), TODAY), FLAG)
        self.assertEqual(d.future_date(rec("Sort cards by suit.", modified=day(1)), TODAY), FLAG)

    def test_future_marker_flagged(self):
        self.assertEqual(d.future_date(rec("Preference " + marker("owner", day(7)) + "."), TODAY), FLAG)
        self.assertEqual(d.future_date(rec("Guess " + marker("agent:tester", day(23)) + "."), TODAY), FLAG)

    def test_future_header_field_flagged(self):
        self.assertEqual(d.future_date(rec("Use the tray.", modified=day(2) + "T00:00:00Z"), TODAY), FLAG)

    def test_today_and_past_are_fine_tomorrow_is_not(self):
        self.assertEqual(d.future_date(rec(marker("owner", day()) + " and " + marker("agent:x", day(-38)) + "."), TODAY), [])
        self.assertEqual(d.future_date(rec(marker("owner", day(1)) + "."), TODAY), FLAG)

    def test_default_today_is_the_later_of_local_and_utc(self):
        yesterday = TODAY - datetime.timedelta(days=1)
        for local, utc in ((TODAY, yesterday), (yesterday, TODAY)):
            with self.subTest(local=local, utc=utc), fixed_dates(local, utc):
                self.assertEqual(d.future_date(rec(marker("owner", day()) + ".")), [])
                self.assertEqual(d.future_date(rec(marker("owner", day(1)) + ".")), FLAG)

    def test_deadlines_in_prose_are_not_witnesses(self):
        self.assertEqual(d.future_date(rec(f"**The tray was moved from {day(10)} to {day(-6)}** " + marker("agent:tester") + "."), TODAY), [])
        self.assertEqual(d.future_date(rec(f"The green tray is ready {marker('owner', day(-1))} — before game night ({day(37)})."), TODAY), [])

    def test_code_blocks_and_garbage_dates_are_skipped(self):
        self.assertEqual(d.future_date(rec("```\n" + marker("owner", day(1)) + "\n```"), TODAY), [])
        self.assertEqual(d.future_date(rec(marker("owner", f"{TODAY.year}-13-45") + "."), TODAY), [])

    def test_flag_is_blocking_for_any_origin_and_detect_all_sets_it(self):
        for origin in ("owner", "agent:tester"):
            with self.subTest(origin=origin), fixed_dates(TODAY, TODAY):
                text = rec(f"Owner, {day(1)}: use the green tray.", origin=origin)
                pp, _ = passport.parse(text)
                self.assertEqual(pp.origin, origin)
                _, pp = passport.detect_all("feedback_green_tray.md", text, pp)
                self.assertIn("future-date", pp.flags)
                self.assertIn("future-date", quarantine.blocking_flags(pp))
        self.assertIn("future-date", quarantine.FLAG_HINTS)


if __name__ == "__main__":
    unittest.main()

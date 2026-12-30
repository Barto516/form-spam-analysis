"""Testy na zmyślonych zgłoszeniach. Adresy są z puli dla dokumentacji."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd
from matplotlib import pyplot as plt

import analyze
from charts import draw_sources
from spam import (
    CHECK,
    NORMAL,
    SPAM,
    classify,
    compare_rules,
    find_sources_to_block,
    share_stopped_later,
)

PERSON = {
    "timestamp": "2025-01-05 12:00:00",
    "ip": "192.0.2.1",
    "email": "anna@example.com",
    "subject": "Pytanie o ofertę",
    "message_length": 200,
    "country": "PL",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
    "referrer": "direct",
    "form_fill_time_sec": 60,
    "honeypot_field": None,
}
SIMPLE_BOT = PERSON | {
    "ip": "203.0.113.5",
    "email": "promo@spam.example",
    "subject": "Make money fast",
    "user_agent": "python-requests/2.28.0",
    "form_fill_time_sec": 2,
    "honeypot_field": "filled",
}
CLEVER_BOT = SIMPLE_BOT | {
    "subject": "Security alert",
    "user_agent": "Mozilla/5.0 (compatible; MSIE 9.0)",
    "honeypot_field": None,
}
ANGRY_CLIENT = PERSON | {
    "ip": "192.0.2.99",
    "email": "jan@example.com",
    "subject": "To jest skandal!!!",
    "form_fill_time_sec": 3,
}


def classified(*submissions: dict) -> pd.DataFrame:
    data = pd.DataFrame(submissions)
    data["timestamp"] = pd.to_datetime(data["timestamp"])
    return classify(data)


def label(submission: dict) -> str:
    return classified(submission)["label"].iloc[0]


def group(submission: dict) -> str:
    return classified(submission)["group"].iloc[0]


class ClassifyTests(unittest.TestCase):
    def test_person_is_not_spam(self):
        self.assertEqual(label(PERSON), NORMAL)

    def test_simple_bot_is_spam(self):
        self.assertEqual(label(SIMPLE_BOT), SPAM)

    def test_bot_that_avoids_the_trap_is_spam(self):
        self.assertEqual(label(CLEVER_BOT), SPAM)

    def test_one_signal_is_not_enough(self):
        for signal in (
            {"form_fill_time_sec": 3},
            {"honeypot_field": "filled"},
            {"user_agent": "python-requests/2.28.0"},
            {"user_agent": "Mozilla/5.0 (compatible; MSIE 9.0)"},
            {"user_agent": None},
        ):
            with self.subTest(signal=signal):
                self.assertEqual(label(PERSON | signal), CHECK)

    def test_ten_seconds_is_still_a_person(self):
        self.assertEqual(label(PERSON | {"form_fill_time_sec": 10}), NORMAL)
        self.assertEqual(label(PERSON | {"form_fill_time_sec": 9}), CHECK)

    def test_spam_is_divided_by_subject(self):
        for subject, name in (
            ("Buy cheap watches!!!", "Reklamy"),
            ("Boost your SEO ranking!", "SEO"),
            ("Urgent: Verify your account", "Phishing"),
            ("Security alert", "Phishing"),
            ("Hello", "Inny spam"),
            (None, "Inny spam"),
        ):
            with self.subTest(subject=subject):
                self.assertEqual(
                    group(SIMPLE_BOT | {"subject": subject}), name
                )

    def test_subject_alone_does_not_make_spam(self):
        self.assertEqual(group(PERSON | {"subject": "Security alert"}), NORMAL)


class SourcesToBlockTests(unittest.TestCase):
    def blocked(self, *submissions: dict) -> dict[str, int]:
        data = classified(*submissions)
        return find_sources_to_block(data, "ip").to_dict()

    def test_source_of_spam_is_blocked(self):
        self.assertEqual(self.blocked(*[SIMPLE_BOT] * 10), {"203.0.113.5": 10})

    def test_few_messages_are_not_enough(self):
        self.assertEqual(self.blocked(*[SIMPLE_BOT] * 9), {})

    def test_source_shared_with_a_person_is_not_blocked(self):
        neighbour = PERSON | {"ip": SIMPLE_BOT["ip"]}
        self.assertEqual(self.blocked(*[SIMPLE_BOT] * 50, neighbour), {})

    def test_angry_client_is_not_blocked(self):
        self.assertEqual(self.blocked(*[ANGRY_CLIENT] * 200), {})

    def test_list_from_the_first_week_stops_later_spam(self):
        day_7 = SIMPLE_BOT | {"timestamp": "2025-01-07 23:59:00"}
        day_8 = SIMPLE_BOT | {"timestamp": "2025-01-08 00:01:00"}
        new_bot = day_8 | {"ip": "203.0.113.77"}
        data = classified(*[day_7] * 10, *[day_8] * 3, new_bot, PERSON)
        self.assertEqual(share_stopped_later(data), 0.75)


class RulesTests(unittest.TestCase):
    def test_single_signal_misses_bots_or_hurts_clients(self):
        rules = compare_rules(
            classified(*[SIMPLE_BOT] * 3, *[CLEVER_BOT] * 2, ANGRY_CLIENT)
        )
        self.assertEqual(rules["tylko wypełniona pułapka"], (3, 0))
        self.assertEqual(rules["tylko czas poniżej 10 s"], (5, 1))
        self.assertEqual(rules["co najmniej 2 sygnały"], (5, 0))


class ChartTests(unittest.TestCase):
    def names_on_chart(self, *submissions: dict) -> list[str]:
        self.addCleanup(plt.close, "all")
        figure = draw_sources(classified(*submissions))
        return [name.get_text() for name in figure.axes[0].get_yticklabels()]

    def test_clients_are_shown_without_ip(self):
        self.assertEqual(
            self.names_on_chart(
                *[SIMPLE_BOT] * 10, *[ANGRY_CLIENT] * 2, PERSON
            ),
            [
                "najaktywniejszy zwykły adres",
                "klient do sprawdzenia",
                "203.0.113.5",
            ],
        )

    def test_missing_group_is_skipped(self):
        self.assertEqual(
            self.names_on_chart(*[SIMPLE_BOT] * 10), ["203.0.113.5"]
        )


class ScriptTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)

    def run_script(self, submissions: list[dict]) -> str:
        pd.DataFrame(submissions).to_csv("submissions.csv", index=False)
        with (
            patch("sys.argv", ["analyze.py"]),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            analyze.main()
        return output.getvalue()

    def test_report_lists_and_charts(self):
        night_bot = SIMPLE_BOT | {"timestamp": "2025-01-20 03:00:00"}
        report = self.run_script(
            [PERSON] * 7 + [SIMPLE_BOT] * 11 + [night_bot, ANGRY_CLIENT]
        )
        self.assertRegex(report, r"spam +12 +60,0%")
        self.assertRegex(report, r"do sprawdzenia +1 +5,0%")
        self.assertRegex(report, r"spam +12:00 \(11\), 3:00 \(1\)")
        self.assertIn("1 zgłoszeń, w tym 1 to spam", report)
        self.assertIn("zatrzymałaby 100% późniejszego spamu", report)
        self.assertIn("jan@example.com, IP 192.0.2.99", report)
        results = Path("results")
        self.assertEqual(
            (results / "blocked_ips.txt").read_text(), "203.0.113.5\n"
        )
        self.assertEqual(
            (results / "blocked_domains.txt").read_text(), "spam.example\n"
        )
        self.assertEqual(len(list(results.glob("*.png"))), 4)

    def test_month_is_divided_into_weeks(self):
        report = self.run_script(
            [
                PERSON | {"timestamp": f"2025-01-{day} 12:00:00"}
                for day in ("01", "07", "08")
            ]
        )
        self.assertRegex(report, r"1-7 +2 +0 +0,0%")
        self.assertRegex(report, r"8-8 +1 +0 +0,0%")

    def test_month_without_spam(self):
        report = self.run_script([PERSON] * 3)
        self.assertRegex(report, r"spam +0 +0,0%")
        self.assertRegex(report, r"\(nie blokować\)\n-+\nbrak\n")
        self.assertEqual(Path("results/blocked_ips.txt").read_text(), "")

    def test_wrong_files_are_explained(self):
        february = PERSON | {"timestamp": "2025-02-01 12:00:00"}
        no_trap = {k: v for k, v in PERSON.items() if k != "honeypot_field"}
        for submissions, reason in (
            ([PERSON, february], "więcej niż jednego miesiąca"),
            ([no_trap], "brakuje kolumn: honeypot_field"),
        ):
            with (
                self.subTest(reason=reason),
                self.assertRaisesRegex(SystemExit, reason),
            ):
                self.run_script(submissions)

    def test_missing_file_is_explained(self):
        with (
            patch("sys.argv", ["analyze.py", "nope.csv"]),
            self.assertRaisesRegex(SystemExit, "Nie ma pliku nope.csv"),
        ):
            analyze.main()

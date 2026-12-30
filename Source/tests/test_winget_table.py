"""winget prints its table in the language of Windows, lined up by terminal columns."""

import unittest

from reconspace.windows_collectors import _newer_copy_installed, parse_winget_table

RULE = "-" * 90


def table(*lines):
    return "   - \r   \\ \r" + "\r\n".join((lines[0], RULE, *lines[1:])) + "\r\n"


class WingetTableTests(unittest.TestCase):
    def test_english(self):
        rows = parse_winget_table(table(
            "Name                    Id                       Version      Available  Source",
            "Google Chrome           Google.Chrome            131.0.1      132.0.2    winget",
            "7-Zip 24.08 (x64)       7zip.7zip                24.08                   winget",
            "Some App                ARP\\Machine\\X64\\Some     < 1.0",
            "2 upgrades available.",
        ))
        self.assertEqual([(r["name"], r["id"], r["version"], r["available"], r["source"]) for r in rows], [
            ("Google Chrome", "Google.Chrome", "131.0.1", "132.0.2", "winget"),
            ("7-Zip 24.08 (x64)", "7zip.7zip", "24.08", "", "winget"),
            ("Some App", "ARP\\Machine\\X64\\Some", "1.0", "", ""),
        ])

    def test_translated_headers(self):
        rows = parse_winget_table(table(
            "Nome            ID              Versione  Disponibile  Origine",
            "Git             Git.Git         2.40      2.41         winget",
        ))
        self.assertEqual((rows[0]["id"], rows[0]["version"], rows[0]["available"]), ("Git.Git", "2.40", "2.41"))

    def test_wide_characters_and_two_word_headers(self):
        rows = parse_winget_table(table(
            "이름            장치 ID                 버전      사용 가능  원본",
            "Ego Lite        CitroLabs.EgoLite       1.0       1.2        winget",
            "크롬            Google.Chrome           131.0     132.0      winget",
        ))
        self.assertEqual([(r["name"], r["id"], r["available"]) for r in rows], [("Ego Lite", "CitroLabs.EgoLite", "1.2"), ("크롬", "Google.Chrome", "132.0")])

    def test_a_list_without_updates_has_no_available_column(self):
        rows = parse_winget_table(table("Nombre     Id          Versión   Origen", "Git        Git.Git     2.41      winget"))
        self.assertEqual((rows[0]["available"], rows[0]["source"]), ("", "winget"))

    def test_no_table(self):
        self.assertIsNone(parse_winget_table("No installed package found matching input criteria."))

    def test_an_update_another_copy_already_has_is_not_offered(self):
        stray = {"id": "A.B", "version": "26.1", "available": "2026.1.1"}
        self.assertTrue(_newer_copy_installed(stray, [stray, {"id": "A.B", "version": "2026.2", "available": ""}]))
        self.assertFalse(_newer_copy_installed(stray, [stray, {"id": "A.B", "version": "3.0", "available": ""}]))
        self.assertFalse(_newer_copy_installed(stray, [stray, {"id": "C.D", "version": "2026.2", "available": ""}]))


if __name__ == "__main__":
    unittest.main()

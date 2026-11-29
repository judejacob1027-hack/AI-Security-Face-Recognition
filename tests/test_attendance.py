def test_attendance_duplicate_rule():
    records = [
        ("JUDE", "2026-10-13")
    ]

    def already_marked(name, date):
        return any(
            existing_name.lower() == name.lower()
            and existing_date == date
            for existing_name, existing_date in records
        )

    assert already_marked("JUDE", "2026-10-13") is True
    assert already_marked("jude", "2026-10-13") is True
    assert already_marked("JUDE", "2026-10-14") is False

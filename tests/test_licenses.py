import pytest

from cra_robot.licenses import detect_license_text, from_classifiers, to_spdx_expression


@pytest.mark.parametrize("text,expected", [
    ("Apache License 2.0", "Apache-2.0"), ("Apache 2.0", "Apache-2.0"), ("BSD-3-Clause", "BSD-3-Clause"),
    ("(MIT OR Apache-2.0)", "MIT OR Apache-2.0"), ("mit", "MIT"), ("BSD", None), ("Proprietary", None),
    ("GPL-2.0-only WITH Linux-syscall-note", "GPL-2.0-only WITH Linux-syscall-note"), ("MIT AND", None),
    ("LGPLv2.1", "LGPL-2.1-only"), ("Apache-2.0, BSD-3-Clause", "Apache-2.0 AND BSD-3-Clause")])
def test_expressions(text, expected):
    assert to_spdx_expression(text) == expected


def test_classifiers_ambiguous_bsd_is_not_guessed():
    assert from_classifiers(["License :: OSI Approved :: MIT License"]) == "MIT"
    assert from_classifiers(["License :: OSI Approved :: BSD License"]) is None


def test_license_text_detection():
    assert detect_license_text("Apache License\nVersion 2.0, January 2004") == "Apache-2.0"
    mit = 'Permission is hereby granted, free of charge, to any person ... THE SOFTWARE IS PROVIDED "AS IS"'
    assert detect_license_text(mit) == "MIT"
    assert detect_license_text("/* SPDX-License-Identifier: BSD-3-Clause */") == "BSD-3-Clause"
    assert detect_license_text(mit + "\nGNU GENERAL PUBLIC LICENSE Version 2") is None  # composite: do not pick one
    assert detect_license_text("All rights reserved.") is None

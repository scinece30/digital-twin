# SPDX-License-Identifier: Apache-2.0
from pathlib import Path


def test_prototype_specification_is_present():
    assert Path("SPEC.md").is_file()

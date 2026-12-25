# SPDX-License-Identifier: GPL-3.0-or-later
"""Module entry point for python3 -m sim2softsim."""

import sys

from .cli import main

raise SystemExit(main(sys.argv[1:]))

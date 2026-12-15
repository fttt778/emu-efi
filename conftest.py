"""Shared pytest configuration.

Why this file exists
--------------------
Unicorn probes candidate guest addresses by catching access violations inside
``uc_mem_map``. On Windows, pytest enables Python's ``faulthandler`` by default,
and faulthandler installs a *vectored exception handler* that runs before
Unicorn's own fault handling. The probe still succeeds, but faulthandler prints
"Windows fatal exception: access violation" with a full Python stack on every
``mem_map`` call, which buries the real test output.

The fix lives in ``pytest.ini``, not here::

    addopts = -q -p no:faulthandler

That disables the *plugin*, which is what matters. Calling
``faulthandler.disable()`` at import time -- as an earlier version of this file
did -- does not work, because the plugin enables the handler again during its
own setup, after this module has already been imported.

The second reason to keep this file: it puts the project root on ``sys.path`` so
``import emuefi`` works when pytest is invoked from anywhere, without requiring
an install. The package still installs normally; this is a convenience for
running the tests straight out of a checkout.
"""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

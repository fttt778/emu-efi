"""``python -m emuefi`` is the same as the ``uefi`` command.

Keeping both means a checkout works without installing: ``python -m emuefi api
boot`` runs from the repository, which matters when the point of the tool is to
inspect a firmware interface on a machine where you would rather not install
anything.
"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

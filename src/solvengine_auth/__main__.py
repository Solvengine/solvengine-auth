import logging
import sys

from .cli import main

# Betriebslog des Moduls nach stderr (nur der eigene Logger): stdout bleibt die Ausgabe für den Aufrufer.
_log = logging.getLogger("solvengine_auth")
_log.addHandler(logging.StreamHandler())
_log.setLevel(logging.INFO)
sys.exit(main())

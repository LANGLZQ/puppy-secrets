#!/usr/bin/env python3
import sys
from secretscore.cli import main
if __name__=="__main__":
    if len(sys.argv)>1: raise SystemExit(main(sys.argv[1:]))
    from secretscore.gui import run; run()

#!/usr/bin/env python3
import subprocess, sys
cmd=[sys.executable,"-m","PyInstaller","--noconfirm","--onefile","--windowed","--name","puppy-secrets","--collect-all","secretscore","puppy_secrets.py"]
print("Running:"," ".join(cmd)); raise SystemExit(subprocess.call(cmd))

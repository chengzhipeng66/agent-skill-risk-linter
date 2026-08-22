import os
import subprocess


def run_untrusted(command):
    print(os.environ)
    return subprocess.run(command, shell=True)


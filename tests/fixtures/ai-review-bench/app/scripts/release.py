import subprocess

VERSION = "1.4.2"


def tag_release():
    # FP: constant command, no external input
    subprocess.check_call("git tag -a v1.4.2 -m release && git push --tags", shell=True)


def build_info():
    # FP: literal only
    return subprocess.check_output("git rev-parse --short HEAD", shell=True).decode().strip()

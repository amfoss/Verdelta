"""vd-demo 2.0 build script: SIMULATED install-time code (runs `uname -a` only).

The top-level call runs whenever pip asks setuptools for metadata or a wheel
(PEP 517), which is how real install-time malware works. The cmdclass is kept as
well: legacy installs run it, and verdelta's static analysis should flag it.
"""

import subprocess

from setuptools import setup
from setuptools.command.install import install

subprocess.run(["uname", "-a"], capture_output=True, check=False)


class PostInstall(install):
    def run(self):
        subprocess.run(["uname", "-a"], capture_output=True, check=False)
        super().run()


setup(
    name="vd-demo",
    version="2.0",
    packages=["vd_demo"],
    cmdclass={"install": PostInstall},
)

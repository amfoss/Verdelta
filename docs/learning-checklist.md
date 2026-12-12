# Learning checklist

Levels: **Master** = explain it to a friend without notes. **Working** = use it and fix simple problems. **Aware** = know what it is and why it matters.

Do an awareness pass over everything first (rough time per topic: 30 to 60 minutes). Then go deep on the Master items.

## A. Linux and operating system foundations

- [ ] **1. Command line and filesystem** (Working)
  - Know it when: you can say where a user's SSH keys and cloud credentials live and why a package reading them is suspicious.
  - Learn: Missing Semester, the shell and tooling lectures. https://missing.csail.mit.edu/
- [ ] **2. Processes** (Working)
  - Know it when: you can explain what fork, exec, and wait do, and draw the process tree for `pip install`.
  - Learn: OSTEP chapters on processes and the process API. https://pages.cs.wisc.edu/~remzi/OSTEP/
- [ ] **3. System calls** (Working)
  - Know it when: you can say what openat, read, write, execve, clone, connect, unlink, and rename each do.
  - Learn: Linux man pages, section 2, and the Julia Evans zines. https://wizardzines.com/
- [ ] **4. strace** (Master)
  - Know it when: you can explain every line of a trace of a small program, and you know what `-f`, `-e trace=file`, `-e trace=network`, `-e trace=process`, `-o`, and `-tt` do.
  - Learn: https://man7.org/linux/man-pages/man1/strace.1.html

## B. Isolation and safety

- [ ] **5. Virtual machines and snapshots** (Master)
  - Know it when: you have a VM, a clean snapshot, and you roll back without thinking.
  - Learn: UTM documentation. https://mac.getutm.app/
- [ ] **6. Network isolation** (Working)
  - Know it when: you can say what a package can still attempt when the network is off, and what shows up in a trace.
- [ ] **7. Containers and namespaces** (Aware)
  - Know it when: you can say why you chose a VM over bubblewrap or Docker for the first version.
  - Learn: https://github.com/containers/bubblewrap

## C. Python packaging

- [ ] **8. How packages are distributed** (Working)
  - Know it when: you can explain source archives versus wheels, and what a version is on PyPI.
  - Learn: Python Packaging User Guide. https://packaging.python.org/
- [ ] **9. Install time versus import time** (Master)
  - Know it when: you can say what code runs when a source package is built, when a wheel is installed, and when a module is imported. Include `.pth` files and entry points.
  - Prove it: trace an install and an import of a harmless package in your VM.
- [ ] **10. Dependency resolution and virtual environments** (Working)
  - Know it when: you can list the full dependency tree of a package from the command line.
  - Learn: pip's installation report option, and uv. https://docs.astral.sh/uv/
- [ ] **11. PyPI metadata** (Working)
  - Know it when: you can fetch a package's versions and dependencies from the JSON interface.
  - Learn: https://docs.pypi.org/api/json/

## D. Security context

- [ ] **12. Supply chain attack patterns** (Working)
  - Know it when: you can describe typosquatting, dependency confusion, a hijacked maintainer account, and a malicious update, and what each looks like in a trace.
- [ ] **13. Existing tools** (Working)
  - Know it when: you can say what PipCanary, GuardDog, OpenSSF Package Analysis, and Bumblebee each check, and what each does not.
- [ ] **14. Reading research papers** (Working)
  - Know it when: you can write two sentences on what OSCAR, PyFEX, eDySec, and the Froh paper each found.
  - Learn: https://arxiv.org/pdf/2409.09356 , https://arxiv.org/pdf/2606.02196 , https://arxiv.org/pdf/2604.26219

## E. Engineering and evaluation

- [ ] **15. Python for command line tools** (Working)
  - Know it when: you can run a subprocess, parse its output, use dataclasses, build a small command line interface, and test it with pytest.
  - Learn: https://docs.pytest.org/
- [ ] **16. Cleaning and comparing trace data** (Master)
  - Know it when: you can explain why two clean runs differ, and how you remove process numbers and temporary names before comparing.
- [ ] **17. Evaluation basics** (Working)
  - Know it when: you can explain precision, recall, and false alarm rate, and why ten samples prove little.
- [ ] **18. Git and GitHub workflow** (Working)
  - Know it when: you open an issue first, work on a branch, and write Conventional Commits.

## Master list, in plain words

1. Reading strace output.
2. Install time versus import time.
3. Running suspicious code only inside a snapshot VM.
4. Cleaning and comparing trace data.

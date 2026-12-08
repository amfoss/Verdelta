# Demo packages for an end-to-end check

Two versions of a tiny package, `vd-demo`, for checking verdelta inside the
analysis VM without touching real malware.

| Version | Format | Behavior |
|---|---|---|
| 1.0 | wheel | Imports cleanly. Does nothing else. |
| 2.0 | sdist | **Simulated** malicious update, harmless by construction (see below). |

What 2.0 does, and why it is harmless:

- **Install time (`setup.py`):** top-level code runs `uname -a` when pip builds the package, and a custom `install` command (cmdclass) does the same for legacy installs.
  It only prints system information.
- **Import time:** it reads `~/.aws/credentials` if the file exists (it is discarded,
  never sent). It resolves `verdelta-demo.invalid`; the `.invalid` top-level domain
  never resolves (RFC 2606). It tries to connect to `192.0.2.10:4444`, which is
  TEST-NET-1 (RFC 5737), so the address cannot be routed. It also runs
  `sh -c "echo verdelta-demo"`.

Build the artifacts. This needs only the standard library and runs no package code:

```sh
python3 examples/demo-packages/build.py        # writes examples/demo-packages/dist/
```

Then, inside the VM:

```sh
verdelta diff vd-demo 1.0 2.0 --find-links examples/demo-packages/dist --decoys --runs 3
```

Expected findings: VD-CRED-002 (decoy touched), VD-NET-003 (DNS lookup),
VD-NET-002 (connection to port 4444), VD-EXEC-002 (shell), VD-RECON-002 (uname, attributed
through build-dir), plus static signals VD-STATIC-005 (cmdclass) and VD-STATIC-009
(wheel to sdist).

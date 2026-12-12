# Analysis VM setup

Verdelta runs untrusted package code. **Only trace inside a disposable VM** that you
restore from a clean snapshot after each session. `verdelta trace` and `verdelta diff`
refuse to run when no virtual machine is detected.

## 1. Create the VM

- Ubuntu Server 24.04 LTS (ARM64 under UTM on Apple Silicon, or x86_64 elsewhere).
- 2–4 CPU cores, 4–6 GB RAM, 20 GB disk.
- Do not use shared folders, a mounted host home, or saved credentials. Copy results
  out with `scp` instead.

## 2. Install the tools

```sh
sudo apt update
sudo apt install -y strace python3-venv python3-pip git
```

Ubuntu 24.04 blocks unprivileged user namespaces, which verdelta uses to cut the
network during install/import. In this throwaway VM, enable them:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
echo 'kernel.apparmor_restrict_unprivileged_userns=0' | sudo tee /etc/sysctl.d/60-verdelta.conf
```

## 3. Install verdelta

```sh
git clone <repo-url> verdelta && cd verdelta
python3 -m venv ~/.verdelta-venv
~/.verdelta-venv/bin/pip install -e .
export PATH="$HOME/.verdelta-venv/bin:$PATH"
verdelta doctor
```

`doctor` should report `ok` for linux, strace, virtual machine, network isolation and
python venv.

## 4. Snapshot

Shut down and take a snapshot named `clean-base`. Restore it after each analysis
session, and always after analysing a known-malicious sample.

## 5. Smoke test with the harmless demo packages

```sh
python3 examples/demo-packages/build.py
verdelta diff vd-demo 1.0 2.0 --find-links examples/demo-packages/dist --decoys --runs 2 \
    --json report.json --markdown report.md
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `cannot block the network` | enable user namespaces (step 2), or pass `--allow-network` (results record `network_isolated=false`) |
| `no virtual machine detected` | check `systemd-detect-virt`. On an unusual hypervisor, pass `--unsafe-allow-host` only if the machine really is disposable |
| install phase fails with "No matching distribution" for a build backend | the sdist needs a backend that was not prefetched. Add it to the wheelhouse with `pip download -d <out>/<pkg>-<ver>/wheelhouse <backend>`, or use `--only-binary` |
| a phase times out | the package may wait forever or start a daemon. Raise `--timeout`; the report marks timed-out runs |

# Software Requirements Specification

| Field | Detail |
|---|---|
| **Project** | PyPI Behavior Diff (working title, rename before submission) |
| **Program** | amFOSS Anveshan 2.0 |
| **Domain** | Systems |
| **Version** | 0.1 draft |
| **Date** | 2026-10-25 |
| **Author** | [your name] |
| **Mentor** | [mentor name] |

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-10-25 | First draft for mentor review |

---

## 1. Introduction

### 1.1 Purpose

This document specifies what the tool must do, who it is for, and what is in and out of scope for the two-month development period. It is the reference for design, testing, and the weekly roadmap.

### 1.2 Intended audience

The mentors reviewing the project, the developer, and any future contributor to the repository.

### 1.3 Product scope

A command line tool for Linux that compares the runtime behavior of two versions of a package from the Python Package Index, PyPI. It installs and imports each version in an isolated analysis environment, records what each does, and reports what changed, which dependency caused each change, and the evidence for each finding.

The tool reports observed behavior. It does not claim to prove a package is safe or malicious.

### 1.4 Definitions

| Term | Meaning |
|---|---|
| PyPI | The public repository of Python packages |
| Package version | One released version of a package, such as 1.1 |
| Source archive | A package distributed as source. Building or installing it can run the package's own setup code |
| Wheel | A prebuilt package file. Installing it does not run setup code, but importing it runs its module code |
| Dependency, transitive dependency | A package another package needs, directly or through other packages |
| Sandbox, analysis environment | A disposable Linux virtual machine used to run untrusted code |
| System call | A request a program makes to the operating system, such as opening a file |
| strace | A Linux tool that records system calls |
| Trace | The recorded list of system calls from one run |
| Event | One meaningful action extracted from a trace: a file operation, a network connection attempt, or a launched program |
| Normalization | Removing run-specific details, such as process numbers and temporary names, so runs can be compared |
| False alarm | A harmless update flagged as suspicious |
| Behavioural evidence | The observed events that support a finding, shown with their source |

### 1.5 References

See section 9.

---

## 2. Overall description

### 2.1 Problem statement

Software depends on packages written by other people. Some packages run code when they are installed or imported. Attackers exploit this by publishing harmful packages or by adding harmful code to a new version of a trusted package. Such code can steal credentials the moment it runs.

Static checks on code and metadata cannot see behavior that only appears at run time. Existing run-time tools that I reviewed judge one install at a time, and their documentation describes limited signals. A developer who wants to know whether an update behaves differently from the previous release has no simple way to find out.

### 2.2 Existing solutions reviewed

| Tool or work | What its sources say it does | Relevance to this project | Evidence status |
|---|---|---|---|
| PipCanary | Installs packages in a bubblewrap sandbox, watches file access with strace, flags reads of sensitive locations, names the package, flags very recent uploads | Documentation describes file access only and one install at a time. I found no version comparison | Documentation read. Hands-on test pending, see section 8 |
| GuardDog | Rule-based scanning of code and metadata for PyPI and npm. Its authors call matches weak signals. Version 3.0 added a risk engine | Static, not a run-time trace | Release notes read |
| OpenSSF Package Analysis | Runs packages in a sandbox and records files, hosts, and commands. Its announcement says it tracks behavior changes over time | Closest existing work. Details of its version comparison not verified | Announcement read |
| Froh, Gobbi, Kinder 2023 | Compares static analysis results across package versions on npm | Shows version comparison works in static form | Paper read |
| RogueOne, ICSE 2024 | Compares data flow between package versions | Static and data-flow, not system call traces | Abstract read |
| OSCAR, DySec, eDySec | Sandboxed dynamic analysis of npm and PyPI packages. OSCAR reports high false alarm rates on benign but suspicious-looking packages before its fixes | Evidence that false alarms are a core difficulty | Summaries read |
| PyFEX | Reports that evasive packages degrade a sandbox to static checking | Evidence that evasion is a core limit | Summary read |
| Bumblebee | Read-only scanner for compromised packages on developer machines, reading lockfiles | Different job: known-bad detection, no execution | Coverage read |

I am not claiming a new idea. The topic is well studied.

### 2.3 Proposed solution

A tool that:
1. Obtains a package and its dependencies for two versions.
2. Installs and imports each version in an isolated environment, repeatedly, under system call tracing.
3. Extracts file, network, and program-launch events and normalizes them.
4. Compares the two versions and groups the differences into meaningful changes.
5. Attributes each change to the package responsible where it can be determined, and shows the dependency chain.
6. Reports each finding with its behavioural evidence, separating observations from risk assessment.

### 2.4 What is different

The defining feature is comparison of two versions using file, network, and program-launch events, with dependency attribution and evidence for each warning. The tools reviewed document judging a single install and, for PipCanary, file access only. This is an improvement over those tools, not a claim that nothing similar exists. Section 8 records the hands-on check that must confirm the gap.

### 2.5 Target users and use cases

**Primary users:** Python developers who update dependencies and want to check an update before adopting it.

**Secondary users:** Students and security-minded maintainers investigating a package that another tool flagged.

| ID | Use case |
|---|---|
| UC-1 | A developer runs the tool on a package with its current and new version before upgrading, and reads what changed |
| UC-2 | A user investigates an alert from another scanner by seeing exactly what the suspect version does differently |
| UC-3 | A student evaluates a labeled sample set and measures how well the tool detects harmful updates |

### 2.6 Operating environment

- Ubuntu Linux 24.04 LTS, ARM64 or x86_64, running inside a virtual machine
- Python 3.12
- strace and pip available in the environment
- Network access to PyPI for obtaining packages

### 2.7 Assumptions and dependencies

- A, the user has a disposable Linux virtual machine with a clean snapshot.
- B, PyPI and its public metadata interface remain available.
- C, strace works inside the virtual machine.
- D, public labeled datasets of harmful packages can be obtained and used. To be confirmed, section 10.
- E, some harmful samples may expect other processor types. Compatibility will be checked.

### 2.8 Constraints

- Two months, one developer.
- No new machine learning model.
- PyPI only, Linux only.
- No special hardware.

---

## 3. Functional requirements

### 3.1 Overview of the processing pipeline

Input, then isolated environment preparation, then traced install and import for each version, then event extraction, then normalization, then comparison and grouping, then attribution, then report.

### 3.2 Requirements

Priority: **M** must, **S** should, **C** could.

| ID | Requirement | Pri | Acceptance criterion |
|---|---|---|---|
| FR-01 | The tool shall accept a package name, an old version, and a new version | M | Valid input starts an analysis |
| FR-02 | The tool shall verify that the package and both versions exist before running | M | A missing version causes a non-zero exit and a message naming it |
| FR-03 | The tool shall obtain package files before tracing begins, so that network attempts by package code can be told apart from the installer's own downloads | M | In a test package that attempts a connection, the attempt appears in the trace and the installer's downloads do not |
| FR-04 | Where resolving dependencies requires running package build code, the tool shall run that code only inside the analysis environment | M | Verified by running a package with a build step and observing execution only in the virtual machine |
| FR-05 | The tool shall run each version from a clean state, using a fresh virtual environment and cleared caches | M | Two consecutive runs do not share installed files |
| FR-06 | The tool shall record file operations, network connection attempts, and program launches with timestamps and process identifiers using strace | M | A test program that performs one of each produces three matching events |
| FR-07 | The tool shall record install-time and import-time activity separately | M | Each event carries a phase label |
| FR-08 | The tool shall import the package's top-level modules to exercise import-time behavior, and report modules that fail to import without stopping | M | A broken module is reported and the run completes |
| FR-09 | The tool shall run each version several times, three by default, and mark events as stable or unstable | M | An event appearing in all runs is stable, otherwise unstable |
| FR-10 | The tool shall stop a run that exceeds a time limit, five minutes by default, and record that it timed out | M | A package that sleeps forever is terminated and reported |
| FR-11 | The tool shall normalize events by removing process numbers, temporary directory names, and other run-specific values | M | Two runs of the same benign package yield matching normalized events apart from listed exceptions |
| FR-12 | The tool shall compute events added, removed, and unchanged between the two versions | M | A test pair with one added network attempt reports exactly that addition |
| FR-13 | The tool shall group related events into changes, for example by directory, destination, or launched program | M | A package writing fifty files in one directory yields one change, not fifty |
| FR-14 | The tool shall attribute each event to the package responsible where determinable, from file paths and process ancestry | M | Events under a dependency's install path name that dependency. Others are labeled unattributed |
| FR-15 | The tool shall show the dependency chain from the requested package to the package responsible for each change | S | A change caused by a transitive dependency shows the chain |
| FR-16 | The tool shall assign each change a category using fixed, explainable rules: credential file access, new network destination, new program launch, write outside the install location, persistence location | M | Each category has a documented rule and a test |
| FR-17 | For every change the tool shall show the raw events, their phase, which version produced them, the attribution, and a short reason the category matters | M | Each reported change contains all five items |
| FR-18 | The tool shall label each statement as observed or assessed, and shall not present an assessment as a fact | M | Report output marks every statement |
| FR-19 | The tool shall write a readable summary to the terminal and a machine-readable JSON file | M | Both outputs contain the same changes |
| FR-20 | The tool shall record run metadata: tool version, operating system, Python version, package versions, and time | S | The JSON output includes this block |
| FR-21 | The tool shall show static signals next to runtime changes: changed install scripts, new dependencies, new entry points | S | A test pair with a new dependency shows it in the report |
| FR-22 | The tool shall offer an option to place decoy credential files in the environment to expose packages that search for secrets | C | A test package that reads a decoy file is flagged |
| FR-23 | The tool shall analyze every dependency listed in a requirements file | C | A file with two packages produces two reports |

### 3.3 Interface requirements

**Command line, proposed.** One command with the package, two versions, optional run count, and optional output path. Final syntax to be confirmed in design.

**Inputs:** package name and versions. **Outputs:** terminal report, JSON file, and raw trace files in an output folder.

**External interfaces:**
- PyPI's public metadata interface and file hosting.
- pip, for obtaining and installing packages.
- strace, for recording system calls.

**Exit codes:** zero for a completed analysis, a distinct non-zero code for input errors, and another for analysis failures. Findings do not change the exit code unless an option asks for it.

---

## 4. Non-functional requirements

| ID | Category | Requirement | Pri |
|---|---|---|---|
| NFR-01 | Safety | Untrusted package code shall run only in the designated analysis environment. The tool shall refuse otherwise unless the user passes an explicit override | M |
| NFR-02 | Safety | The network shall be disabled or blocked while package code runs under trace | M |
| NFR-03 | Safety | No host credentials or personal files shall be present in the analysis environment | M |
| NFR-04 | Repeatability | Normalized results for a benign test package shall agree across repeated runs for at least a proposed 95 percent of events. The target will be confirmed after the first experiments | S |
| NFR-05 | Performance | Analysis of a package with up to ten dependencies shall finish within a proposed ten minutes on a virtual machine with four cores and 6 GB of memory | S |
| NFR-06 | Usability | A new user shall be able to run an analysis after following the README setup, with errors that say what to fix | M |
| NFR-07 | Portability | The tool shall run on Ubuntu 24.04 on ARM64 and x86_64 | S |
| NFR-08 | Maintainability | Parsing, normalization, and comparison shall have automated tests. Linting shall run on every pull request | M |
| NFR-09 | Transparency | Documentation shall list known limits: sandbox evasion, delayed or conditional behavior, behavior beyond install and import | M |
| NFR-10 | Process | Work shall follow the club's GitHub practices: an issue first, branches, pull requests, Conventional Commits | M |

---

## 5. Evaluation requirements and success criteria

| ID | Requirement | Pri |
|---|---|---|
| EV-01 | The project shall include a script that runs the tool over a labeled set of harmful versions and ordinary updates and reports how many harmful updates were detected and how many ordinary updates were wrongly flagged | M |
| EV-02 | The project shall compare against a baseline that judges each version alone with the same categories | M |
| EV-03 | The sample set shall contain at least a proposed 20 harmful updates and 100 ordinary updates. Counts to be adjusted to the datasets available | S |
| EV-04 | The report shall document failure cases and explain them | M |
| EV-05 | Label quality shall be spot checked and the method recorded | S |

**Success after two months:**
- The tool runs end to end on the sample set.
- Results, including false alarm rate and misses, are reported honestly.
- A reader can reproduce the analysis from the documentation.
- A negative or modest result still counts, if it is measured carefully.

---

## 6. Out of scope

- Other package ecosystems such as npm
- Running or tracing on Windows or macOS
- A graphical or web interface
- A machine learning detection model
- Real-time monitoring or automatic blocking of installs
- eBPF tracing and kernel-level work
- Full static code analysis
- Known vulnerability scanning
- Hosting the tool as a service

---

## 7. Risks and mitigations

| Risk | Effect | Mitigation |
|---|---|---|
| Malware detects the sandbox and hides | Misses harmful updates | Document the limit. Evaluate on samples. Optionally use decoy credentials |
| Legitimate updates change behavior | False alarms | Category rules, stable versus unstable events, measurement against ordinary updates |
| Network and program events are hard to match to a package | Weak attribution | Mark events unattributed, measure the attribution rate, prioritize file attribution |
| Dataset labels are wrong or unavailable | Weak evaluation | Spot check labels, confirm availability early, adapt sample size |
| Samples expect other processor types | Samples fail to run | Check compatibility early, allow an x86_64 virtual machine |
| Virtual machine setup takes long | Schedule slip | Start the image download first, use a slim image |
| A prior tool already covers the main feature | Weak difference | Hands-on test in week one, and a backup problem agreed with the mentor |

---

## 8. Priorities, verification status, and release plan

**Release plan, not the weekly roadmap.**
- **Core, must have:** requirements marked M, delivering a working end-to-end comparison and evaluation.
- **Next, should have:** requirements marked S.
- **Stretch, could have:** requirements marked C.

**Verification status.** The following were taken from documentation, papers, and write-ups, not from running the tools:
- PipCanary's monitored signals and lack of version comparison. To be confirmed by running it in the virtual machine and recording what it reports.
- OpenSSF Package Analysis behavior over time. Details not verified.
- Availability and licensing of the labeled datasets.

If the PipCanary test shows the defining feature already exists, this document will be revised and the mentor informed before development starts.

---

## 9. References

- Anveshan 2.0 guidelines, amFOSS.
- PipCanary documentation: https://pipcanary.readthedocs.io/en/stable/how_it_works.html
- GuardDog 3.0 release notes: https://securitylabs.datadoghq.com/articles/guarddog-3-0-release/
- OpenSSF Package Analysis announcement: https://openssf.org/blog/2022/04/28/introducing-package-analysis-scanning-open-source-packages-for-malicious-behavior/
- Froh, Gobbi, Kinder, differential analysis with CodeQL: https://www.plai.ifi.lmu.de/publications/scored23-diff-codeql.pdf
- RogueOne: https://www.cs.columbia.edu/~junfeng/papers/rogueone/
- OSCAR: https://arxiv.org/pdf/2409.09356
- DySec: https://arxiv.org/abs/2503.00324v1
- eDySec: https://arxiv.org/pdf/2604.26219
- PyFEX: https://arxiv.org/pdf/2606.02196
- Pack-A-Mal: https://arxiv.org/pdf/2511.09957
- SRS reference guide: https://www.modernrequirements.com/blogs/requirements-specification/

---

## 10. Open questions for the mentor

1. Does a Systems tool of this kind fit the Systems domain?
2. May I use public datasets of harmful packages, and are there handling rules?
3. If the hands-on PipCanary test shows overlap, how should the scope change?
4. Which sample counts are expected for the evaluation?

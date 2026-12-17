# Cgroups Inspector

**Expose. Explore. Explain.**

Cgroups Inspector is a read-only graphical inspector for the Linux cgroup v2 hierarchy visible to the current process. It focuses on hierarchy, controller delegation, limits, accounting, membership, events and pressure without becoming a cgroup-management tool.

Current release: **0.0.9**

Repository: <https://github.com/linspectacles/cgroups-inspector>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/cgroups-inspector.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/cgroups-inspector.png"
      alt="Cgroups Inspector screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Cgroups Inspector answers a focused question: **what resource-control hierarchy exists, which controllers apply, and what limits or current controller state constrain each cgroup?**

The applet discovers the visible cgroup v2 mount, builds a hierarchical inventory, and performs deeper acquisition only for the selected cgroup. Controller availability and `cgroup.subtree_control` delegation are kept separate rather than collapsed into a single “enabled” state.

## Highlights

- Hierarchical **cgroup v2** inventory discovered from `/proc/self/mountinfo`.
- Search retains matching cgroups together with their ancestors, preserving hierarchy context.
- Controller and state filters for CPU, CPUSet, Memory, I/O, PIDs and populated/frozen state.
- Selected-cgroup inspection for CPU, CPUSet, Memory, I/O and PIDs controller files where exposed.
- Membership through `cgroup.procs` / `cgroup.threads`, with already-acquired process names used by search without triggering new acquisition.
- `cgroup.events`, `cgroup.stat`, descendant counts and per-cgroup PSI where the kernel exposes them.
- `cpu.max` presented as quota/period while the raw kernel semantics remain visible in metadata.
- Hybrid systems inspect the cgroup2 hierarchy and report detected cgroup v1 mounts as source context.
- Explicit unsupported state on v1-only systems instead of pretending to provide v2 data.
- Persistent presentation state including filters, table/splitter state and Metadata Details visibility.

## Hierarchy and selected-cgroup inspection

The main inventory is a tree rather than a flat list. Typical columns include cgroup path, process/thread counts, controllers and headline CPU, memory and PID limits.

The hierarchy scan is intentionally lightweight. Selecting a cgroup allows the applet to inspect the files that belong to that cgroup, including controller-specific state when present. Missing files are treated as kernel/interface availability differences rather than as fabricated zero values.

## Data sources and acquisition

Primary discovery and context include:

- `/proc/self/mountinfo`
- the discovered cgroup2 filesystem
- `/proc/self/ns/mnt`
- selected-cgroup `cgroup.controllers`, `cgroup.subtree_control`, `cgroup.events`, `cgroup.stat`, `cgroup.procs` and `cgroup.threads`
- controller files such as `cpu.*`, `cpuset.*`, `memory.*`, `io.*` and `pids.*` where exposed
- `cpu.pressure`, `memory.pressure` and `io.pressure` where exposed
- `/proc/<pid-or-tid>/comm` for already-acquired member names

The selected record’s Metadata Details also reports the cgroupfs/procfs sources actually consulted.

## Interface

Cgroups Inspector uses the common LinSpectacles inventory + Metadata Details layout. The upper controls provide Refresh and Options; a second row provides Search plus Controller and State filters.

**Options** contains Appearance, Sources, Export and About. Export operates on already-acquired data and supports Plain Text, CSV, JSON and Markdown.

## Read-only and scope boundaries

Cgroups Inspector does not create or remove cgroups, migrate tasks, write controller settings, change limits, freeze/kill cgroups, invoke systemd control operations, load eBPF, trace the kernel or perform background rate sampling.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details layout | `Ctrl+L` |
| Refresh active inventory / snapshot | `Shift+F5` |
| Options | `Ctrl+/` |

The in-application interface remains authoritative for context-specific actions that do not have a global shortcut.

## Running from source

The current source is directly runnable on Linux. Runtime requirements are deliberately kept separate from distribution packaging:

- Python 3.
- PyQt6 for the graphical interface.
- Linux with a visible cgroup v2 hierarchy for full inspection.

A local virtual environment is a straightforward way to run the applet without installing its Python GUI dependency into the system Python environment:

From the parent directory of the extracted source folder, named `linspectacles_cgroups_inspector`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_cgroups_inspector/standalone.py
```

If PyQt6 is already provided by the Python environment you intend to use, the virtual-environment step is optional.

The standalone launcher is the canonical direct source entrypoint in this source package.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_cgroups_inspector/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── cgroups_inspector/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── cgroups_data.py
    └── icon.png
```

`applet.json` provides the LinSpectacles applet identity and entrypoint metadata, while `create_applet()` in `applet.py` provides the host-loadable widget factory. `standalone.py` launches the same applet as an independent window.

## Configuration

UI preferences are stored through Qt `QSettings` under the `brunonlinespace` organisation and the applet’s application name. Cgroups Inspector saves column widths and visibility, and Metadata Details visibility and layout.

The applet does not use configuration persistence as a path to modify the inspected Linux subsystem.

## Scope

Cgroups Inspector owns cgroup hierarchy and controller-state inspection. Generic process inspection, scheduler control, systemd unit control and live resource-rate monitoring belong elsewhere in LinSpectacles.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/cgroups-inspector>
- Issues: <https://github.com/linspectacles/cgroups-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/cgroups-inspector">
    <img
      src="cgroups_inspector/icon.png"
      alt="Cgroups Inspector"
      width="256"
    >
  </a>
</p>

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

import os
import time
from pathlib import Path

PROC = Path('/proc')


def _decode_mount_field(text: str) -> str:
    # mountinfo escapes spaces, tabs, newlines and backslashes using octal sequences.
    return (str(text)
            .replace('\\040', ' ')
            .replace('\\011', '\t')
            .replace('\\012', '\n')
            .replace('\\134', '\\'))


def _read_text(path: Path):
    try:
        return {'state': 'ok', 'value': path.read_text(errors='replace').strip(), 'error': ''}
    except PermissionError as exc:
        return {'state': 'permission-denied', 'value': None, 'error': str(exc)}
    except FileNotFoundError:
        return {'state': 'not-exposed', 'value': None, 'error': ''}
    except OSError as exc:
        return {'state': 'read-failed', 'value': None, 'error': str(exc)}


def _read_scalar(path: Path, default=None):
    item = _read_text(path)
    return item['value'] if item['state'] == 'ok' else default


def _read_lines(path: Path):
    item = _read_text(path)
    if item['state'] != 'ok':
        return item['state'], [], item['error']
    return 'ok', [line for line in str(item['value']).splitlines() if line.strip()], ''


def _parse_key_values(text: str):
    out = []
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0]
        value = parts[1] if len(parts) > 1 else ''
        out.append((key, value))
    return out


def _parse_pressure(text: str):
    rows = []
    for raw in str(text or '').splitlines():
        parts = raw.split()
        if not parts:
            continue
        row = {'kind': parts[0], 'values': []}
        for part in parts[1:]:
            if '=' in part:
                k, v = part.split('=', 1)
                row['values'].append((k, v))
            else:
                row['values'].append(('raw', part))
        rows.append(row)
    return rows


def _parse_io_stat(text: str):
    rows = []
    for raw in str(text or '').splitlines():
        parts = raw.split()
        if not parts:
            continue
        dev = parts[0]
        fields = []
        for part in parts[1:]:
            if '=' in part:
                key, value = part.split('=', 1)
                fields.append((key, value))
            else:
                fields.append(('raw', part))
        rows.append({'device': dev, 'fields': fields})
    return rows


def _read_count(path: Path):
    state, lines, error = _read_lines(path)
    return {'state': state, 'count': len(lines) if state == 'ok' else None, 'lines': lines, 'error': error}


def _format_bytes(raw):
    if raw in (None, ''):
        return 'Not exposed'
    if str(raw) == 'max':
        return 'max'
    try:
        value = int(str(raw), 10)
    except ValueError:
        return str(raw)
    units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
    val = float(value)
    for unit in units:
        if abs(val) < 1024 or unit == units[-1]:
            if unit == 'B':
                return f'{int(val)} B'
            return f'{val:.1f} {unit}'
        val /= 1024.0
    return str(value)


def _parse_cpu_max(raw):
    """Return quota/period from cpu.max without inventing semantics."""
    text = str(raw or '').strip()
    if not text:
        return {'quota': '', 'period': '', 'raw': text}
    parts = text.split()
    quota = parts[0] if parts else ''
    period = parts[1] if len(parts) > 1 else ''
    return {'quota': quota, 'period': period, 'raw': text}


def _format_cpu_max(raw):
    parsed = _parse_cpu_max(raw)
    quota, period = parsed['quota'], parsed['period']
    if not quota:
        return ''
    if quota == 'max':
        # Canonical inventory display remains `max`; the selected-cgroup metadata
        # exposes the kernel period separately.
        return 'max'
    return quota if not period else f'{quota} / {period}'


def _parse_mountinfo_line(line: str):
    # mountinfo: see proc_pid_mountinfo(5). The separator marks optional fields vs fs fields.
    parts = line.rstrip('\n').split()
    if '-' not in parts or len(parts) < 10:
        return None
    sep = parts.index('-')
    if sep + 3 > len(parts):
        return None
    try:
        mount_id = int(parts[0])
        parent_id = int(parts[1])
    except ValueError:
        return None
    return {
        'mount_id': mount_id,
        'parent_id': parent_id,
        'major_minor': parts[2],
        'root': _decode_mount_field(parts[3]),
        'mount_point': _decode_mount_field(parts[4]),
        'mount_options': parts[5],
        'optional_fields': parts[6:sep],
        'fs_type': parts[sep + 1] if sep + 1 < len(parts) else '',
        'source': _decode_mount_field(parts[sep + 2]) if sep + 2 < len(parts) else '',
        'super_options': parts[sep + 3] if sep + 3 < len(parts) else '',
    }


def detect_cgroup_mounts(mountinfo_path: Path = PROC / 'self/mountinfo'):
    result = {
        'v2': None,
        'v1': [],
        'available': False,
        'error': '',
        'mount_namespace': '',
    }
    try:
        result['mount_namespace'] = os.readlink(PROC / 'self/ns/mnt')
    except OSError:
        result['mount_namespace'] = 'Not reported'
    try:
        lines = mountinfo_path.read_text(errors='replace').splitlines()
    except OSError as exc:
        result['error'] = str(exc)
        return result
    for line in lines:
        rec = _parse_mountinfo_line(line)
        if not rec:
            continue
        if rec['fs_type'] == 'cgroup2' and result['v2'] is None:
            result['v2'] = rec
        elif rec['fs_type'] == 'cgroup':
            result['v1'].append(rec)
    result['available'] = result['v2'] is not None
    return result


def _summary_limit(base: Path, name: str, byte_value=False):
    item = _read_text(base / name)
    if item['state'] != 'ok':
        state_display = {
            'permission-denied': 'Permission denied',
            'read-failed': 'Read failed',
            'not-exposed': 'Not exposed',
        }.get(item['state'], 'Unavailable')
        return {'raw': None, 'display': state_display, 'state': item['state'], 'error': item['error']}
    raw = item['value']
    if name == 'cpu.max':
        display = _format_cpu_max(raw)
    elif byte_value:
        display = _format_bytes(raw)
    else:
        display = str(raw)
    return {'raw': raw, 'display': display, 'state': 'ok', 'error': ''}


def _systemd_context(rel_path: str):
    unit = ''
    slices = []
    for part in [p for p in str(rel_path).strip('/').split('/') if p]:
        if part.endswith('.slice'):
            slices.append(part)
        if part.endswith(('.service', '.scope', '.socket', '.timer', '.path', '.mount', '.automount', '.swap', '.target')):
            unit = part
    return {'unit': unit, 'slices': slices}


def scan_hierarchy(mountinfo_path: Path = PROC / 'self/mountinfo'):
    mounts = detect_cgroup_mounts(mountinfo_path)
    snapshot = {
        'available': False,
        'supported': False,
        'error': mounts.get('error', ''),
        'mount': mounts.get('v2'),
        'v1_mounts': mounts.get('v1', []),
        'mount_namespace': mounts.get('mount_namespace', ''),
        'records': [],
        'changed_during_scan': 0,
        'permission_issues': 0,
        'acquired_epoch': time.time(),
    }
    if not mounts.get('v2'):
        snapshot['available'] = True if mounts.get('v1') else False
        snapshot['supported'] = False
        if mounts.get('v1'):
            snapshot['error'] = 'Cgroup v2 hierarchy not available; cgroup v1-only/hybrid-v1 sources were detected.'
        elif not snapshot['error']:
            snapshot['error'] = 'No cgroup v2 hierarchy is visible in /proc/self/mountinfo.'
        return snapshot

    root = Path(mounts['v2']['mount_point'])
    if not root.is_dir():
        snapshot['error'] = f'Cgroup v2 mount point is not accessible as a directory: {root}'
        return snapshot

    snapshot['available'] = True
    snapshot['supported'] = True
    records = []
    stack = [(root, '/', '', 0)]
    while stack:
        base, rel, parent_rel, depth = stack.pop()
        try:
            with os.scandir(base) as it:
                entries = list(it)
        except FileNotFoundError:
            snapshot['changed_during_scan'] += 1
            continue
        except PermissionError:
            snapshot['permission_issues'] += 1
            # Keep a partial identity row if the directory itself was established.
            entries = []
        except OSError:
            snapshot['changed_during_scan'] += 1
            continue

        names = {entry.name for entry in entries}
        children = []
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    children.append(entry)
            except PermissionError:
                snapshot['permission_issues'] += 1
            except (FileNotFoundError, OSError):
                # A cgroup may disappear while the hierarchy is being walked.
                snapshot['changed_during_scan'] += 1
        children.sort(key=lambda e: e.name.casefold())
        proc_count = _read_count(base / 'cgroup.procs')
        thread_count = _read_count(base / 'cgroup.threads')
        controllers_item = _read_text(base / 'cgroup.controllers')
        subtree_item = _read_text(base / 'cgroup.subtree_control')
        events_item = _read_text(base / 'cgroup.events')
        events = dict(_parse_key_values(events_item['value'])) if events_item['state'] == 'ok' else {}
        cgroup_type = _read_scalar(base / 'cgroup.type', '') or ''
        cpu_max = _summary_limit(base, 'cpu.max')
        memory_current = _summary_limit(base, 'memory.current', byte_value=True)
        memory_max = _summary_limit(base, 'memory.max', byte_value=True)
        pids_current = _summary_limit(base, 'pids.current')
        pids_max = _summary_limit(base, 'pids.max')
        controllers = str(controllers_item['value'] or '').split() if controllers_item['state'] == 'ok' else []
        subtree = str(subtree_item['value'] or '').split() if subtree_item['state'] == 'ok' else []
        presence = {
            'cpu': any(name.startswith('cpu.') for name in names),
            'cpuset': any(name.startswith('cpuset.') for name in names),
            'memory': any(name.startswith('memory.') for name in names),
            'io': any(name.startswith('io.') for name in names),
            'pids': any(name.startswith('pids.') for name in names),
            'other': any(name.startswith(('hugetlb.', 'rdma.', 'misc.')) for name in names),
        }
        context = _systemd_context(rel)
        record = {
            'path': rel,
            'name': '/' if rel == '/' else Path(rel).name,
            'parent_path': parent_rel,
            'depth': depth,
            'children_count': len(children),
            'type': cgroup_type,
            'processes': proc_count['count'],
            'threads': thread_count['count'],
            'process_state': proc_count['state'],
            'thread_state': thread_count['state'],
            'controllers': controllers,
            'controllers_display': ', '.join(controllers),
            'subtree_control': subtree,
            'subtree_display': ', '.join(subtree),
            'populated': events.get('populated'),
            'frozen': events.get('frozen'),
            'cpu_limit': cpu_max['display'],
            'cpu_limit_raw': cpu_max['raw'],
            'memory_current': memory_current['display'],
            'memory_current_raw': memory_current['raw'],
            'memory_limit': memory_max['display'],
            'memory_limit_raw': memory_max['raw'],
            'pids_current': pids_current['display'],
            'pids_current_raw': pids_current['raw'],
            'pids_limit': pids_max['display'],
            'pids_limit_raw': pids_max['raw'],
            'controller_presence': presence,
            'systemd_unit_context': context['unit'],
            'systemd_slice_context': ', '.join(context['slices']),
            '_fs_path': str(base),
        }
        records.append(record)
        # Reverse push so the LIFO traversal still yields A->Z siblings.
        for child in reversed(children):
            child_rel = '/' + child.name if rel == '/' else rel.rstrip('/') + '/' + child.name
            stack.append((Path(child.path), child_rel, rel, depth + 1))

    snapshot['records'] = records
    return snapshot


def _read_file_set(base: Path, names):
    out = {}
    for name in names:
        out[name] = _read_text(base / name)
    return out


def _membership_details(base: Path):
    result = {
        'processes': [], 'threads': [],
        'process_state': 'not-exposed', 'thread_state': 'not-exposed',
        'source_files': [],
    }
    procs_path = base / 'cgroup.procs'
    state, pids, error = _read_lines(procs_path)
    if state != 'not-exposed':
        result['source_files'].append({'path': str(procs_path), 'state': state, 'error': error})
    result['process_state'] = state
    if state == 'ok':
        for raw in pids:
            try:
                pid = int(raw)
            except ValueError:
                continue
            comm_path = PROC / str(pid) / 'comm'
            comm_item = _read_text(comm_path)
            if comm_item['state'] != 'not-exposed':
                result['source_files'].append({'path': str(comm_path), 'state': comm_item['state'], 'error': comm_item['error']})
            result['processes'].append({
                'pid': pid,
                'comm': comm_item['value'] if comm_item['state'] == 'ok' else ('Exited' if comm_item['state'] == 'not-exposed' else 'Unavailable'),
                'comm_state': comm_item['state'],
            })
    threads_path = base / 'cgroup.threads'
    state, tids, error = _read_lines(threads_path)
    if state != 'not-exposed':
        result['source_files'].append({'path': str(threads_path), 'state': state, 'error': error})
    result['thread_state'] = state
    if state == 'ok':
        for raw in tids:
            try:
                tid = int(raw)
            except ValueError:
                continue
            comm_path = PROC / str(tid) / 'comm'
            comm_item = _read_text(comm_path)
            if comm_item['state'] != 'not-exposed':
                result['source_files'].append({'path': str(comm_path), 'state': comm_item['state'], 'error': comm_item['error']})
            result['threads'].append({
                'tid': tid,
                'comm': comm_item['value'] if comm_item['state'] == 'ok' else ('Exited' if comm_item['state'] == 'not-exposed' else 'Unavailable'),
                'comm_state': comm_item['state'],
            })
    return result


def collect_cgroup_details(record: dict, mount: dict, mount_namespace=''):
    base = Path(record.get('_fs_path') or '')
    details = {
        'path': record.get('path', ''),
        'base': str(base),
        'mount': mount or {},
        'mount_namespace': mount_namespace,
        'acquired_epoch': time.time(),
        'files': {},
        'membership': {},
        'io_stat': [],
        'pressure': {},
        'context': _systemd_context(record.get('path', '')),
        'context_refs': [],
        'source_files': [],
    }
    files = [
        'cgroup.type', 'cgroup.controllers', 'cgroup.subtree_control', 'cgroup.events', 'cgroup.stat',
        'cgroup.freeze', 'cgroup.max.depth', 'cgroup.max.descendants',
        'cpu.weight', 'cpu.weight.nice', 'cpu.max', 'cpu.max.burst', 'cpu.stat', 'cpu.stat.local',
        'cpu.uclamp.min', 'cpu.uclamp.max', 'cpu.idle',
        'cpuset.cpus', 'cpuset.cpus.effective', 'cpuset.mems', 'cpuset.mems.effective',
        'cpuset.cpus.partition', 'cpuset.cpus.exclusive', 'cpuset.cpus.exclusive.effective',
        'memory.current', 'memory.min', 'memory.low', 'memory.high', 'memory.max', 'memory.peak',
        'memory.swap.current', 'memory.swap.high', 'memory.swap.max', 'memory.zswap.current', 'memory.zswap.max',
        'memory.events', 'memory.events.local', 'memory.stat', 'memory.numa_stat', 'memory.oom.group',
        'io.stat', 'io.max', 'io.weight', 'io.latency',
        'pids.current', 'pids.max', 'pids.events', 'pids.events.local',
        'cpu.pressure', 'memory.pressure', 'io.pressure',
    ]
    details['files'] = _read_file_set(base, files)
    # Preserve future/optional controller interfaces instead of silently dropping them.
    # This remains selected-cgroup-only acquisition, so it does not inflate hierarchy scanning.
    prefixes = ('cgroup.', 'cpu.', 'cpuset.', 'memory.', 'io.', 'pids.', 'hugetlb.', 'rdma.', 'misc.')
    try:
        for entry in os.scandir(base):
            name = entry.name
            if name in {'cgroup.procs', 'cgroup.threads'} or name in details['files']:
                continue
            if not name.startswith(prefixes):
                continue
            try:
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                is_file = False
            if is_file:
                details['files'][name] = _read_text(base / name)
    except OSError:
        pass
    details['membership'] = _membership_details(base)

    # Record only files that were actually present/consulted. Absent optional interfaces
    # remain represented semantically as Not exposed, but are not falsely listed as sources.
    for name, item in sorted(details['files'].items()):
        if item.get('state') != 'not-exposed':
            details['source_files'].append({
                'path': str(base / name),
                'state': item.get('state', 'read-failed'),
                'error': item.get('error', ''),
            })
    details['source_files'].extend(details['membership'].get('source_files') or [])
    deduped_sources = []
    seen_sources = set()
    for source in details['source_files']:
        key = (source.get('path', ''), source.get('state', ''))
        if key in seen_sources:
            continue
        seen_sources.add(key)
        deduped_sources.append(source)
    details['source_files'] = deduped_sources

    io_item = details['files']['io.stat']
    if io_item['state'] == 'ok':
        details['io_stat'] = _parse_io_stat(io_item['value'])
    for name in ('cpu.pressure', 'memory.pressure', 'io.pressure'):
        item = details['files'][name]
        if item['state'] == 'ok':
            details['pressure'][name] = _parse_pressure(item['value'])
    details['context_refs'].append({'type': 'cgroup', 'path': record.get('path', '')})
    unit = details['context'].get('unit')
    if unit:
        # Manager scope is deliberately not guessed beyond system.slice evidence.
        manager = 'system' if '/system.slice/' in ('/' + record.get('path', '').strip('/') + '/') else ''
        details['context_refs'].append({'type': 'systemd-unit', 'manager': manager, 'unit': unit})
    for member in details['membership'].get('processes', []):
        details['context_refs'].append({'type': 'process', 'pid': member['pid']})
    for member in details['membership'].get('threads', []):
        details['context_refs'].append({'type': 'thread', 'tid': member['tid']})
    for row in details['io_stat']:
        if ':' in row['device']:
            major, minor = row['device'].split(':', 1)
            if major.isdigit() and minor.isdigit():
                details['context_refs'].append({'type': 'block-device', 'major': int(major), 'minor': int(minor)})
    return details


def format_bytes(raw):
    return _format_bytes(raw)


def file_state_text(item):
    state = (item or {}).get('state', 'not-exposed')
    if state == 'ok':
        value = str((item or {}).get('value', ''))
        return value if value != '' else '(empty)'
    if state == 'permission-denied':
        return 'Permission denied'
    if state == 'read-failed':
        err = (item or {}).get('error') or ''
        return f'Read failed{": " + err if err else ""}'
    return 'Not exposed'


def key_values_for(item):
    if (item or {}).get('state') != 'ok':
        return []
    return _parse_key_values((item or {}).get('value', ''))

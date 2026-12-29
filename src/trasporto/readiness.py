"""Offline review of a trusted operator's local observations. Never starts services."""
import os
import re
from .integrity import SafeError, safe_path

PHASES = ('prepare', 'switch', 'accept', 'retire')
BASE = ('snapshot_verified', 'delta_exclusion_accepted', 'schedule_paths_reviewed',
        'jobs_authorized', 'missing_items_reconciled', 'rollback_rehearsed')
LIVE = ('github_access', 'browser_session', 'telegram_roundtrip', 'backup_verified')
FLAGS = BASE + LIVE + ('source_stopped', 'target_running', 'temporary_startup_removed',
                       'normal_restart_verified')


def example():
    return dict.fromkeys(FLAGS, False) | {
        'snapshot_sha256': '', 'restored_sha256': '', 'required_paths': [], 'mounts': []}


def review(data, phase):
    if (phase not in PHASES or not isinstance(data, dict) or data.keys() != example().keys()
            or any(type(data[k]) is not bool for k in FLAGS)):
        raise SafeError('invalid handoff evidence')
    issues = [k for k in BASE if not data[k]]
    expected = data['snapshot_sha256']
    if (not isinstance(expected, str) or not re.fullmatch('[a-f0-9]{64}', expected)
            or expected != data['restored_sha256']):
        issues.append('snapshot_identity')
    for key in ('required_paths', 'mounts'):
        paths = data[key]
        if not isinstance(paths, list) or len(paths) > 256:
            raise SafeError('invalid path list')
        if not paths and key == 'required_paths':
            issues.append(key)
        for index, raw in enumerate(paths):
            if not isinstance(raw, str):
                raise SafeError('invalid path')
            try:
                path = safe_path(raw)
                ok = ((path.is_file() or path.is_dir()) and os.access(path, os.R_OK)
                      and (not path.is_dir() or os.access(path, os.X_OK)))
                if key == 'mounts':
                    ok = ok and path.is_dir() and path.is_mount()
            except (OSError, ValueError, RuntimeError):
                ok = False
            if not ok:
                issues.append(f'{key}[{index}]')
    live = phase in ('accept', 'retire')
    if phase != 'prepare' and not data['source_stopped']:
        issues.append('source_stopped')
    if data['target_running'] != live:
        issues.append('target_state')
    if live:
        issues.extend(k for k in LIVE if not data[k])
    if phase == 'retire':
        issues.extend(k for k in ('temporary_startup_removed', 'normal_restart_verified')
                      if not data[k])
    return dict(phase=phase, blocker_count=len(issues), blockers=issues,
                mode='operator-evidence-only')

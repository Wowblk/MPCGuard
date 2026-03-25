"""
View recording tool for OpenFHE Threshold FHE tests.
Standalone version (no crypten dependency).
Writes per-party view/output files compatible with MPCGuard's load_data.py.
"""

import os
import traceback

is_record = True
vulnerability_message_idx = None
bug_file = None

_view_files = {}
_output_files = {}
_try_time = 0
_count = 0
folder_path = "./real-data"
secret = None


def init(s, folder=None):
    global folder_path, secret, _try_time, _count
    global _view_files, _output_files
    secret = s
    if folder:
        folder_path = folder
    _try_time = 0
    _count = 0
    _view_files = {}
    _output_files = {}
    if is_record:
        os.makedirs(folder_path, exist_ok=True)


def new_record():
    global _try_time, _count, _view_files, _output_files
    for f in list(_view_files.values()) + list(_output_files.values()):
        f.close()
    _view_files = {}
    _output_files = {}
    _try_time += 1
    _count = 0


def _get_view_file(party):
    if party not in _view_files:
        _view_files[party] = open(
            f"{folder_path}/P-{party}-view-{_try_time}", "w"
        )
    return _view_files[party]


def _get_output_file(party):
    if party not in _output_files:
        _output_files[party] = open(
            f"{folder_path}/P-{party}-output-{_try_time}", "w"
        )
    return _output_files[party]


def record_values(values, party=0):
    """Write a list of integer values to party's view file."""
    global _count
    if not is_record:
        n = len(values)
        if (vulnerability_message_idx is not None and
                _count <= vulnerability_message_idx < _count + n):
            traceback.print_stack()
            if bug_file:
                with open(bug_file, "a") as bf:
                    traceback.print_stack(file=bf)
        _count += n
        return
    f = _get_view_file(party)
    for v in values:
        f.write(str(int(v)) + "\n")
    f.flush()


def record_output(value, party=0):
    """Write a single integer output value for a party."""
    if not is_record:
        return
    f = _get_output_file(party)
    f.write(str(int(value)) + "\n")
    f.flush()

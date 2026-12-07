"""Real mount regression, invoked only inside a private mount namespace.

The pytest wrapper probes user-namespace availability before running this.
Never invoke this script directly on the host.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
if os.readlink('/proc/self/ns/mnt') == sys.argv[2]:
    raise RuntimeError('regression requires an isolated mount namespace')
helper_path = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location('helper', helper_path)
if spec is None or spec.loader is None:
    raise ImportError(f'Cannot load replay helper: {helper_path}')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
with tempfile.TemporaryDirectory(prefix='aivm-mount-regression-') as tmp:
    tmp = pathlib.Path(tmp)
    root = tmp / 'exports'
    root.mkdir()
    drive = tmp / 'drive'
    drive.mkdir()
    subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', str(drive)], check=True)
    manifest = tmp / 'approved.json'
    records = []
    for token in ('ai-lectures', 'TauCeti'):
        src = tmp / token
        src.mkdir()
        (src / 'old').write_text('old')
        st = src.stat()
        records.append(dict(shared_root_token=token, guest_dst='/workspace/'+token,
            source_dir=str(src), source_dev=st.st_dev, source_ino=st.st_ino, access='rw', enabled=True))
    def replay(*args):
        manifest.write_text(json.dumps(dict(vm_name='test', records=records)))
        return helper.main(['--manifest', str(manifest), '--export-root', str(root), '--vm-name', 'test', *args])
    try:
        assert replay('--prune-stale') == 0
        for rec in records:
            source_dir = rec['source_dir']
            assert isinstance(source_dir, str)
            src = pathlib.Path(source_dir)
            dst = drive / src.name
            shutil.copytree(src, dst)
            (dst / 'old').unlink()
            (dst / 'new').write_text('new')
            shutil.rmtree(src)
            src.symlink_to(dst, target_is_directory=True)
        records[0]['enabled'] = False
        assert replay('--only-guest-dst', '/workspace/ai-lectures') == 0
        assert not (root / 'ai-lectures').exists()
        assert (root / 'TauCeti').is_dir()
        assert replay('--prune-stale') == 3
        assert not (root / 'TauCeti').exists()
        dst = drive / 'ai-lectures'
        st = dst.stat()
        assert st.st_dev != records[0]['source_dev']
        records[0].update(source_dir=str(dst), source_dev=st.st_dev, source_ino=st.st_ino, access='ro', enabled=True)
        assert replay('--only-guest-dst', '/workspace/ai-lectures') == 0
        assert (root / 'ai-lectures' / 'new').read_text() == 'new'
        assert (root / 'ai-lectures').stat().st_ino == st.st_ino
        assert os.statvfs(root / 'ai-lectures').f_flag & os.ST_RDONLY
        records[0]['enabled'] = False
        assert replay('--only-guest-dst', '/workspace/ai-lectures') == 0
        assert not (root / 'ai-lectures').exists()
        print('PASS: real same-filesystem binds, cross-filesystem relocation, scoped detach, quarantine, reattach and read-only access')
    finally:
        for token in ('ai-lectures', 'TauCeti'):
            if (root/token).exists():
                subprocess.run(['umount', '--lazy', str(root/token)], capture_output=True)
        subprocess.run(['umount', str(drive)], check=True)

import threading
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from routers_v1 import print_passwords
from security import AuthenticatedUser

WHO = AuthenticatedUser(dn='', user='lehmann', role='teacher', school='default-school')


@pytest.fixture
def print_dir(tmp_path, monkeypatch):
    directory = tmp_path / 'print-data'
    directory.mkdir()
    monkeypatch.setattr(print_passwords, 'PRINT_DIR', str(directory))
    return directory


def test_nothing_of_a_previous_run_is_used(print_dir, monkeypatch):
    for extension in ('pdf', 'ps', 'dvi'):
        (print_dir / f'user-lehmann.{extension}').write_text('old')
    (print_dir / 'user-other.pdf').write_text('other')
    monkeypatch.setattr(print_passwords, 'sophomorixprint_cmd', lambda *a, **k: None)
    with pytest.raises(HTTPException) as error:
        print_passwords.print_file(WHO, SimpleNamespace(), 'user-lehmann.pdf', users=['max'])
    assert error.value.status_code == 500
    assert [path.name for path in print_dir.iterdir()] == ['user-other.pdf']


def test_parallel_prints_of_one_caller_do_not_mix(print_dir, monkeypatch):
    def fake(who, config, users):
        (print_dir / 'user-lehmann.csv').write_text(users[0])
        time.sleep(0.05)

    monkeypatch.setattr(print_passwords, 'sophomorixprint_cmd', fake)
    results = {}

    def run(name):
        results[name] = print_passwords.print_file(WHO, SimpleNamespace(), 'user-lehmann.csv', users=[name])

    threads = [threading.Thread(target=run, args=(name,)) for name in ('a', 'b', 'c')]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == {'a': b'a', 'b': b'b', 'c': b'c'}


@pytest.mark.parametrize('fmt, pdflatex, command', [
    ('csv', True, ['--command', 'none']),
    ('pdf', True, ['--command', 'pdflatex']),
])
def test_a_csv_export_does_not_run_latex(monkeypatch, fmt, pdflatex, command):
    calls = []
    monkeypatch.setattr(print_passwords.subprocess, 'check_call', lambda cmd, **kwargs: calls.append(cmd))
    config = SimpleNamespace(format=fmt, pdflatex=pdflatex, one_per_page=False, nosplit_names=False, school='')
    print_passwords.sophomorixprint_cmd(WHO, config, users=['max'])
    assert calls[0][-2:] == command


@pytest.mark.parametrize('filename', ['../x.pdf', 'a/b.pdf', '/etc/passwd'])
def test_the_file_stays_in_the_print_directory(print_dir, monkeypatch, filename):
    monkeypatch.setattr(print_passwords, 'sophomorixprint_cmd', lambda *a, **k: None)
    with pytest.raises(HTTPException) as error:
        print_passwords.print_file(WHO, SimpleNamespace(), filename, users=['max'])
    assert error.value.status_code == 400


@pytest.mark.parametrize('selection', [{'users': ['-x']}, {'schoolclasses': ['5a', '--template=/tmp/t']}, {'users': ['a,b']}])
def test_names_which_could_be_options_are_refused(monkeypatch, selection):
    monkeypatch.setattr(print_passwords.subprocess, 'check_call', lambda *a, **k: pytest.fail('must not run'))
    config = SimpleNamespace(school=None, format='pdf', pdflatex=True, one_per_page=False, nosplit_names=False)
    with pytest.raises(HTTPException) as error:
        print_passwords.sophomorixprint_cmd(WHO, config, **selection)
    assert error.value.status_code == 400


"""
displayName of the schools: the AD first, then SCHOOL_LONGNAME of school.conf.
"""

import pytest

from linuxmusterTools.lmnconfig import school_settings
from routers_v1 import schools


@pytest.fixture
def server(tmp_path, monkeypatch):
    """The schools of an AD without displayName and their school.conf."""

    master = tmp_path / 'school.conf.master'
    master.write_text('[school]\n\tSCHOOL_LONGNAME=Linuxmuster School\n')
    real = schools.SchoolSettings
    monkeypatch.setattr(school_settings, 'SCHOOL_CONF_DIR', str(tmp_path))
    monkeypatch.setattr('linuxmusterTools.lmnfile.lmnfile.ALLOWED_PATHS', [str(tmp_path)])
    monkeypatch.setattr(schools, 'SchoolSettings', lambda school: real(school, master=str(master)))

    entries = []

    def add(ou, content=None, display_name=''):
        entries.append({'ou': ou, 'displayName': display_name})
        if content is not None:
            (tmp_path / ou).mkdir()
            prefix = '' if ou == 'default-school' else f'{ou}.'
            (tmp_path / ou / f'{prefix}school.conf').write_bytes(content)

    monkeypatch.setattr(schools.lr, 'get', lambda url, **kwargs: list(entries))
    return add


def conf(name):
    return f'# utf8 äöüß\n[school]\n\tADMINS_PRINT=x\n\tSCHOOL_LONGNAME={name}\n'.encode()


def names():
    return {school['ou']: school['displayName'] for school in schools.get_all_schools(who=None)}


def test_the_longname_fills_an_empty_display_name(server):
    server('default-school', conf('Realschule Mitte'))
    server('agy', conf('Allgemeines Gymnasium Süd'))
    server('num', conf('007'))
    assert names() == {'default-school': 'Realschule Mitte', 'agy': 'Allgemeines Gymnasium Süd', 'num': '007'}


def test_the_display_name_of_the_ad_wins(server):
    server('agy', conf('From school.conf'), display_name='From the AD')
    assert names() == {'agy': 'From the AD'}


@pytest.mark.parametrize('content', [
    conf('Default School'), conf('Linuxmuster School'), conf(''), b'[school]\n\tADMINS_PRINT=x\n', None,
])
def test_a_name_nobody_set_stays_empty(server, content):
    server('agy', content)
    assert names() == {'agy': ''}


def test_a_broken_school_conf_does_not_hide_the_other_schools(server):
    server('bad', b'[school\n===\n[[[\n')
    server('agy', conf('Gymnasium'))
    assert names() == {'bad': '', 'agy': 'Gymnasium'}

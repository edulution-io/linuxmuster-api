import os
import threading
import time

import pytest
from fastapi import HTTPException

from security import AuthenticatedUser
from utils import jobs
from utils.csvfiles import check_device_ips_or_400, check_rows_or_400, etag, unchanged_or_412


def who(role='schooladministrator', user='sa', school='abc'):
    return AuthenticatedUser(dn='', user=user, role=role, school=school)


@pytest.fixture
def job_dir(run_dir):
    return run_dir


def wait(job_id, user=None):
    for _ in range(200):
        job = jobs.public(jobs.get_or_404(job_id, user or who()), user or who())
        if job['status'] in jobs.FINISHED:
            return job
        time.sleep(0.02)
    raise AssertionError('job did not finish')


def test_result_only_for_the_caller(job_dir):
    job_id = jobs.start('x', who(), 'abc', lambda: {'password': 'secret'})['job']
    assert wait(job_id)['result'] == {'password': 'secret'}
    for other in (who(user='sa2'), who('globaladministrator', 'ga', 'global')):
        seen = jobs.public(jobs.get_or_404(job_id, other), other)
        assert seen['status'] == 'success' and seen['result'] is None
    for stranger in (who(user='sb', school='other'), who('teacher', 'lehmann'), who('student', 'max')):
        with pytest.raises(HTTPException) as error:
            jobs.get_or_404(job_id, stranger)
        assert error.value.status_code == 404
        assert jobs.list_jobs(stranger) == []
    assert all(path.stat().st_mode & 0o077 == 0 for path in job_dir.iterdir())


def test_errors_keep_their_status():
    def refuse():
        raise HTTPException(status_code=409, detail='exists')

    def crash():
        raise RuntimeError('boom')

    job = wait(jobs.start('x', who(), 'abc', refuse)['job'])
    assert (job['status'], job['error']) == ('failed', {'status': 409, 'detail': 'exists'})
    assert wait(jobs.start('x', who(), 'abc', crash)['job'])['error']['status'] == 500


def test_one_job_of_a_kind_and_the_others_go_on():
    release = threading.Event()
    first = jobs.start('x', who(), 'abc', release.wait, serial='import')['job']
    with pytest.raises(HTTPException) as error:
        jobs.start('x', who(user='sa2'), 'abc', lambda: 1, serial='import')
    assert error.value.status_code == 409 and error.value.detail['job'] == first
    # Unrelated jobs do not wait for it
    assert wait(jobs.start('y', who(), 'abc', lambda: 2)['job'])['result'] == 2
    release.set()
    wait(first)
    assert wait(jobs.start('x', who(), 'abc', lambda: 3, serial='import')['job'])['result'] == 3


def test_a_direct_call_does_not_wait_for_a_job_of_its_kind():
    order, release = [], threading.Event()

    def job():
        order.append('job')
        release.wait()

    job_id = jobs.start('x', who(), 'abc', job, serial='import')['job']
    # Running only once it holds the lock
    while jobs.get_or_404(job_id, who())['status'] != 'running':
        time.sleep(0.01)
    with pytest.raises(HTTPException) as error:
        jobs.run_or_start(False, None, None, 'x', who(), 'abc', lambda: order.append('direct'), serial='import')
    assert error.value.status_code == 409 and error.value.detail['job'] == job_id
    release.set()
    wait(job_id)
    jobs.run_or_start(False, None, None, 'x', who(), 'abc', lambda: order.append('direct'), serial='import')
    assert order == ['job', 'direct']


def test_a_job_waits_for_a_direct_call_of_its_kind():
    release, started = threading.Event(), threading.Event()

    def direct():
        started.set()
        release.wait()

    thread = threading.Thread(target=jobs.run_or_start, args=(False, None, None, 'x', who(), 'abc', direct), kwargs={'serial': 'import'})
    thread.start()
    started.wait()
    job_id = jobs.start('x', who(), 'abc', lambda: 1, serial='import')['job']
    time.sleep(0.1)
    assert jobs.get_or_404(job_id, who())['status'] == 'queued'
    with pytest.raises(HTTPException) as error:
        jobs.run_or_start(False, None, None, 'x', who(), 'abc', lambda: 2, serial='import')
    assert error.value.detail['job'] == job_id
    release.set()
    thread.join()
    assert wait(job_id)['result'] == 1


def test_a_job_which_cannot_be_finished_does_not_block_its_kind(monkeypatch):
    finish = jobs.finish

    def full(*args, **kwargs):
        raise OSError(28, 'No space left on device')

    monkeypatch.setattr(jobs, 'finish', full)
    job_id = jobs.start('x', who(), 'abc', lambda: 1, serial='import')['job']
    for _ in range(200):
        if jobs._read(job_id) is None:
            break
        time.sleep(0.02)
    else:
        raise AssertionError('the job was not removed')
    monkeypatch.setattr(jobs, 'finish', finish)
    assert wait(jobs.start('x', who(), 'abc', lambda: 2, serial='import')['job'])['result'] == 2


def test_a_finished_job_is_not_failed_afterwards():
    job_id = jobs.create('x', who(), 'abc')
    jobs.finish(job_id, result=1)
    assert jobs.fail(job_id, {'status': 500, 'detail': 'late'}) is False
    assert wait(job_id)['result'] == 1


def test_file():
    job_id = jobs.start('x', who(), 'abc', lambda: jobs.JobFile(b'%PDF', 'a.pdf', 'application/pdf'))['job']
    assert wait(job_id)['file'] == 'a.pdf'
    path, name, media_type = jobs.file_or_404(job_id, who())
    assert open(path, 'rb').read() == b'%PDF' and (name, media_type) == ('a.pdf', 'application/pdf')
    with pytest.raises(HTTPException):
        jobs.file_or_404(job_id, who('globaladministrator', 'ga', 'global'))
    jobs.delete_or_409(job_id, who())
    with pytest.raises(HTTPException):
        jobs.get_or_404(job_id, who())


def test_unfinished_jobs(job_dir):
    job_id = jobs.create('x', who(), 'abc')
    with pytest.raises(HTTPException) as error:
        jobs.delete_or_409(job_id, who())
    assert error.value.status_code == 409
    # The process of the job still runs
    jobs.mark_interrupted()
    assert jobs.get_or_404(job_id, who())['status'] == 'queued'
    jobs._update(job_id, process='999999999:1')
    jobs.mark_interrupted()
    assert jobs.get_or_404(job_id, who())['status'] == 'failed'


def test_only_the_caller_and_global_administrators_delete_a_job():
    job_id = wait(jobs.start('create-schooladministrator', who('globaladministrator', 'ga', 'global'), 'abc', lambda: {'password': 'x'})['job'])['id']
    for other in (who(), who('teacher', 'lehmann')):
        with pytest.raises(HTTPException) as error:
            jobs.delete_or_409(job_id, other)
        assert error.value.status_code in (403, 404)
    jobs.delete_or_409(job_id, who('globaladministrator', 'ga2', 'global'))


def test_a_new_account_with_the_same_name_is_not_the_owner():
    old = who()
    old.guid = 'aa'
    job_id = wait(jobs.start('x', old, 'abc', lambda: {'password': 'x'})['job'])['id']
    new = who()
    new.guid = 'bb'
    assert jobs.public(jobs.get_or_404(job_id, new), new)['result'] is None
    assert jobs.public(jobs.get_or_404(job_id, old), old)['result'] == {'password': 'x'}


def test_expired_jobs_and_files_are_gone_on_direct_requests():
    job_id = wait(jobs.start('x', who(), 'abc', lambda: jobs.JobFile(b'x', 'a.csv', 'text/csv'))['job'])['id']
    jobs._update(job_id, finishedTime=time.time() - jobs.FILE_RETENTION - 1)
    with pytest.raises(HTTPException):
        jobs.file_or_404(job_id, who())
    # Removed right away, not at the next cleanup
    assert not os.path.exists(jobs._path(job_id, 'file'))
    jobs._update(job_id, finishedTime=time.time() - jobs.RETENTION - 1)
    with pytest.raises(HTTPException):
        jobs.get_or_404(job_id, who())


def test_jobs_and_files_per_user_are_limited(monkeypatch):
    monkeypatch.setattr(jobs, 'MAX_UNFINISHED', 2)
    release = threading.Event()
    started = [jobs.start('x', who(), 'abc', release.wait)['job'] for _ in range(2)]
    with pytest.raises(HTTPException) as error:
        jobs.start('x', who(), 'abc', release.wait)
    assert error.value.status_code == 429
    release.set()
    for job_id in started:
        wait(job_id)

    monkeypatch.setattr(jobs, 'MAX_FILES', 1)
    # A running job counts with the file it will create
    hold = threading.Event()
    first = jobs.start('x', who(), 'abc', lambda: jobs.JobFile(hold.wait() and b'x', 'a.csv', 'text/csv'), with_file=True)['job']
    with pytest.raises(HTTPException) as error:
        jobs.start('x', who(), 'abc', lambda: 1, with_file=True)
    assert error.value.status_code == 429
    hold.set()
    wait(first)
    with pytest.raises(HTTPException) as error:
        jobs.start('x', who(), 'abc', lambda: 1, with_file=True)
    assert error.value.status_code == 429
    # Jobs without a file are not limited by the files
    assert wait(jobs.start('x', who(), 'abc', lambda: 2)['job'])['result'] == 2


def test_old_jobs_are_forgotten(monkeypatch):
    job_id = jobs.start('x', who(), 'abc', lambda: 1)['job']
    wait(job_id)
    monkeypatch.setattr(jobs, 'RETENTION', -1)
    assert jobs.list_jobs(who()) == []


@pytest.mark.parametrize('job_id', ['../../etc/passwd', '..', '', 'a/b', '.hidden'])
def test_ids_are_no_paths(job_id):
    with pytest.raises(HTTPException):
        jobs.get_or_404(job_id, who())


def test_if_match(tmp_path):
    path = tmp_path / 'a.csv'
    path.write_text('1')
    tag = etag(path)
    with unchanged_or_412(path, tag):
        path.write_text('2')
    with pytest.raises(HTTPException) as error:
        with unchanged_or_412(path, tag):
            raise AssertionError('must not be written')
    assert error.value.status_code == 412
    for free in (None, '*'):
        with unchanged_or_412(path, free):
            pass
    # A weak ETag, e.g. from a proxy which compressed the GET, and a list
    with unchanged_or_412(path, f'W/{etag(path)}'):
        pass
    with unchanged_or_412(path, f'"other", {etag(path)}'):
        pass
    with unchanged_or_412(tmp_path / 'new.csv', etag(tmp_path / 'new.csv')):
        pass


@pytest.mark.parametrize('rows', [None, [{'a': 'x;y'}], [{'a': 'x\ny'}], [{'a': '"x"'}], ['x'], [{'a': ['x;y']}], [{'a': {'b': 1}}]])
def test_refused_rows(rows):
    with pytest.raises(HTTPException):
        check_rows_or_400(rows)


def test_accepted_rows():
    check_rows_or_400([])
    check_rows_or_400([{'a': '# a;b "c"', 'b': None}, {'a': 'x', 'b': 1}])


def test_a_comment_is_recognised_by_the_first_column():
    # The writer only writes the first column of a comment, the others must be valid
    with pytest.raises(HTTPException):
        check_rows_or_400([{'b': '# x', 'a': 'y;z'}], ['a', 'b'])
    check_rows_or_400([{'b': 'x', 'a': '# y;z'}], ['a', 'b'])


@pytest.mark.parametrize('ip', ['10.0.0.5$(touch /tmp/x)', '10.0.0.256', '10.0.0', '10.0.0.1x', '0010.0.0.1', ' DHCP ', '\xa010.0.0.1', '', '  '])
def test_device_ips_are_refused(ip):
    with pytest.raises(HTTPException) as error:
        check_device_ips_or_400([{'room': 'r1', 'hostname': 'pc01', 'ip': ip}])
    assert 'Line 1' in error.value.detail


def test_device_ips_accepted():
    check_device_ips_or_400([
        {'room': 'r1', 'hostname': 'pc01', 'ip': '10.0.0.1'},
        {'room': 'r1', 'hostname': 'pc02', 'ip': 'DHCP'},
        # sophomorix-device trims ASCII blanks and accepts leading zeros
        {'room': 'r1', 'hostname': 'pc03', 'ip': ' 10.0.0.3\t'},
        {'room': 'r1', 'hostname': 'pc04', 'ip': '010.000.000.004'},
        {'room': '# comment 10.0.0.5$(x)', 'ip': None},
        {'room': '', 'hostname': '', 'ip': ''},
    ])


def test_the_devices_list_is_not_written_with_a_bad_ip(monkeypatch):
    from fastapi import Response
    from routers_v1 import devices
    from routers_v1.body_schemas import MgmtList
    from security import AuthenticatedUser

    monkeypatch.setattr(devices, 'LMNFile', lambda *a, **k: pytest.fail('must not write'))
    from utils import checks
    monkeypatch.setattr(checks, 'is_valid_school', lambda school: True)
    admin = AuthenticatedUser(dn='', user='ga', role='globaladministrator', school='global')
    with pytest.raises(HTTPException) as error:
        devices.post_management_list_content(
            school='default-school', content=MgmtList(data=[{'room': 'r1', 'hostname': 'pc01', 'ip': '10.0.0.1$(x)'}]),
            response=Response(), if_match=None, who=admin)
    assert error.value.status_code == 400 and 'Line 1' in error.value.detail


@pytest.fixture
def computer_roles(monkeypatch):
    from types import SimpleNamespace
    from linuxmusterTools.lmnconfig import ComputerRoles
    from utils import csvfiles
    roles = ComputerRoles(accounts=('classroom-studentcomputer',), dns_only=('printer',),
                          default='classroom-studentcomputer')
    monkeypatch.setattr(csvfiles, 'SophomorixIni', lambda: SimpleNamespace(computer_roles=roles))


def test_device_hostnames_too_long_for_an_account(computer_roles):
    from utils.csvfiles import check_device_hostnames_or_400
    rows = [
        {'room': 'r1', 'hostname': 'pc01', 'sophomorixRole': ''},
        # agy- + 12 characters = 16
        {'room': 'r1', 'hostname': 'abcdefghijkl', 'sophomorixRole': 'classroom-studentcomputer'},
        # no computer account, no limit
        {'room': 'r1', 'hostname': 'abcdefghijklmnop', 'sophomorixRole': 'printer'},
        # the default role has an account
        {'room': 'r1', 'hostname': 'abcdefghijklm', 'sophomorixRole': ''},
        {'room': '# abcdefghijklmnopqrstuvwxyz'},
    ]
    with pytest.raises(HTTPException) as error:
        check_device_hostnames_or_400(rows, 'agy')
    assert error.value.detail.startswith('Line 2: agy-abcdefghijkl is longer than 15')
    assert 'Line 4' in error.value.detail and 'Line 3' not in error.value.detail
    # the same names fit without the prefix of a school
    check_device_hostnames_or_400(rows[:2], 'default-school')


def _import(monkeypatch, tmp_path, content, background=False):
    from types import SimpleNamespace
    from fastapi import Response
    from routers_v1 import devices
    from utils import checks
    from security import AuthenticatedUser

    monkeypatch.setattr(checks, 'is_valid_school', lambda school: True)
    path = tmp_path / 'devices.csv'
    path.write_bytes(content)
    real = devices.read_device_rows
    monkeypatch.setattr(devices, 'read_device_rows', lambda p: real(str(path)))
    imported = []
    monkeypatch.setattr(devices.subprocess, 'run', lambda cmd, **k: imported.append(cmd) or SimpleNamespace(returncode=0, stdout=b'ok'))
    admin = AuthenticatedUser(dn='', user='ga', role='globaladministrator', school='global')
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(notifications={})))
    answer = devices.do_import_devices(school='agy', request=request, response=Response(), background=background, who=admin)
    return answer, imported, path, admin


LONG = b'r1;abcdefghijkl;g1;02:00:00:00:00:01;DHCP;;;;classroom-studentcomputer;;1;;;;;\n'


def test_the_import_is_refused_with_a_too_long_hostname(monkeypatch, tmp_path, computer_roles, run_dir):
    with pytest.raises(HTTPException) as error:
        _import(monkeypatch, tmp_path, b'# comment;abcdefghijklmnop\n' + LONG)
    assert error.value.status_code == 400 and error.value.detail.startswith('Line 2: agy-abcdefghijkl')


def test_a_background_import_fails_with_a_too_long_hostname(monkeypatch, tmp_path, computer_roles, run_dir):
    answer, imported, path, admin = _import(monkeypatch, tmp_path, LONG, background=True)
    for _ in range(300):
        job = jobs.public(jobs.get_or_404(answer['job'], admin), admin)
        if job['status'] in jobs.FINISHED:
            break
        time.sleep(0.01)
    assert job['status'] == 'failed' and job['error']['status'] == 400
    assert imported == []


def test_a_running_import_answers_409_before_the_check(monkeypatch, tmp_path, computer_roles, run_dir):
    with jobs.serial_lock('import'):
        with pytest.raises(HTTPException) as error:
            _import(monkeypatch, tmp_path, LONG)
    assert error.value.status_code == 409


def test_short_lines_and_a_bom_reach_the_importer(monkeypatch, tmp_path, computer_roles, run_dir):
    content = '\ufeffr1;pc01\n'.encode('utf-8') + b'\n' + b'r1;pc02;g1\n'
    answer, imported, path, admin = _import(monkeypatch, tmp_path, content)
    assert imported and answer == 'ok'
    # read only: the BOM stays
    assert path.read_bytes() == content


def test_the_devices_list_is_not_written_during_an_import(monkeypatch, run_dir):
    from fastapi import Response
    from routers_v1 import devices
    from routers_v1.body_schemas import MgmtList
    from security import AuthenticatedUser
    from utils import checks

    monkeypatch.setattr(checks, 'is_valid_school', lambda school: True)
    monkeypatch.setattr(devices, 'LMNFile', lambda *a, **k: pytest.fail('must not write'))
    admin = AuthenticatedUser(dn='', user='ga', role='globaladministrator', school='global')
    with jobs.serial_lock('import'):
        with pytest.raises(HTTPException) as error:
            devices.post_management_list_content(
                school='default-school', content=MgmtList(data=[{'room': 'r1', 'hostname': 'pc01', 'ip': '10.0.0.1'}]),
                response=Response(), if_match=None, who=admin)
    assert error.value.status_code == 409

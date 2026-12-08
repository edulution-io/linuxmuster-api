"""
Write the CSV files of the server as a whole, without losing the changes of
somebody else.

A GET answers with an ETag of the file. A client which sends it back as
If-Match gets a 412 if the file changed in the meantime, instead of
overwriting the other change. Without If-Match, the file is written as before.
"""

import fcntl
import hashlib
import re
import os
from contextlib import contextmanager

from fastapi import HTTPException
from linuxmusterTools.lmnfile import LMNFile
from linuxmusterTools.lmnfile.fieldnames import csv_fieldnames
from linuxmusterTools.devices.validator import validate_hostname
from linuxmusterTools.lmnconfig import SophomorixIni

from . import checks


# sophomorix and linuxmuster-base7 split the lines at ';' without knowing
# about quotes, so none of these can be part of a value.
FORBIDDEN = (';', '"', '\n', '\r', '\0')
SCALARS = (str, int, float, bool, type(None))


def etag(path):
    """
    :return: ETag of the current content of the file
    :rtype: basestring
    """

    try:
        with open(path, 'rb') as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except FileNotFoundError:
        digest = 'missing'
    return f'"{digest}"'


def if_match_tags(if_match):
    """
    :param if_match: If-Match header
    :return: Its ETags, None for no header or '*'. A weak ETag counts as the
        strong one: a proxy which compresses the answer, e.g. nginx with gzip,
        hands the ETag of the GET out as a weak one.
    :rtype: list
    """

    if if_match is None or if_match.strip() == '*':
        return None
    return [tag.strip().removeprefix('W/') for tag in if_match.split(',') if tag.strip()]


@contextmanager
def _csv_lock():
    """The lock of the CSV files, shared by all workers of the API."""

    checks.check_tmp_dir()
    path = os.path.join(checks.JOB_DIR, 'csv.lock')
    with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def read_with_etag(path, response):
    """
    Read a CSV file and set the ETag of exactly what was read.

    :return: The rows, [] if there is no file
    :rtype: list
    """

    with _csv_lock():
        response.headers['ETag'] = etag(path)
        if not os.path.isfile(path):
            return []
        with LMNFile(path, 'r') as f:
            return f.read()


@contextmanager
def unchanged_or_412(path, if_match):
    """
    Hold the lock of the CSV files while the block writes one of them.

    :param path: File about to be written
    :type path: basestring
    :param if_match: If-Match header, None to write in any case
    :type if_match: basestring
    :raises HTTPException 412: the file changed since it was read
    """

    tags = if_match_tags(if_match)
    with _csv_lock():
        if tags is not None and etag(path) not in tags:
            raise HTTPException(status_code=412, detail=f"{os.path.basename(path)} was changed in the meantime, please read it again.")
        yield


def fieldnames(path):
    """
    :return: The columns LMNFile writes for this file, None if it uses the keys
    :rtype: list
    """

    # Same rule as LMNFile: sorted, students is a suffix of extrastudents
    for model in sorted(csv_fieldnames):
        if path.startswith('/etc/linuxmuster/') and path.endswith(f'{model}.csv'):
            return csv_fieldnames[model]
    return None


def check_rows_or_400(rows, columns=None):
    """
    Refuse rows which would not be read back the way they were sent.

    :param rows: List of dict, one per line
    :param columns: Columns of the file, see fieldnames(). A line whose first
        column starts with '#' is written as a comment, only that value.
    :raises HTTPException 400: no rows at all, or naming every refused value
    """

    if rows is None:
        raise HTTPException(status_code=400, detail="Missing data.")

    errors = []
    for number, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            errors.append(f"Line {number} is no object")
            continue
        first = row.get(columns[0]) if columns else next(iter(row.values()), '')
        comment = isinstance(first, str) and first.startswith('#')
        for key, value in row.items():
            if not isinstance(value, SCALARS):
                errors.append(f"Line {number}: {key} must be a single value")
                continue
            # A comment is written as it is, it may contain any separator
            forbidden = FORBIDDEN[2:] if comment else FORBIDDEN
            if any(char in str(value if value is not None else '') for char in forbidden):
                errors.append(f"Line {number}: {key} contains a character which is not allowed")

    if errors:
        raise HTTPException(status_code=400, detail='; '.join(errors))


# Four numbers of up to three digits, each at most 255: the rule of check_ip
# in sophomorix-device
IPV4 = re.compile(r'([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})')


def read_device_rows(path):
    """
    Read devices.csv for the checks before an import, without writing to it:
    LMNFile removes a BOM by rewriting the file, and its device helpers fail
    on short lines, which the importer reports itself.

    :return: Rows with the columns of devices.csv, missing ones empty, and
        the physical line in 'line'
    :rtype: list
    """

    columns = csv_fieldnames['devices']
    rows = []
    try:
        with open(path, encoding='utf-8-sig', errors='replace', newline='') as f:
            for number, line in enumerate(f, start=1):
                values = line.rstrip('\r\n').split(';')
                row = {column: (values[i] if i < len(values) else '') for i, column in enumerate(columns)}
                row['line'] = number
                rows.append(row)
    except FileNotFoundError:
        pass
    return rows


def device_hostname_errors(rows, school, line_key=None):
    """
    The machine account of a device is <school>-<hostname> (the hostname
    alone in default-school), and an account name has at most 15
    characters. sophomorix and linuxmuster-import-devices do not check it, so
    a too long name only fails when the computer joins the domain.

    :param rows: Rows of devices.csv
    :param school: School of the file
    :param line_key: Key of a row holding its line in the file, else the
        position in rows counts from 1
    :return: One message per too long name
    :rtype: list
    """

    roles = SophomorixIni().computer_roles
    errors = []
    for number, row in enumerate(rows, start=1):
        room = str(row.get('room') or '')
        hostname = str(row.get('hostname') or '')
        if room.startswith('#') or not hostname:
            continue
        role = str(row.get('sophomorixRole') or '')
        for finding in validate_hostname(hostname, role=role, school=school, roles=roles):
            if finding.code == 'hostname.too_long':
                line = row.get(line_key, number) if line_key else number
                errors.append(f"Line {line}: {finding.message}")
    return errors


def check_device_hostnames_or_400(rows, school):
    """
    :raises HTTPException 400: naming every host name too long for a machine account
    """

    errors = device_hostname_errors(rows, school)
    if errors:
        raise HTTPException(status_code=400, detail='; '.join(errors))


def check_device_ips_or_400(rows):
    """
    The ip column of devices.csv goes into commands of sophomorix-device:
    only an IPv4 address or DHCP. Comment and empty lines are skipped.

    :raises HTTPException 400: naming every invalid address
    """

    errors = []
    for number, row in enumerate(rows, start=1):
        room = str(row.get('room') or '')
        if room.startswith('#') or not any(row.values()):
            continue
        # The same rules as check_ip of sophomorix-device: DHCP exactly, or an
        # address with ASCII blanks around it. An empty ip stops the import too.
        ip = str(row.get('ip') or '')
        match = IPV4.fullmatch(ip.strip(' \t'))
        if ip != 'DHCP' and not (match and all(int(octet) <= 255 for octet in match.groups())):
            errors.append(f"Line {number}: {ip!r} is no valid IPv4 address")

    if errors:
        raise HTTPException(status_code=400, detail='; '.join(errors))


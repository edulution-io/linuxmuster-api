import fcntl
import os
import re
import subprocess
import zlib
from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from security import RoleChecker, AuthenticatedUser, check_print_permissions
from utils import jobs
from utils.checks import get_schoolclass_or_404, get_project_or_404, check_tmp_dir, check_valid_school_or_404, JOB_DIR
from .body_schemas import PrintPasswordsSchoolclassesParameter, PrintPasswordsUsersParameter, PrintPasswordsProjectsParameter, PrintPasswordsTeachersParameter


router = APIRouter(
    prefix="/print-passwords",
    tags=["Print passwords"],
    responses={404: {"description": "Not found"}},
)

PRINT_DIR = '/var/lib/sophomorix/print-data'

# Logins, classes and schools as sophomorix creates them, separated by commas
PRINT_NAMES = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*(,[A-Za-z0-9][A-Za-z0-9._-]*)*')

# Number of locks the callers are spread over
PRINT_LOCKS = 64

@contextmanager
def print_lock(user):
    """
    sophomorix names the files after the caller, so one user can only print one
    thing at a time, whatever worker handles the request.
    """


    check_tmp_dir()
    path = os.path.join(JOB_DIR, f'print.{zlib.crc32(user.encode()) % PRINT_LOCKS}.lock')
    with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield

def print_file(who, config, filename, **selection):
    """
    Run sophomorix-print and return the content of the file it created.

    The files of a previous run are removed first: if the compilation fails
    without an error, it would be sent instead of the requested one, or
    converted again from its intermediate files.

    :raises HTTPException 500: the file is missing, e.g. because LaTeX failed
    """


    # The name contains the class or the caller: it must stay a file of PRINT_DIR
    path = os.path.normpath(os.path.join(PRINT_DIR, filename))
    if not path.startswith(f'{PRINT_DIR}/') or os.path.dirname(path) != PRINT_DIR:
        raise HTTPException(status_code=400, detail=f"Invalid file name {filename!r}.")

    with print_lock(who.user):
        for extension in ('csv', 'pdf', 'ps', 'dvi', 'tex'):
            old = f'{os.path.splitext(path)[0]}.{extension}'
            if os.path.isfile(old):
                os.unlink(old)

        sophomorixprint_cmd(who, config, **selection)

        if not os.path.isfile(path):
            raise HTTPException(status_code=500, detail=f"{filename} could not be created, see the log of sophomorix-print.")

        with open(path, 'rb') as f:
            return f.read()

def print_or_start(background, request, response, who, school, config, filename, mtype, **selection):
    """
    Send the file, or start a job with the file to download.
    """


    if background:
        return jobs.run_or_start(
            True, response, request, 'print-passwords', who, school,
            lambda: jobs.JobFile(print_file(who, config, filename, **selection), filename, mtype),
            with_file=True,
        )

    headers = {'Content-Disposition': f'attachment; filename="{filename}"'}
    return Response(print_file(who, config, filename, **selection), media_type=mtype, headers=headers)

def sophomorixprint_cmd(who, config, schoolclasses=[], users=[]):
    """
    Run sophomorix-print with the given configuration and users.


    :param who: the caller
    :type who: AuthenticatedUser
    :param config: the print configuration (format, users, ...)
    :type config: PrintPasswords...Parameter
    :param schoolclasses: set of schoolclasses names
    :type schoolclasses: set
    :param users: set of user's cn
    :type users: set
    """


    # Names only, nothing sophomorix-print could read as an option
    if any(',' in name for name in [*schoolclasses, *users]):
        raise HTTPException(status_code=400, detail="A name must not contain a comma.")
    caller = who.user
    if not PRINT_NAMES.fullmatch(caller):
        raise HTTPException(status_code=400, detail=f"Invalid name {caller!r}.")
    cmd = ['sophomorix-print', f'--caller={caller}']

    school = config.school if who.school == 'global' and config.school else (who.school if who.school != 'global' else '')
    if school:
        if not PRINT_NAMES.fullmatch(school):
            raise HTTPException(status_code=400, detail=f"Invalid name {school!r}.")
        cmd.append(f'--school={school}')

    if schoolclasses:
        names = ','.join(schoolclasses)
        if not PRINT_NAMES.fullmatch(names):
            raise HTTPException(status_code=400, detail=f"Invalid name in {names!r}.")
        cmd.append(f'--class={names}')
    elif users:
        names = ','.join(users)
        if not PRINT_NAMES.fullmatch(names):
            raise HTTPException(status_code=400, detail=f"Invalid name in {names!r}.")
        cmd.append(f'--user={names}')
    else:
        raise HTTPException(status_code=400, detail=f"This group does not contain users whose passwords can be printed out.")

    if config.format == 'csv':
        # The csv files are written before LaTeX runs: a failed PDF must not
        # fail a csv export. An older sophomorix-print skips the PDF as well.
        cmd.extend(['--command', 'none'])
    elif config.pdflatex:
        cmd.extend(['--command', 'pdflatex'])

    if config.one_per_page:
        cmd.extend(['--one-per-page'])

    if config.nosplit_names:
        cmd.extend(['--nosplit-names'])

    try:
        shell_env = {'TERM': 'xterm', 'SHELL': '/bin/bash',  'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',  'HOME': '/root', '_': '/usr/bin/python3'}
        subprocess.check_call(cmd, shell=False, env=shell_env)
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/schoolclasses", name="Print passwords from schoolclasses")
def print_passwords_schoolclasses(config: PrintPasswordsSchoolclassesParameter, request: Request, response: Response, background: bool = Query(False, description="Run as a background job, see /jobs"), who: AuthenticatedUser = Depends(RoleChecker("GST"))):
    """
    ## Print passwords from multiple schoolclasses.

    The body parameters are:
        - format: pdf or csv (default pdf),
        - schoolclasses: list of valid schoolclasses,
        - one_per_page: boolean (print one password per page, default false),
        - pdflatex: boolean (use pdflatex or not, default true),
        - school: school of the user, may be necessary for globaladministrators.

    With `background=true` it returns the id of a job, the file is
    `GET /jobs/{job}/file`.

    ### Access
    - global-administrators
    - school-administrators
    - teachers

    ### This endpoint uses Sophomorix.

    Unfortunately it's possible that the tex compilation failed, and in this case
    we don't get any error message from the backend.

    \f
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: List of all schoolclasses details (dict)
    :rtype: list
    """

    if config.format == 'pdf':
        mtype = 'application/pdf'
    elif config.format == 'csv':
        # CSV
        mtype = 'text/csv'
    else:
        raise HTTPException(status_code=400, detail=f"{config.format} is a wrong format")

    if not config.schoolclasses:
        raise HTTPException(status_code=400, detail="At least one schoolclass is required.")

    for schoolclass in config.schoolclasses:
        get_schoolclass_or_404(schoolclass, who)

    if len(config.schoolclasses) == 1:
        prefix = 'add'
        if config.schoolclasses[0]:
            prefix = config.schoolclasses[0]
    else:
        prefix = 'multiclass'

    filename = f'{prefix}-{who.user}.{config.format}'
    return print_or_start(background, request, response, who, config.school if who.school == 'global' and config.school else who.school, config, filename, mtype, schoolclasses=config.schoolclasses)

@router.post("/projects", name="Print passwords from projects")
def print_passwords_projects(config: PrintPasswordsProjectsParameter, request: Request, response: Response, background: bool = Query(False, description="Run as a background job, see /jobs"), who: AuthenticatedUser = Depends(RoleChecker("GST"))):
    """
    ## Print passwords from the users multiple projects.

    Since it's not permitted to print admin passwords, and a teacher is not
    allowed to see passwords from other teachers, the resulting file will
    mostly only contain student's passwords.

    The body parameters are:
        - format: pdf or csv (default pdf),
        - projects: list of valid projects,
        - one_per_page: boolean (print one password per page, default false),
        - pdflatex: boolean (use pdflatex or not, default true),
        - school: school of the user, may be necessary for globaladministrators.

    With `background=true` it returns the id of a job, the file is
    `GET /jobs/{job}/file`.

    ### Access
    - global-administrators
    - school-administrators
    - teachers

    ### This endpoint uses Sophomorix.

    Unfortunately it's possible that the tex compilation failed, and in this case
    we don't get any error message from the backend.

    \f
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: List of all schoolclasses details (dict)
    :rtype: list
    """


    users_to_print = set()

    if config.format == 'pdf':
        mtype = 'application/pdf'
    elif config.format == 'csv':
        # CSV
        mtype = 'text/csv'
    else:
        raise HTTPException(status_code=400, detail=f"{config.format} is a wrong format")

    for project in config.projects:
        details = get_project_or_404(project, who, as_dict=False)
        details.get_all_members()
        users_to_print = users_to_print.union(set(details.all_members))

    users_to_print = check_print_permissions(who, users_to_print)

    filename = f'user-{who.user}.{config.format}'
    return print_or_start(background, request, response, who, config.school if who.school == 'global' and config.school else who.school, config, filename, mtype, users=users_to_print)


@router.post("/users", name="Print passwords of users")
def print_passwords_users(config: PrintPasswordsUsersParameter, request: Request, response: Response, background: bool = Query(False, description="Run as a background job, see /jobs"), who: AuthenticatedUser = Depends(RoleChecker("GST"))):
    """
    ## Print passwords of some users.

    Since it's not permitted to print admin passwords, and a teacher is not
    allowed to see passwords from other teachers, the resulting file will
    mostly only contain student's passwords.

    The body parameters are:
        - format: pdf or csv (default pdf),
        - users: list of valid user's cn,
        - one_per_page: boolean (print one password per page, default false),
        - pdflatex: boolean (use pdflatex or not, default true),
        - school: school of the user, may be necessary for globaladministrators.

    With `background=true` it returns the id of a job, the file is
    `GET /jobs/{job}/file`.

    ### Access
    - global-administrators
    - school-administrators
    - teachers

    ### This endpoint uses Sophomorix.

    Unfortunately it's possible that the tex compilation failed, and in this case
    we don't get any error message from the backend.

    \f
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: List of all schoolclasses details (dict)
    :rtype: list
    """


    users_to_print = set(config.users)

    if config.format == 'pdf':
        mtype = 'application/pdf'
    elif config.format == 'csv':
        # CSV
        mtype = 'text/csv'
    else:
        raise HTTPException(status_code=400, detail=f"{config.format} is a wrong format")

    users_to_print = check_print_permissions(who, users_to_print)

    filename = f'user-{who.user}.{config.format}'
    return print_or_start(background, request, response, who, config.school if who.school == 'global' and config.school else who.school, config, filename, mtype, users=users_to_print)

@router.post("/teachers", status_code=202, name="Print passwords of all teachers of a school")
def print_passwords_teachers(config: PrintPasswordsTeachersParameter, request: Request, response: Response, who: AuthenticatedUser = Depends(RoleChecker("GS"))):
    """
    ## Print the first passwords of all teachers of a school.

    Returns the id of a job, the file is `GET /jobs/{job}/file`.

    The body parameters are:
        - format: pdf or csv (default pdf),
        - one_per_page: boolean (print one password per page, default false),
        - pdflatex: boolean (use pdflatex or not, default true),
        - school: required for globaladministrators.

    ### Access
    - global-administrators
    - school-administrators (own school)

    ### This endpoint uses Sophomorix.

    \f
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: Id of the job
    """


    mtypes = {'pdf': 'application/pdf', 'csv': 'text/csv'}
    if config.format not in mtypes:
        raise HTTPException(status_code=400, detail=f"{config.format} is a wrong format")

    if who.school == 'global':
        if not config.school:
            raise HTTPException(status_code=400, detail="A specific school is required.")
        school = check_valid_school_or_404(config.school)
    elif config.school and config.school != who.school:
        raise HTTPException(status_code=403, detail="school-administrators can only operate on their own school.")
    else:
        school = who.school

    group = 'teachers' if school == 'default-school' else f'{school}-teachers'
    filename = f'{group}-{who.user}.{config.format}'
    return print_or_start(True, request, response, who, school, config, filename, mtypes[config.format], schoolclasses=[group])

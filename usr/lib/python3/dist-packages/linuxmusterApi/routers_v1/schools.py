import logging

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response

from security import RoleChecker, AuthenticatedUser
from linuxmusterTools.ldapconnector import LMNLdapReader as lr
from linuxmusterTools.lmnconfig import (
    CUSTOM_FIELD_ROLES,
    ConfigChangedError,
    CustomFieldsConfig,
    SchoolSettings,
    SchoolSettingsError,
)
from linuxmusterTools.quotas import apply_school_quota
from linuxmusterTools.ldapconnector.checks.schools import is_valid_school
from linuxmusterTools.schools import (
    SchoolCreateError,
    SchoolExistsError,
    check_fileserver,
    check_school_name,
    create_school,
)
from utils import jobs
from utils.checks import require_school
from utils.csvfiles import if_match_tags
from .body_schemas import CustomFieldsBody, NewSchool, SchoolSettingsBody


router = APIRouter(
    prefix="/schools",
    tags=["Schools"],
    responses={404: {"description": "Not found"}},
)

logger = logging.getLogger(__name__)

CUSTOM_FIELD_NUMBERS = ('1', '2', '3', '4', '5')

# SCHOOL_LONGNAME nobody set: the value of the template sophomorix-postinst
# installs for every school, and the default of school.conf.master
UNSET_SCHOOL_LONGNAMES = ('', 'Default School', 'Linuxmuster School')

def _with_display_name(school):
    """
    Fill an empty displayName with SCHOOL_LONGNAME of school.conf: nothing
    sets the attribute of the OU in the AD.

    :param school: School as read from ldap
    :type school: dict
    :return: The school, displayName stays empty if there is no own name
    :rtype: dict
    """

    if school.get('displayName'):
        return school

    try:
        longname = SchoolSettings(school['ou']).read()['school']['SCHOOL_LONGNAME']
    except Exception as error:
        # One broken school.conf must not hide all schools
        logger.warning('Could not read the name of the school %s: %s', school['ou'], error)
        return school

    if longname in UNSET_SCHOOL_LONGNAMES:
        return school
    return {**school, 'displayName': longname}

def _etag(if_match, current):
    """
    :param if_match: If-Match header, may list several ETags
    :param current: ETag of the file now, linuxmusterTools compares it again
        under the lock of the file
    :return: The ETag a change is based on, None to write in any case
    """

    tags = if_match_tags(if_match)
    if tags is None:
        return None
    # An ETag no file has, the change is refused
    return current if current in tags else '""'

def _snapshot(etag, read):
    """
    Read a file and its ETag without a change in between, which would make
    the next PATCH fail with 412 although nobody changed what was read.

    :param etag: Returns the ETag of the file
    :param read: Returns the content
    :return: ETag and content
    :raises HTTPException 503: the file changes all the time
    """

    for _ in range(5):
        before = etag()
        content = read()
        if etag() == before:
            return before, content
    raise HTTPException(status_code=503, detail="The file is being changed, please try again.")

def _custom_fields(school):
    default = {'title': '', 'show': False, 'editable': False}
    config = CustomFieldsConfig(school).config or {}
    result = {'custom': {}, 'customMulti': {}, 'proxyAddresses': {}}

    for role in CUSTOM_FIELD_ROLES:
        for field_type in ('custom', 'customMulti'):
            fields = (config.get(field_type) or {}).get(role) or {}
            # YAML written by hand may carry integer keys
            result[field_type][role] = {
                number: {**default, **(fields.get(number) or fields.get(int(number)) or {})}
                for number in CUSTOM_FIELD_NUMBERS
            }
        result['proxyAddresses'][role] = {**default, **((config.get('proxyAddresses') or {}).get(role) or {})}

    return result

@router.get("/", name="List all schools")
def get_all_schools(who: AuthenticatedUser = Depends(RoleChecker("G"))):
    """
    ## List all schools.

    `displayName` is the one of the OU in the AD, or `SCHOOL_LONGNAME` of the
    school.conf if that is empty. It is empty if nobody set a name, so that
    two schools do not both show the name of the template ("Default School").

    ### Access
    - global-administrators

    \f
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: List of all schools (dict)
    :rtype: list
    """


    return [_with_display_name(school) for school in lr.get('/schools')]

@router.post("/", status_code=202, name="Create a new school")
def post_school(body: NewSchool, request: Request, who: AuthenticatedUser = Depends(RoleChecker("G"))):
    """
    ## Create a new school.

    Without `fileserver`, the share of the school is created on this server
    (/srv/samba/schools/<school>). With `fileserver`, the share is only a DFS
    link to //<fileserver>/<school>: that share must already exist on the
    fileserver, with quotas and the same administrator password.

    Then the school is added to sophomorix.conf, its school.conf is written
    and sophomorix creates its OU, groups and directories.

    Example: {"school": "agy", "fileserver": "file01.example.lan"}

    Returns the id of a background job, see `GET /jobs/{job}`. Its result is
    the log of the steps. If a step fails, the steps before it stay done, and
    the same request continues where it stopped. Once the school is in the AD,
    the request is refused with 409 unless it has `"resume": true`.

    ### Access
    - global-administrators

    ### This endpoint uses Sophomorix.

    \f
    :param body: Name of the school and optional fileserver
    :type body: NewSchool
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: Job id
    :rtype: dict
    """


    # an empty fileserver is refused, not taken as a local share
    fileserver = body.fileserver.strip().lower() if body.fileserver is not None else None

    try:
        check_school_name(body.school)
        if fileserver is not None:
            check_fileserver(fileserver)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    if is_valid_school(body.school) and not body.resume:
        raise HTTPException(
            status_code=409,
            detail=f"The school {body.school} exists already. To continue a creation that failed, send \"resume\": true.",
        )

    def create():
        # Checked again by create_school() when the job runs: a second
        # request for the same school may have passed the check above
        try:
            return create_school(body.school, fileserver, exist_ok=body.resume)
        except SchoolExistsError as error:
            raise HTTPException(status_code=409, detail={'message': str(error), 'log': ''}) from error
        except SchoolCreateError as error:
            raise HTTPException(
                status_code=500,
                detail={'message': str(error), 'log': getattr(error, 'log', '')},
            ) from error

    return jobs.start_for(request, 'school-create', who, 'global', create, serial='school-create')

@router.get("/{school}", name="Retrieve informations from a specific school")
def get_school(school: str, who: AuthenticatedUser = Depends(RoleChecker("G"))):
    """
    ## Retrieve informations (projects, teachers, students, groups, etc ...)
    from a specific school. TODO ! NOT WORKING YET.

    ### Access
    - global-administrators

    \f
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: List of all schools (dict)
    :rtype: list
    """

    school = lr.get(f'/schools/{school}')
    if not school:
        raise HTTPException(status_code=404, detail=f"School {school} not found")
    school = _with_display_name(school)

    for item in ["schoolclasses", "projects"]:
        items = lr.getval(f'/{item}', 'cn')
        school[item] = {
            "number": len(items),
            "list": items
        }

    for role in ["student", "teacher", "globaladministrator", "schooladministrator", "parent", "staff"]:
        school[role] = len(lr.get(f'/rawroles/{role}'))

    return school

@router.get("/{school}/settings", name="Read the settings of a school")
@require_school
def get_school_settings(school: str, response: Response, who: AuthenticatedUser = Depends(RoleChecker("GS"))):
    """
    ## Read all settings of a school (school.conf).

    `settings` contains every setting sophomorix knows, with its default if the
    school does not set it. `schema` tells the type, the default and the limits
    of each of them, and if it is `restricted` to global-administrators.

    The default quotas of the users are `QUOTA_DEFAULT_GLOBAL`,
    `QUOTA_DEFAULT_SCHOOL` and `MAILQUOTA_DEFAULT` of each role, e.g. in the
    section `role.student`.

    ### Access
    - global-administrators
    - school-administrators (own school)

    \f
    :param school: School name
    :type school: basestring
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: Settings and schema
    :rtype: dict
    """


    school_settings = SchoolSettings(school)
    response.headers['ETag'], settings = _snapshot(school_settings.etag, school_settings.read)
    return {"settings": settings, "schema": school_settings.schema}

@router.patch("/{school}/settings", name="Change settings of a school")
@require_school
def patch_school_settings(school: str, body: SchoolSettingsBody, response: Response, if_match: str | None = Header(default=None), who: AuthenticatedUser = Depends(RoleChecker("GS"))):
    """
    ## Change some settings of a school (school.conf).

    Settings left out are not changed, and nothing is written if one of them is
    refused. With an `If-Match` header (the `ETag` of the GET), it is refused
    with 412 if school.conf was changed in the meantime. Example:

    {"settings": {"school": {"PRINTSERVER": "print01"}, "role.student": {"QUOTA_DEFAULT_SCHOOL": 2000}}}

    Changed default quotas only reach the users with
    `POST /schools/{school}/quotas/apply`.

    ### Access
    - global-administrators
    - school-administrators (own school, without the restricted settings)

    \f
    :param school: School name
    :type school: basestring
    :param body: Settings to change
    :type body: SchoolSettingsBody
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: All settings of the school
    :rtype: dict
    """


    school_settings = SchoolSettings(school)
    try:
        school_settings.update(
            body.settings, allow_restricted=who.role == 'globaladministrator',
            etag=_etag(if_match, school_settings.etag()),
        )
    except SchoolSettingsError as error:
        raise HTTPException(status_code=400, detail=error.errors) from error
    except ConfigChangedError as error:
        raise HTTPException(status_code=412, detail="school.conf was changed in the meantime, please read it again.") from error

    response.headers['ETag'], settings = _snapshot(school_settings.etag, school_settings.read)
    return {"settings": settings}

@router.post("/{school}/quotas/apply", status_code=202, name="Apply the quotas of all users of a school")
@require_school
def apply_school_quotas(
        school: str,
        request: Request,
        who: AuthenticatedUser = Depends(RoleChecker("GS"))):
    """
    ## Write the default and individual quotas of all users of a school to the shares.

    Returns the id of a background job, see `GET /jobs/{job}`.

    ### Access
    - global-administrators
    - school-administrators (own school)

    ### This endpoint uses Sophomorix.

    \f
    :param school: School name
    :type school: basestring
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: Job id
    :rtype: basestring
    """


    return jobs.start_for(
        request, 'quota-apply', who, school, lambda: apply_school_quota(school), serial=f'quota-{school}'
    )

@router.get("/{school}/custom-fields", name="Read the settings of the custom fields")
@require_school
def get_custom_fields(school: str, response: Response, who: AuthenticatedUser = Depends(RoleChecker("GS"))):
    """
    ## Read how the custom fields of the users of a school are displayed.

    Title, visibility and write access of `sophomorixCustom1` to `5`
    (`custom`), `sophomorixCustomMulti1` to `5` (`customMulti`) and
    `proxyAddresses`, for each role.

    ### Access
    - global-administrators
    - school-administrators (own school)

    \f
    :param school: School name
    :type school: basestring
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: Settings by type, role and number of the field
    :rtype: dict
    """


    response.headers['ETag'], fields = _snapshot(lambda: CustomFieldsConfig.etag(school), lambda: _custom_fields(school))
    return fields

@router.patch("/{school}/custom-fields", name="Change the settings of the custom fields")
@require_school
def patch_custom_fields(school: str, body: CustomFieldsBody, response: Response, if_match: str | None = Header(default=None), who: AuthenticatedUser = Depends(RoleChecker("GS"))):
    """
    ## Change how the custom fields of the users of a school are displayed.

    What is left out is not changed. With an `If-Match` header (the `ETag` of
    the GET), it is refused with 412 if the file was changed in the meantime.
    Example:

    {"custom": {"students": {"1": {"title": "Locker", "show": true, "editable": false}}}}

    ### Access
    - global-administrators
    - school-administrators (own school)

    \f
    :param school: School name
    :type school: basestring
    :param body: Settings to change
    :type body: CustomFieldsBody
    :param who: User requesting the data, read from API Token
    :type who: AuthenticatedUser
    :return: Settings by type, role and number of the field
    :rtype: dict
    """


    changes = body.model_dump(exclude_unset=True, exclude_none=True)

    for field_type, roles in changes.items():
        for role, fields in roles.items():
            if role not in CUSTOM_FIELD_ROLES:
                raise HTTPException(status_code=400, detail=f"Unknown role {role}, allowed are {', '.join(CUSTOM_FIELD_ROLES)}")
            if field_type != 'proxyAddresses':
                for index in fields:
                    if index not in CUSTOM_FIELD_NUMBERS:
                        raise HTTPException(status_code=400, detail=f"Unknown field {index}, allowed are 1 to 5")

    current = CustomFieldsConfig.etag(school)
    based_on = _etag(if_match, current)
    try:
        if changes:
            CustomFieldsConfig.update(school, changes, etag=based_on)
        # Nothing to write for an empty body, the file stays as it is
        elif based_on not in (None, current):
            raise ConfigChangedError('custom_fields.yml changed in the meantime')
    except ConfigChangedError as error:
        raise HTTPException(status_code=412, detail="custom_fields.yml was changed in the meantime, please read it again.") from error

    response.headers['ETag'], fields = _snapshot(lambda: CustomFieldsConfig.etag(school), lambda: _custom_fields(school))
    return fields

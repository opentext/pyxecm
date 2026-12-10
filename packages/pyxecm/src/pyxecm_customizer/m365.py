"""M365 Module to interact with the MS Graph API.

See also https://learn.microsoft.com/en-us/graph/
"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import json
import logging
import os
import platform
import re
import sys
import time
import urllib.parse
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from http import HTTPStatus
from importlib.metadata import version
from typing import Literal
from urllib.parse import quote

import requests
from pydantic import BaseModel, ValidationError
from pyxecm.helper import HTTP

from .browser_automation import BrowserAutomation
from .m365_models import (
    M365ChannelQueryModel,
    M365ChannelResponseModel,
    M365ChannelTabQueryModel,
    M365ChannelTabResponseModel,
    M365DirectoryObjectResponseModel,
    M365DriveResponseModel,
    M365GroupMemberQueryModel,
    M365GroupModel,
    M365GroupQueryModel,
    M365GroupResponseModel,
    M365LicenseDetailResponseModel,
    M365ODataIterator,
    M365ODataReadError,
    M365PageSectionResponseModel,
    M365QueryModel,
    M365SitePageResponseModel,
    M365SiteQueryModel,
    M365SiteResponseModel,
    M365TeamResponseModel,
    M365TeamsAppDefinitionResponseModel,
    M365TeamsAppInstallationQueryModel,
    M365TeamsAppInstallationResponseModel,
    M365TeamsAppQueryModel,
    M365TeamsAppResponseModel,
    M365UserModel,
    M365UserQueryModel,
    M365UserResponseModel,
    M365WebPartResponseModel,
    odata_query_string,
)

APP_NAME = "pyxecm"
APP_VERSION = version("pyxecm")
MODULE_NAME = APP_NAME + ".m365"

PYTHON_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
OS_INFO = f"{platform.system()} {platform.release()}"
ARCH_INFO = platform.machine()
REQUESTS_VERSION = requests.__version__

USER_AGENT = (
    f"{APP_NAME}/{APP_VERSION} ({MODULE_NAME}/{APP_VERSION}; "
    f"Python/{PYTHON_VERSION}; {OS_INFO}; {ARCH_INFO}; Requests/{REQUESTS_VERSION})"
)

REQUEST_TIMEOUT = 60.0
REQUEST_RETRY_DELAY = 20.0
REQUEST_MAX_RETRIES = 3

default_logger = logging.getLogger("pyxecm_customizer.m365")

REQUEST_LOGIN_HEADER = {
    "User-Agent": USER_AGENT,
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept": "application/json",
}


class M365:
    """Used to automate settings in Microsoft 365 via the Graph API."""

    logger: logging.Logger = default_logger

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        domain: str,
        sku_id: str,
        teams_app_name: str,
        teams_app_external_id: str,
        sharepoint_app_root_site: str = "",
        sharepoint_app_client_id: str = "",
        sharepoint_app_client_secret: str = "",
        logger: logging.Logger = default_logger,
    ) -> None:
        """Initialize the M365 object.

        Args:
            tenant_id (str):
                The M365 Tenant ID.
            client_id (str):
                The M365 Client ID.
            client_secret (str):
                The M365 Client Secret.
            domain (str):
                The M365 domain.
            sku_id (str):
                License SKU for M365 users.
            teams_app_name (str):
                The name of the Extended ECM app for MS Teams.
            teams_app_external_id (str):
                The external ID of the Extended ECM app for MS Teams
            sharepoint_app_root_site (str, optional):
                The URL to the SharePoint root site.
            sharepoint_app_client_id (str, optional):
                The SharePoint App client ID.
            sharepoint_app_client_secret (str, optional):
                The SharePoint App client secret.
            logger (logging.Logger, optional):
                The logging object to use for all log messages. Defaults to default_logger.

        """

        if logger != default_logger:
            self.logger = logger.getChild("m365")
            for logfilter in logger.filters:
                self.logger.addFilter(logfilter)

        # Initialize m365_config as an empty dictionary
        m365_config = {}

        # Set the authentication endpoints and credentials
        m365_config["tenantId"] = tenant_id
        m365_config["clientId"] = client_id
        m365_config["clientSecret"] = client_secret
        m365_config["domain"] = domain
        m365_config["skuId"] = sku_id
        m365_config["teamsAppName"] = teams_app_name
        m365_config["teamsAppExternalId"] = teams_app_external_id  # this is the external App ID
        m365_config["teamsAppInternalId"] = None  # will be set later...
        m365_config["sharepointAppRootSite"] = sharepoint_app_root_site
        m365_config["sharepointAppClientId"] = sharepoint_app_client_id
        m365_config["sharepointAppClientSecret"] = sharepoint_app_client_secret
        m365_config["authenticationUrl"] = "https://login.microsoftonline.com/{}/oauth2/v2.0/token".format(tenant_id)
        m365_config["graphUrl"] = "https://graph.microsoft.com/v1.0/"
        m365_config["betaUrl"] = "https://graph.microsoft.com/beta/"
        m365_config["directoryObjects"] = m365_config["graphUrl"] + "directoryObjects"

        # Set the data for the token request
        m365_config["tokenData"] = {
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default",
        }

        m365_config["meUrl"] = m365_config["graphUrl"] + "me"
        m365_config["groupsUrl"] = m365_config["graphUrl"] + "groups"
        m365_config["usersUrl"] = m365_config["graphUrl"] + "users"
        m365_config["teamsUrl"] = m365_config["graphUrl"] + "teams"
        m365_config["teamsTemplatesUrl"] = m365_config["graphUrl"] + "teamsTemplates"
        m365_config["teamsAppsUrl"] = m365_config["graphUrl"] + "appCatalogs/teamsApps"
        m365_config["directoryUrl"] = m365_config["graphUrl"] + "directory"
        m365_config["securityUrl"] = m365_config["betaUrl"] + "security"
        m365_config["applicationsUrl"] = m365_config["graphUrl"] + "applications"

        m365_config["sitesUrl"] = m365_config["graphUrl"] + "sites"
        m365_config["searchQueryUrl"] = m365_config["betaUrl"] + "search/query"

        # SharePoint Embedded (SPE) URLs:
        m365_config["fileStorageContainersUrl"] = m365_config["graphUrl"] + "storage/fileStorage/containers"
        m365_config["deletedContainersUrl"] = m365_config["graphUrl"] + "storage/fileStorage/deletedContainers"
        m365_config["containerTypesUrl"] = m365_config["betaUrl"] + "storage/fileStorage/containerTypes"

        # Drive API URLs (used for SPE containers and OneDrive/SharePoint drives):
        m365_config["drivesUrl"] = m365_config["graphUrl"] + "drives"
        m365_config["drivesUrlBeta"] = m365_config["betaUrl"] + "drives"

        # Audit trail URLs:
        # Per-item / drive activities are exposed via the Graph beta drive API.
        # The tenant-wide unified audit log (all file access events across all
        # users and containers) is exposed via the Office 365 Management
        # Activity API which lives on a separate host and requires its own
        # ActivityFeed.Read permission and access token.
        m365_config["managementActivityUrl"] = "https://manage.office.com/api/v1.0/{}/activity/feed".format(tenant_id)

        self._config = m365_config
        self._http_object = HTTP(logger=self.logger)
        self._request_session = requests.Session()
        self._access_token: str | None = None
        self._user_access_token: str | None = None

    # end method definition

    def config(self) -> dict:
        """Return the configuration dictionary.

        Returns:
            dict: Configuration dictionary

        """

        return self._config

    # end method definition

    def credentials(self) -> dict:
        """Return the login credentials.

        Returns:
            dict:
                A dictionary with (admin) login credentials for M365.

        """

        return self.config()["tokenData"]

    # end method definition

    def credentials_user(self, username: str, password: str, scope: str = "Files.ReadWrite") -> dict:
        """Get user credentials.

        In some cases MS Graph APIs cannot be called via
        application permissions (client_id, client_secret)
        but requires a token of a user authenticated
        with username + password. This is e.g. the case
        to upload a MS teams app to the catalog.

        See https://learn.microsoft.com/en-us/graph/api/teamsapp-publish

        Args:
            username (str):
                The M365 username.
            password (str):
                The password of the M365 user.
            scope (str, optional):
                The scope of the delegated permission.
                It is important to provide a scope for the intended operation
                like "Files.ReadWrite". Defaults to "Files.ReadWrite".

        Returns:
            dict:
                A dictionary with the (user) credentials for M365.

        """

        # Use OAuth2 / ROPC (Resource Owner Password Credentials):
        credentials = {
            "client_id": self.config()["clientId"],
            "client_secret": self.config()["clientSecret"],
            "grant_type": "password",
            "username": username,
            "password": password,
            "scope": scope,
        }

        return credentials

    # end method definition

    def request_header(self, content_type: str = "application/json") -> dict:
        """Return the request header used for Application calls.

        Consists of Bearer access token and Content Type.

        Args:
            content_type (str, optional):
                The content type for the request. Default is "application/json".

        Returns:
            dict:
                The request header values.

        """

        if not self._access_token:
            self.logger.warning("No M365 session is authenticated! Authenticating now...")
            self._access_token = self.authenticate()

        request_header = {
            "User-Agent": USER_AGENT,
            "Authorization": "Bearer {}".format(self._access_token),
            "Content-Type": content_type,
        }

        return request_header

    # end method definition

    def request_header_user(self, content_type: str = "application/json") -> dict:
        """Return the request header used for user specific calls.

        Consists of Bearer access token and Content Type.

        Args:
            content_type (str, optional):
                The content type for the request. Defaults to "application/json".

        Returns:
            dict:
                The request header values.

        """

        request_header = {
            "User-Agent": USER_AGENT,
            "Content-Type": content_type,
        }

        if not self._user_access_token:
            self.logger.error("No M365 user is authenticated! Cannot include Bearer token in request header!")
        else:
            request_header["Authorization"] = "Bearer {}".format(self._user_access_token)

        return request_header

    # end method definition

    def _log_response_error(
        self,
        response: requests.Response,
        failure_message: str,
        warning_message: str = "",
        show_error: bool = True,
        show_warning: bool = False,
    ) -> None:
        """Log HTTP error response with proper content-type handling.

        Args:
            response: The response object from requests
            failure_message: Primary error message
            warning_message: Alternative warning message
            show_error: Whether to log as error
            show_warning: Whether to log as warning

        """
        content_type = response.headers.get("content-type", None)
        response_text = "HTML content (only printed in debug log)" if content_type == "text/html" else response.text

        if show_error:
            self.logger.error(
                "%s; status -> %s/%s; error -> %s",
                failure_message,
                response.status_code,
                HTTPStatus(response.status_code).phrase,
                response_text,
            )
        elif show_warning:
            self.logger.warning(
                "%s; status -> %s/%s; warning -> %s",
                warning_message or failure_message,
                response.status_code,
                HTTPStatus(response.status_code).phrase,
                response_text,
            )

        if content_type == "text/html":
            self.logger.debug(
                "%s; status -> %s/%s; html -> %s",
                failure_message,
                response.status_code,
                HTTPStatus(response.status_code).phrase,
                response.text,
            )

    # end method definition

    def do_request(
        self,
        url: str,
        method: str = "GET",
        headers: dict | None = None,
        data: dict | None = None,
        json_data: dict | None = None,
        files: dict | None = None,
        params: dict | None = None,
        timeout: float | None = REQUEST_TIMEOUT,
        show_error: bool = True,
        show_warning: bool = False,
        warning_message: str = "",
        failure_message: str = "",
        success_message: str = "",
        max_retries: int = REQUEST_MAX_RETRIES,
        retry_forever: bool = False,
        parse_request_response: bool = True,
        stream: bool = False,
    ) -> dict | None:
        """Call an M365 Graph API in a safe way.

        Args:
            url (str):
                URL to send the request to.
            method (str, optional):
                HTTP method (GET, POST, etc.). Defaults to "GET".
            headers (dict | None, optional):
                Request Headers. Defaults to None.
            data (dict | None, optional):
                Request payload. Defaults to None.
            json_data (dict | None, optional):
                Request payload for the JSON parameter. Defaults to None.
            files (dict | None, optional):
                Dictionary of {"name": file-tuple} for multipart encoding upload.
                file-tuple can be a 2-tuple ("filename", fileobj) or a 3-tuple ("filename", fileobj, "content_type")
            params (dict | None, optional):
                Add key-value pairs to the query string of the URL.
                When you use the params parameter, requests automatically appends
                the key-value pairs to the URL as part of the query string
            timeout (float | None, optional):
                Timeout for the request in seconds. Defaults to REQUEST_TIMEOUT.
            show_error (bool, optional):
                Whether or not an error should be logged in case of a failed REST call.
                If False, then a warning is logged only if show_warning is True. Defaults to True.
            show_warning (bool, optional):
                Whether or not a warning should be logged in case of a
                failed REST call (only used if show_error is False).
                Defaults to False.
            warning_message (str, optional):
                Specific warning message. Defaults to "". If not given the error_message will be used.
            failure_message (str, optional):
                Specific error message. Defaults to "".
            success_message (str, optional):
                Specific success message. Defaults to "".
            max_retries (int, optional):
                How many retries on Connection errors? Default is REQUEST_MAX_RETRIES.
            retry_forever (bool, optional):
                Eventually wait forever - without timeout. Defaults to False.
            parse_request_response (bool, optional):
                Defines whether the response.text should be interpreted as json and loaded into a dictionary.
                True is the default.
            stream (bool, optional):
                This parameter is used to control whether the response content should be immediately
                downloaded or streamed incrementally.

        Returns:
            dict | None:
                Response of M365 Graph REST API or None in case of an error.

        """

        if headers is None:
            self.logger.error(
                "Missing request header. Cannot send request to Microsoft M365 Graph API!",
            )
            return None

        # In case of an expired session we reauthenticate and
        # try 1 more time. Session expiration should not happen
        # twice in a row:
        retries = 0

        while True:
            try:
                response = self._request_session.request(
                    method=method,
                    url=url,
                    data=data,
                    json=json_data,
                    files=files,
                    params=params,
                    headers=headers,
                    timeout=timeout,
                    stream=stream,
                )

                if response.ok:
                    if success_message:
                        self.logger.info(success_message)
                    if parse_request_response:
                        return self.parse_request_response(response)
                    else:
                        return response
                # Client errors that should fail fast (4xx except 401, 429)
                elif response.status_code in [400, 403, 404]:
                    self._log_response_error(
                        response,
                        failure_message + " (not retrying; client error)",
                        show_error=show_error,
                    )
                    return None
                # Check if Session has expired - then re-authenticate and try once more
                # Never re-authenticate when this request IS the authentication call:
                # a 401 from the token endpoint means the credentials themselves are bad,
                # and calling authenticate() again would recurse until the recursion limit
                # (each nested call starts with a fresh retries = 0):
                elif response.status_code == 401 and retries == 0 and url != self.config()["authenticationUrl"]:
                    self.logger.debug("Session has expired - try to re-authenticate...")
                    new_token = self.authenticate(revalidate=True)
                    if not new_token:
                        self.logger.error("Re-authentication failed; aborting request.")
                        return None
                    # Only the token changes - keep the other headers (e.g. ConsistencyLevel, Content-Type):
                    headers = {**headers, "Authorization": self.request_header()["Authorization"]}
                    retries += 1
                # Throttling and server errors: honor Retry-After if present
                elif response.status_code in [429, 503] and retries < REQUEST_MAX_RETRIES:
                    retry_after = response.headers.get("Retry-After")
                    try:
                        wait_time = int(retry_after) if retry_after is not None else min(2**retries * 60, 3600)
                    except (ValueError, TypeError):
                        wait_time = min(2**retries * 60, 3600)
                    self.logger.warning(
                        "M365 Graph API transient error (status %s); retrying in %s seconds...",
                        response.status_code,
                        wait_time,
                    )
                    time.sleep(wait_time)
                    retries += 1
                # Other server errors (502, 504) - retry with exponential backoff
                elif response.status_code in [502, 504] and retries < REQUEST_MAX_RETRIES:
                    wait_time = min(2**retries * 60, 3600)
                    self.logger.warning(
                        "M365 Graph API server error (status %s); retrying in %s seconds...",
                        response.status_code,
                        wait_time,
                    )
                    time.sleep(wait_time)
                    retries += 1
                else:
                    # Handle all other error responses
                    self._log_response_error(
                        response,
                        failure_message,
                        warning_message=warning_message,
                        show_error=show_error,
                        show_warning=show_warning,
                    )
                    return None
            except requests.exceptions.Timeout:
                if retries <= max_retries:
                    self.logger.warning(
                        "Request timed out. Retrying in %s seconds...",
                        str(REQUEST_RETRY_DELAY),
                    )
                    retries += 1
                    time.sleep(REQUEST_RETRY_DELAY)  # Add a delay before retrying
                else:
                    self.logger.error(
                        "%s; timeout error!",
                        failure_message,
                    )
                    if retry_forever:
                        # If it fails after REQUEST_MAX_RETRIES retries we let it wait forever
                        self.logger.warning("Turn timeouts off and wait forever...")
                        timeout = None
                    else:
                        return None
            except requests.exceptions.ConnectionError:
                if retries <= max_retries:
                    self.logger.warning(
                        "Connection error. Retrying in %s seconds...",
                        str(REQUEST_RETRY_DELAY),
                    )
                    retries += 1
                    time.sleep(REQUEST_RETRY_DELAY)  # Add a delay before retrying
                else:
                    self.logger.error(
                        "%s; connection error!",
                        failure_message,
                    )
                    if retry_forever:
                        # If it fails after REQUEST_MAX_RETRIES retries we let it wait forever
                        self.logger.warning("Turn timeouts off and wait forever...")
                        timeout = None
                        time.sleep(REQUEST_RETRY_DELAY)  # Add a delay before retrying
                    else:
                        return None
            # end try
            self.logger.debug(
                "Retrying REST API %s call -> %s... (retry = %s)",
                method,
                url,
                str(retries),
            )
        # end while True

    # end method definition

    def parse_request_response(
        self,
        response_object: requests.Response,
        additional_error_message: str = "",
        show_error: bool = True,
    ) -> dict | None:
        """Convert the request response (JSon) to a Python dict in a safe way.

        It first tries to load the response.text via json.loads() that produces a
        dict output. Only if response.text is not set or is empty it just converts the
        response_object to a dict using the vars() built-in method.

        Args:
            response_object (requests.Response):
                This is the response object delivered by the request call.
            additional_error_message (str, optional):
                Use a more specific error message in case of an error.
            show_error (bool, optional):
                True: write an error to the log file
                False: write a warning to the log file
                Defaults to True.

        Returns:
            dict | None:
                API response information or None in case of an error.

        """

        if not response_object:
            return None

        try:
            dict_object = json.loads(response_object.text) if response_object.text else vars(response_object)
        except json.JSONDecodeError as exception:
            if additional_error_message:
                message = "Cannot decode response as JSon. {}; error -> {}".format(
                    additional_error_message,
                    exception,
                )
            else:
                message = "Cannot decode response as JSon; error -> {}".format(
                    exception,
                )
            if show_error:
                self.logger.error(message)
            else:
                self.logger.warning(message)
            return None
        else:
            return dict_object

    # end method definition

    def _iter_collection[T: BaseModel](
        self,
        url: str,
        model: type[T],
        query: M365QueryModel,
        label: str,
        headers: dict | None = None,
        show_error: bool = True,
    ) -> M365ODataIterator[T]:
        """Return an iterator that reads the entities of a Graph collection page by page.

        The foundation of the list and iterator methods (get_users() / iter_users(), ...). The query model
        builds the OData query options ($filter, $select, $orderby, $expand, $search); the pages are read by
        following the @odata.nextLink of each response (server-driven paging). $top (the page size) is only
        sent to endpoints that support it - the limit is always applied while reading. Advanced queries on
        directory objects get the header "ConsistencyLevel: eventual" (and $count=true from the query model).

        Args:
            url (str):
                The URL of the collection, e.g. self.config()["usersUrl"]. It may already have query options.
            model (type[T]):
                The response model the entities are validated into.
            query (M365QueryModel):
                The criteria, properties, sort order, limit and page size.
            label (str):
                The (plural) name of the entities for log messages, e.g. "users".
            headers (dict | None, optional):
                The request header. Defaults to None (the header of the application, see request_header()).
            show_error (bool, optional):
                Log a failed request as an error (True) or not at all (False). Defaults to True.

        Returns:
            M365ODataIterator[T]:
                The iterator over the entities (see M365ODataIterator.failed for errors).

        """

        params = query.to_odata()
        limit = query.limit
        if query.SUPPORTS_TOP:
            params["$top"] = str(min(query.page_size, limit) if limit else query.page_size)
        request_header = headers or self.request_header()
        if query.is_advanced():
            request_header = {**request_header, "ConsistencyLevel": "eventual"}
        first_url = url
        if params:
            first_url += ("&" if "?" in url else "?") + odata_query_string(params)

        self.logger.debug("Get M365 %s (limit -> %s); calling -> %s", label, str(limit), first_url)

        def read_entities() -> Iterator[T]:
            count = 0
            next_url = first_url
            while next_url:
                response = self.do_request(
                    url=next_url,
                    method="GET",
                    headers=request_header,
                    timeout=REQUEST_TIMEOUT,
                    failure_message="Failed to get M365 {}".format(label),
                    show_error=show_error,
                )
                if response is None:
                    raise M365ODataReadError
                for entity in response.get("value") or []:
                    if limit is not None and count >= limit:
                        return
                    try:
                        yield model.model_validate(entity)
                    except ValidationError as validation_error:
                        self.logger.error("Cannot interpret M365 %s; error -> %s", label, str(validation_error))
                        raise M365ODataReadError from validation_error
                    count += 1
                if limit is not None and count >= limit:
                    return
                next_url = response.get("@odata.nextLink")

        return M365ODataIterator(read_entities())

    # end method definition

    def _get_entity[T: BaseModel](
        self,
        url: str,
        model: type[T],
        label: str,
        headers: dict | None = None,
        show_error: bool = True,
        method: str = "GET",
        json_data: dict | None = None,
    ) -> T | None:
        """Send a request that returns one entity and validate it into a response model.

        Used by the single getters (get_user(), get_team(), ...) and by the create methods that return the new
        entity (add_user(), add_group(), ...).

        Args:
            url (str):
                The URL of the entity (or of the collection to create the entity in).
            model (type[T]):
                The response model.
            label (str):
                The entity for log messages, e.g. "user -> 'jdoe@example.com'".
            headers (dict | None, optional):
                The request header. Defaults to None (the header of the application, see request_header()).
            show_error (bool, optional):
                Log a failed request as an error (True) or not at all (False). Defaults to True.
            method (str, optional):
                The HTTP method. Defaults to "GET".
            json_data (dict | None, optional):
                The request body (create requests). Defaults to None.

        Returns:
            T | None:
                The entity, or None if the request fails (e.g. because the entity doesn't exist) or the
                response can't be interpreted.

        """

        self.logger.debug("%s M365 %s; calling -> %s", "Get" if method == "GET" else "Create", label, url)

        response = self.do_request(
            url=url,
            method=method,
            headers=headers or self.request_header(),
            json_data=json_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to {} M365 {}".format("get" if method == "GET" else "create", label),
            show_error=show_error,
        )
        if response is None:
            return None

        try:
            return model.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret M365 %s; error -> %s", label, str(validation_error))
            return None

    # end method definition

    def authenticate(self, revalidate: bool = False) -> str | None:
        """Authenticate at M365 Graph API with client ID and client secret.

        Args:
            revalidate (bool, optional):
                Determines if a re-authentication is enforced.
                (e.g. if session has timed out with 401 error)

        Returns:
            str | None:
                The access token. Also stores access token in self._access_token.
                None in case of an error.

        """

        # Already authenticated and session still valid?
        if self._access_token and not revalidate:
            self.logger.debug(
                "Session still valid - return existing access token -> %s",
                str(self._access_token),
            )
            return self._access_token

        request_url = self.config()["authenticationUrl"]

        self.logger.debug("Requesting M365 Access Token from -> %s", request_url)

        # Route through do_request() so transient failures (timeouts, connection
        # errors, 502/504) are retried with backoff. do_request() recognizes the
        # authentication URL and will not try to re-authenticate on a 401 here.
        # Credential rejections (400/401/403) fail fast and are never retried:
        authenticate_dict = self.do_request(
            url=request_url,
            method="POST",
            headers=REQUEST_LOGIN_HEADER,
            data=self.credentials(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to request an M365 Access Token",
        )
        if not authenticate_dict or "access_token" not in authenticate_dict:
            return None

        access_token = authenticate_dict["access_token"]
        self.logger.debug("Access Token -> %s", access_token)

        # Store authentication access_token:
        self._access_token = access_token

        return self._access_token

    # end method definition

    def authenticate_user(self, username: str, password: str, scope: str | None = None) -> str | None:
        """Authenticate at M365 Graph API with username and password.

        Args:
            username (str):
                The name (email) of the M365 user.
            password (str):
                The password of the M365 user.
            scope (str | None, optional):
                The scope of the delegated permission. E.g. "Files.ReadWrite".
                Multiple delegated permissions should be separated by spaces. Defaults to None.

        Returns:
            str | None:
                The access token for the user. Also stores access token in self._user_access_token.
                None in case of an error.

        """

        request_url = self.config()["authenticationUrl"]

        if not username:
            self.logger.error("Missing user name - cannot authenticate at M365!")
            return None
        if not password:
            self.logger.error(
                "Missing password for user -> '%s' - cannot authenticate at M365!",
                username,
            )
            return None

        self.logger.debug(
            "Requesting M365 Access Token for user -> %s from -> %s%s",
            username,
            request_url,
            " with scope -> '{}'".format(scope) if scope else "",
        )

        # Route through do_request() so transient failures (timeouts, connection
        # errors, 502/504) are retried with backoff instead of failing the caller on
        # the first hiccup. do_request() recognizes the authentication URL and will not
        # try to re-authenticate on a 401 here. Credential rejections (400/401/403)
        # fail fast and are never retried, so we do not burn attempts against
        # Entra ID smart lockout on a wrong password:
        authenticate_dict = self.do_request(
            url=request_url,
            method="POST",
            headers=REQUEST_LOGIN_HEADER,
            data=self.credentials_user(username=username, password=password, scope=scope),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to request an M365 Access Token for user -> '{}'".format(username),
        )
        if not authenticate_dict or "access_token" not in authenticate_dict:
            return None

        access_token = authenticate_dict["access_token"]
        self.logger.debug("User Access Token -> %s", access_token)

        # Store authentication access_token:
        self._user_access_token = access_token

        return self._user_access_token

    # end method definition

    def iter_users(self, query: M365UserQueryModel | None = None) -> M365ODataIterator[M365UserResponseModel]:
        """Iterate over the users of the tenant that match a query - read page by page.

        Example:
            >>> users = m365.iter_users(query=M365UserQueryModel(department="Sales", account_enabled=True))
            >>> for user in users:
            ...     print(user.display_name, user.mail)

        Args:
            query (M365UserQueryModel | None, optional):
                The criteria (all must match), properties, sort order and limit. Defaults to None (all users).

        Returns:
            M365ODataIterator[M365UserResponseModel]:
                The users (see M365ODataIterator.failed for errors).

        """

        return self._iter_collection(
            url=self.config()["usersUrl"],
            model=M365UserResponseModel,
            query=query or M365UserQueryModel(),
            label="users",
        )

    # end method definition

    def get_users(self, query: M365UserQueryModel | None = None) -> list[M365UserResponseModel] | None:
        """Get the users of the tenant that match a query.

        Args:
            query (M365UserQueryModel | None, optional):
                The criteria (all must match), properties, sort order and limit. Defaults to None (all users).

        Returns:
            list[M365UserResponseModel] | None:
                The users, or None if the request fails.

        """

        users = self.iter_users(query=query)
        result = list(users)

        return None if users.failed else result

    # end method definition

    def get_user(
        self, user_email: str | None, user_id: str | None = None, show_error: bool = False
    ) -> M365UserResponseModel | None:
        """Get a M365 user by its email (user principal name) or ID.

        Args:
            user_email (str | None):
                The email (user principal name) of the user. An alias ("jdoe+demo@example.com") is removed.
            user_id (str | None, optional):
                The ID of the user (alternatively to user_email). Defaults to None.
            show_error (bool, optional):
                Whether an error should be logged if the user is not found. Defaults to False.

        Returns:
            M365UserResponseModel | None:
                The user, or None if it couldn't be retrieved (e.g. because it doesn't exist or because of a
                permission problem).

        """

        # Some sanity checks:
        if user_email and ("@" not in user_email or "." not in user_email):
            self.logger.error(
                "User email -> %s is not a valid email address!",
                user_email,
            )
            return None

        # if there's an alias in the E-Mail Address we remove it as
        # MS Graph seems to not support an alias to lookup a user object.
        if user_email and "+" in user_email:
            self.logger.info(
                "Removing Alias from email address -> %s to determine M365 principal name...",
                user_email,
            )
            user_email = user_email[: user_email.find("+")] + user_email[user_email.find("@") :]
            self.logger.info(
                "M365 user principal name -> '%s'.",
                user_email,
            )

        user = str(user_email or user_id)

        return self._get_entity(
            url=self.config()["usersUrl"] + "/" + quote(user, safe="@"),
            model=M365UserResponseModel,
            label="user -> '{}'".format(user),
            show_error=show_error,
        )

    # end method definition

    def add_user(self, user: M365UserModel | dict) -> M365UserResponseModel | None:
        """Add a M365 user.

        Args:
            user (M365UserModel | dict):
                The data of the user - email (also the unique identifier), password, first_name, last_name,
                location (ISO country code, default "US"), department, company_name (default "Innovate"), ...

        Returns:
            M365UserResponseModel | None:
                The new user, or None if the data is invalid or the user couldn't be created (e.g. because it
                exists already or because of a permission problem).

        """

        try:
            user = M365UserModel.model_validate(user)
        except ValidationError as validation_error:
            self.logger.error("Invalid data of M365 user; error -> %s", str(validation_error))
            return None

        return self._get_entity(
            url=self.config()["usersUrl"],
            model=M365UserResponseModel,
            label="user -> '{}'".format(user.email),
            method="POST",
            json_data=user.to_graph(),
        )

    # end method definition

    def update_user(self, user_id: str, changes: dict) -> bool:
        """Update individual properties of an M365 user.

        The changes are validated with the field definitions of M365UserModel (types, patterns). Documentation on
        user properties is here: https://learn.microsoft.com/en-us/graph/api/user-update

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            changes (dict):
                The properties to change - snake case attribute names of M365UserModel or Graph names, e.g.
                {"department": "Sales", "jobTitle": "Manager"} or {"password": "...", "force_change_password": False}
                (both become the passwordProfile). Properties that are not modelled use their Graph name, e.g.
                {"mobilePhone": "+49 123"}.

        Returns:
            bool:
                True if the user has been updated (or there is nothing to change), False if the changes are invalid
                or the request fails.

        """

        try:
            body = M365UserModel.to_graph_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for M365 user -> '%s'; error -> %s", user_id, value_error)
            return False
        if not body:
            self.logger.warning("No changes given for M365 user -> '%s' - nothing to update.", user_id)
            return True

        request_url = self.config()["usersUrl"] + "/" + quote(user_id, safe="@")

        # The changes can contain a password - only the property names are logged:
        self.logger.debug(
            "Updating M365 user with ID -> %s (properties -> %s); calling -> %s",
            user_id,
            ", ".join(body),
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="PATCH",
            headers=self.request_header(),
            json_data=body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update M365 user -> '{}' (properties -> {})".format(user_id, ", ".join(body)),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def get_user_licenses(self, user_id: str) -> list[M365LicenseDetailResponseModel] | None:
        """Get the licenses (SKUs) assigned to a user.

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).

        Returns:
            list[M365LicenseDetailResponseModel] | None:
                The licenses (with sku_id, sku_part_number and service_plans), or None if the request fails.

        """

        licenses = self._iter_collection(
            url=self.config()["usersUrl"] + "/" + quote(user_id, safe="@") + "/licenseDetails",
            model=M365LicenseDetailResponseModel,
            query=M365QueryModel(),
            label="licenses of user -> '{}'".format(user_id),
        )
        result = list(licenses)

        return None if licenses.failed else result

    # end method definition

    def assign_license_to_user(self, user_id: str, sku_id: str) -> M365UserResponseModel | None:
        """Add an M365 license to a user (e.g. to use Office 365).

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            sku_id (str):
                The ID (GUID) of the SKU, e.g. c7df2760-2c81-4ef7-b578-5b5392b571df for E5 and
                6fd2c87f-b296-42f0-b197-1e91e994b900 for E3.

        Returns:
            M365UserResponseModel | None:
                The user, or None if the license couldn't be assigned.

        """

        license_post_body = {
            "addLicenses": [
                {
                    "disabledPlans": [],
                    "skuId": sku_id,
                },
            ],
            "removeLicenses": [],
        }

        return self._get_entity(
            url=self.config()["usersUrl"] + "/" + quote(user_id, safe="@") + "/assignLicense",
            model=M365UserResponseModel,
            label="license -> {} of user -> {}".format(sku_id, user_id),
            method="POST",
            json_data=license_post_body,
        )

    # end method definition

    def get_user_photo(self, user_id: str, show_error: bool = True) -> bytes | None:
        """Get the photo of a M365 user.

        Args:
            user_id (str):
                The M365 GUID of the user (can also be the M365 email of the user).
            show_error (bool, optional):
                Whether or not an error should be logged if the user
                does not have a photo in M365. Defaults to True.

        Returns:
            bytes | None:
                Image of the user photo or None if the user photo couldn't be retrieved.

        """

        request_url = self.config()["usersUrl"] + "/" + user_id + "/photo/$value"
        # Set image as content type:
        request_header = self.request_header("image/*")

        self.logger.debug(
            "Get photo of user -> %s; calling -> %s",
            user_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get photo of M365 user -> {}".format(user_id),
            warning_message="M365 User -> {} does not yet have a photo.".format(
                user_id,
            ),
            show_error=show_error,
            parse_request_response=False,  # the response is NOT JSON!
        )

        if response and response.ok and response.content:
            return response.content  # this is the actual image - not json!

        return None

    # end method definition

    def download_user_photo(self, user_id: str, photo_path: str) -> str | None:
        """Download the M365 user photo and save it to the local file system.

        Args:
            user_id (str):
                The M365 GUID of the user (can also be the M365 email of the user).
            photo_path (str):
                The directory where the photo should be saved.

        Returns:
            str | None:
                The name of the photo file in the file system (with full path) or None if
                the call of the REST API fails.

        """

        request_url = self.config()["usersUrl"] + "/" + user_id + "/photo/$value"
        request_header = self.request_header("application/json")

        self.logger.debug(
            "Downloading photo for M365 user with ID -> %s; calling -> %s",
            user_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to download photo for M365 user with ID -> {}".format(
                user_id,
            ),
            stream=True,
            parse_request_response=False,
        )

        if response and response.ok:
            content_type = response.headers.get("Content-Type", "image/png")
            if content_type == "image/jpeg":
                file_extension = "jpg"
            elif content_type == "image/png":
                file_extension = "png"
            else:
                file_extension = "img"  # Default extension if type is unknown
            file_path = os.path.join(
                photo_path,
                "{}.{}".format(user_id, file_extension),
            )

            try:
                with open(file_path, "wb") as file:
                    file.writelines(response.iter_content(chunk_size=8192))
            except OSError:
                self.logger.error(
                    "Error saving photo for user with ID -> %s!",
                    user_id,
                )
            else:
                self.logger.info(
                    "Photo for M365 user with ID -> %s saved to -> '%s'.",
                    user_id,
                    file_path,
                )
                return file_path

        return None

    # end method definition

    def update_user_photo(self, user_id: str, photo_path: str) -> bool:
        """Update the M365 user photo.

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            photo_path (str):
                The file system path with the location of the photo file.

        Returns:
            bool:
                True if the photo has been updated, False otherwise.

        """

        request_url = self.config()["usersUrl"] + "/" + user_id + "/photo/$value"
        # Set image as content type:
        request_header = self.request_header("image/*")

        # Check if the photo file exists
        if not os.path.isfile(photo_path):
            self.logger.error("Photo file -> %s not found!", photo_path)
            return False

        try:
            # Read the photo file as binary data
            with open(photo_path, "rb") as image_file:
                photo_data = image_file.read()
        except OSError:
            # Handle any errors that occurred while reading the photo file
            self.logger.error(
                "Error reading photo file -> %s!",
                photo_path,
            )
            return False

        self.logger.debug(
            "Update M365 user with ID -> %s with photo -> %s; calling -> %s",
            user_id,
            photo_path,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="PUT",
            headers=request_header,
            data=photo_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update M365 user with ID -> {} with photo -> '{}'".format(
                user_id,
                photo_path,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def get_user_drive(self, user_id: str, me: bool = False, show_error: bool = True) -> M365DriveResponseModel | None:
        """Get the mysite (OneDrive) of the user.

        It may be required to do this before certain other operations are possible. These operations may require
        that the mydrive is initialized for that user. If you get errors like "User's mysite not found." this may
        be the case.

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            me (bool, optional):
                Should be True if the user itself is accessing the drive. Defaults to False.
            show_error (bool, optional):
                Log a failed request as an error. Set this to False while polling for a mySite that is still
                being provisioned - a 404 is expected there and should not be reported as an error.
                Defaults to True.

        Returns:
            M365DriveResponseModel | None:
                The drive of the user, or None if the request fails.

        """

        request_url = self.config()["meUrl"] if me else self.config()["usersUrl"] + "/" + user_id

        return self._get_entity(
            url=request_url + "/drive",
            model=M365DriveResponseModel,
            label="mySite (drive) of user -> {}".format(user_id),
            headers=self.request_header_user() if me else self.request_header(),
            show_error=show_error,
        )

    # end method definition

    def iter_groups(self, query: M365GroupQueryModel | None = None) -> M365ODataIterator[M365GroupResponseModel]:
        """Iterate over the groups of the tenant that match a query - read page by page.

        Example:
            >>> groups = m365.iter_groups(query=M365GroupQueryModel(unified=True, display_name_starts_with="Sales"))
            >>> for group in groups:
            ...     print(group.display_name, group.id)

        Args:
            query (M365GroupQueryModel | None, optional):
                The criteria (all must match), properties, sort order and limit. Defaults to None (all groups).

        Returns:
            M365ODataIterator[M365GroupResponseModel]:
                The groups (see M365ODataIterator.failed for errors).

        """

        return self._iter_collection(
            url=self.config()["groupsUrl"],
            model=M365GroupResponseModel,
            query=query or M365GroupQueryModel(),
            label="groups",
        )

    # end method definition

    def get_groups(self, query: M365GroupQueryModel | None = None) -> list[M365GroupResponseModel] | None:
        """Get the groups of the tenant that match a query.

        Args:
            query (M365GroupQueryModel | None, optional):
                The criteria (all must match), properties, sort order and limit. Defaults to None (all groups).

        Returns:
            list[M365GroupResponseModel] | None:
                The groups, or None if the request fails.

        """

        groups = self.iter_groups(query=query)
        result = list(groups)

        return None if groups.failed else result

    # end method definition

    def get_group(self, group_name: str, show_error: bool = False) -> M365GroupResponseModel | None:
        """Get a M365 group by its name.

        Graph compares names case-insensitively - if there are several groups, the one with exactly this name
        is returned (otherwise the first one).

        Args:
            group_name (str):
                The name (display name) of the group.
            show_error (bool, optional):
                Whether an error should be logged if the request fails. Defaults to False.

        Returns:
            M365GroupResponseModel | None:
                The group, or None if there is no group with this name or the request fails.

        """

        groups = self._iter_collection(
            url=self.config()["groupsUrl"],
            model=M365GroupResponseModel,
            query=M365GroupQueryModel(display_name=group_name),
            label="group -> '{}'".format(group_name),
            show_error=show_error,
        )
        result = list(groups)
        if not result:
            self.logger.debug("M365 group -> '%s' not found.", group_name)
            return None

        return next((group for group in result if group.display_name == group_name), result[0])

    # end method definition

    def add_group(self, group: M365GroupModel | dict) -> M365GroupResponseModel | None:
        """Add a M365 (unified) group.

        Args:
            group (M365GroupModel | dict):
                The data of the group - name, description, security_enabled (default False), mail_enabled
                (default True), visibility (default "Public"), mail_nickname (default: the name without spaces),
                owners / members (IDs) and resource_behavior_options.

        Returns:
            M365GroupResponseModel | None:
                The new group, or None if the data is invalid or the group couldn't be created.

        Example:
            >>> group = m365.add_group(group={"name": "Sales", "resource_behavior_options": ["WelcomeEmailDisabled"]})

        """

        try:
            group = M365GroupModel.model_validate(group)
        except ValidationError as validation_error:
            self.logger.error("Invalid data of M365 group; error -> %s", str(validation_error))
            return None

        return self._get_entity(
            url=self.config()["groupsUrl"],
            model=M365GroupResponseModel,
            label="group -> '{}'".format(group.name),
            method="POST",
            json_data=group.to_graph(directory_objects_url=self.config()["directoryObjects"]),
        )

    # end method definition

    def update_group(self, group_id: str, changes: dict) -> bool:
        """Update individual properties of an M365 group.

        The changes are validated with the field definitions of M365GroupModel. Owners and members are changed
        with add_group_owner() / add_group_member(). Documentation on group properties is here:
        https://learn.microsoft.com/en-us/graph/api/group-update

        Args:
            group_id (str):
                The ID of the group.
            changes (dict):
                The properties to change - snake case attribute names of M365GroupModel or Graph names, e.g.
                {"description": "Sales team", "visibility": "Private"} or {"displayName": "Sales EMEA"}.

        Returns:
            bool:
                True if the group has been updated (or there is nothing to change), False if the changes are
                invalid or the request fails.

        """

        try:
            body = M365GroupModel.to_graph_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for M365 group -> '%s'; error -> %s", group_id, value_error)
            return False
        if not body:
            self.logger.warning("No changes given for M365 group -> '%s' - nothing to update.", group_id)
            return True

        request_url = self.config()["groupsUrl"] + "/" + group_id

        self.logger.debug("Updating M365 group with ID -> %s with -> %s; calling -> %s", group_id, body, request_url)

        response = self.do_request(
            url=request_url,
            method="PATCH",
            headers=self.request_header(),
            json_data=body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update M365 group -> '{}' with -> {}".format(group_id, body),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def get_group_members(
        self, group_name: str, query: M365GroupMemberQueryModel | None = None
    ) -> list[M365DirectoryObjectResponseModel] | None:
        """Get the members (users and groups) of a group.

        Args:
            group_name (str):
                The name of the group.
            query (M365GroupMemberQueryModel | None, optional):
                Criteria for the members (e.g. member_type="user"), properties, sort order and limit.
                Defaults to None (all members with ID, name, email and user principal name).

        Returns:
            list[M365DirectoryObjectResponseModel] | None:
                The members (object_type tells users and groups apart), or None if the group doesn't exist or
                the request fails.

        """

        group = self.get_group(group_name=group_name)
        if not group:
            self.logger.error(
                "M365 Group -> '%s' does not exist! Cannot retrieve group members.",
                group_name,
            )
            return None

        query = query or M365GroupMemberQueryModel()
        url = self.config()["groupsUrl"] + "/" + str(group.id) + "/members"
        if query.member_type:
            url += "/microsoft.graph." + query.member_type

        members = self._iter_collection(
            url=url,
            model=M365DirectoryObjectResponseModel,
            query=query,
            label="members of group -> '{}' ({})".format(group_name, group.id),
        )
        result = list(members)

        return None if members.failed else result

    # end method definition

    def add_group_member(self, group_id: str, member_id: str) -> bool:
        """Add a member (user or group) to a (parent) group.

        Args:
            group_id (str):
                The ID of the group.
            member_id (str):
                The ID of the user or group to add.

        Returns:
            bool:
                True if the member has been added, False otherwise.

        """

        request_url = self.config()["groupsUrl"] + "/" + group_id + "/members/$ref"

        group_member_post_body = {
            "@odata.id": self.config()["directoryObjects"] + "/" + member_id,
        }

        self.logger.debug(
            "Adding member -> %s to group -> %s; calling -> %s",
            member_id,
            group_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            json_data=group_member_post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add member -> {} to M365 group -> {}".format(
                member_id,
                group_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def is_member(self, group_id: str, member_id: str, show_error: bool = True) -> bool:
        """Check whether a M365 user is already in a M365 group.

        Args:
            group_id (str):
                The M365 GUID of the group.
            member_id (str):
                The M365 GUID of the user (member).
            show_error (bool, optional):
                Whether or not an error should be logged if the user
                is not a member of the group. Defaults to True.

        Returns:
            bool:
                True if the user is in the group. False otherwise.

        """

        # don't encode this URL - this has not been working!!
        request_url = self.config()["groupsUrl"] + f"/{group_id}/members?$filter=id eq '{member_id}'"
        request_header = self.request_header()

        self.logger.debug(
            "Check if user -> %s is in group -> %s; calling -> %s",
            member_id,
            group_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to check if M365 user -> {} is in M365 group -> {}".format(
                member_id,
                group_id,
            ),
            show_error=show_error,
        )

        return bool(response and response.get("value"))

    # end method definition

    def get_group_owners(
        self, group_name: str, query: M365GroupMemberQueryModel | None = None
    ) -> list[M365DirectoryObjectResponseModel] | None:
        """Get the owners (users) of a group.

        Args:
            group_name (str):
                The name of the group.
            query (M365GroupMemberQueryModel | None, optional):
                Criteria for the owners, properties, sort order and limit. Defaults to None (all owners with ID,
                name, email and user principal name).

        Returns:
            list[M365DirectoryObjectResponseModel] | None:
                The owners, or None if the group doesn't exist or the request fails.

        """

        group = self.get_group(group_name=group_name)
        if not group:
            self.logger.error(
                "M365 Group -> '%s' does not exist! Cannot retrieve group owners.",
                group_name,
            )
            return None

        query = query or M365GroupMemberQueryModel()
        url = self.config()["groupsUrl"] + "/" + str(group.id) + "/owners"
        if query.member_type:
            url += "/microsoft.graph." + query.member_type

        owners = self._iter_collection(
            url=url,
            model=M365DirectoryObjectResponseModel,
            query=query,
            label="owners of group -> '{}' ({})".format(group_name, group.id),
        )
        result = list(owners)

        return None if owners.failed else result

    # end method definition

    def add_group_owner(self, group_id: str, owner_id: str) -> bool:
        """Add an owner (user) to a group.

        Args:
            group_id (str):
                The ID of the group.
            owner_id (str):
                The ID of the user to make owner.

        Returns:
            bool:
                True if the owner has been added, False otherwise.

        """

        request_url = self.config()["groupsUrl"] + "/" + group_id + "/owners/$ref"

        group_owner_post_body = {
            "@odata.id": self.config()["directoryObjects"] + "/" + owner_id,
        }

        self.logger.debug(
            "Adding owner -> %s to M365 group -> %s; calling -> %s",
            owner_id,
            group_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            json_data=group_owner_post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add owner -> {} to M365 group -> {}".format(
                owner_id,
                group_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def purge_deleted_items(self) -> None:
        """Purge all deleted users and groups.

        Purging users and groups requires administrative rights that typically
        are not provided in Contoso example org.
        """

        request_header = self.request_header()

        request_url = self.config()["directoryUrl"] + "/deletedItems/microsoft.graph.group"
        response = self.do_request(
            request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to retrieve deleted M365 groups",
        )
        deleted_groups = response or {}

        for group in deleted_groups.get("value", []):
            group_id = group["id"]
            self.purge_deleted_item(group_id)

        request_url = self.config()["directoryUrl"] + "/deletedItems/microsoft.graph.user"
        response = self.do_request(
            request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to retrieve deleted M365 users",
        )
        deleted_users = response or {}

        for user in deleted_users.get("value", []):
            user_id = user["id"]
            self.purge_deleted_item(user_id)

    # end method definition

    def purge_deleted_item(self, item_id: str) -> bool:
        """Purge a single deleted user or group.

        This requires elevated permissions that are typically not available via Graph API.

        Args:
            item_id (str):
                The ID of the deleted user or group.

        Returns:
            bool:
                True if the item has been purged, False otherwise.

        """

        request_url = self.config()["directoryUrl"] + "/deletedItems/" + item_id

        self.logger.debug(
            "Purging deleted item -> %s; calling -> %s",
            item_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="DELETE",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to purge deleted item -> {}".format(item_id),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def has_team(self, group_name: str) -> bool:
        """Check if a M365 Group has a M365 Team connected or not.

        Args:
            group_name (str):
                The name of the M365 group.

        Returns:
            bool:
                True if a Team is assigned, False otherwise (also if the group doesn't exist).

        """

        group = self.get_group(group_name=group_name)
        if not group:
            self.logger.error(
                "M365 Group -> '%s' not found! Cannot check if it has a M365 Team.",
                group_name,
            )
            return False

        request_url = self.config()["groupsUrl"] + "/" + str(group.id) + "/team"

        self.logger.debug(
            "Check if M365 Group -> %s (%s) has a M365 Team connected; calling -> %s",
            group_name,
            group.id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to check if M365 Group -> '{}' ({}) has a M365 Team connected".format(
                group_name,
                group.id,
            ),
            parse_request_response=False,
            show_error=False,
        )

        if response is not None and response.status_code == 200:  # Group has a Team assigned!
            self.logger.debug("Group -> '%s' (%s) has a M365 Team connected.", group_name, group.id)
            return True

        self.logger.debug("Group -> '%s' (%s) has no M365 Team connected.", group_name, group.id)

        return False

    # end method definition

    def get_team(self, name: str) -> M365TeamResponseModel | None:
        """Get a M365 Team by its name.

        The Teams API has issues with ampersands in team names (like "Engineering & Construction"), so the team
        ID is determined via its group (it is the same ID) and the team is read by its ID.

        Args:
            name (str):
                The name of the team (= the name of its group).

        Returns:
            M365TeamResponseModel | None:
                The team, or None if the group or the team doesn't exist or the request fails.

        """

        group = self.get_group(group_name=name)
        if not group:
            self.logger.error(
                "Failed to get the ID of the M365 Team -> '%s' via the M365 Group API!",
                name,
            )
            return None

        return self._get_entity(
            url=self.config()["teamsUrl"] + "/" + str(group.id),
            model=M365TeamResponseModel,
            label="Team -> '{}'".format(name),
        )

    # end method definition

    def add_team(
        self,
        name: str,
        template_name: str = "standard",
        member_settings: dict | None = None,
        guest_settings: dict | None = None,
        messaging_settings: dict | None = None,
        fun_settings: dict | None = None,
    ) -> bool:
        """Add M365 Team based on an existing M365 Group.

        Graph creates the team asynchronously (202 Accepted without a body) - use get_team() to read it later.

        Args:
            name (str):
                The name of the team. It is assumed that a group with the same name does already exist!
            template_name (str, optional):
                The name of the team template. "standard" is the default value.
            member_settings (dict | None, optional):
                Controls what regular members may do, e.g.::

                    {
                        "allowCreateUpdateChannels": True,
                        "allowDeleteChannels": False,
                        "allowAddRemoveApps": True,
                        "allowCreateUpdateRemoveTabs": True,
                        "allowCreateUpdateRemoveConnectors": True,
                    }

            guest_settings (dict | None, optional):
                Controls what guest users may do, e.g.::

                    {
                        "allowCreateUpdateChannels": False,
                        "allowDeleteChannels": False,
                    }

            messaging_settings (dict | None, optional):
                Controls messaging behaviour, e.g.::

                    {
                        "allowUserEditMessages": True,
                        "allowUserDeleteMessages": False,
                        "allowOwnerDeleteMessages": True,
                        "allowTeamMentions": True,
                        "allowChannelMentions": True,
                    }

            fun_settings (dict | None, optional):
                Controls fun features, e.g.::

                    {
                        "allowGiphy": True,
                        "giphyContentRating": "moderate",
                        "allowStickersAndMemes": True,
                        "allowCustomMemes": False,
                    }

        Returns:
            bool:
                True if the creation of the team has been accepted, False otherwise (e.g. because the group
                doesn't exist, has no owners or has a team already).

        """

        group = self.get_group(group_name=name)
        if not group:
            self.logger.error(
                "M365 Group -> '%s' not found! It is required for creating a corresponding M365 Team.",
                name,
            )
            return False

        owners = self.get_group_owners(group_name=name)
        if not owners:
            self.logger.warning(
                "M365 Group -> '%s' has no owners. This is required for creating a corresponding M365 Team.",
                name,
            )
            return False

        team_post_body: dict = {
            "template@odata.bind": "{}('{}')".format(
                self.config()["teamsTemplatesUrl"],
                template_name,
            ),
            "group@odata.bind": "{}('{}')".format(self.config()["groupsUrl"], group.id),
        }
        if member_settings:
            team_post_body["memberSettings"] = member_settings
        if guest_settings:
            team_post_body["guestSettings"] = guest_settings
        if messaging_settings:
            team_post_body["messagingSettings"] = messaging_settings
        if fun_settings:
            team_post_body["funSettings"] = fun_settings

        request_url = self.config()["teamsUrl"]

        self.logger.debug("Adding M365 Team -> '%s'; calling -> %s", name, request_url)
        self.logger.debug("M365 Team attributes -> %s", str(team_post_body))

        response = self.do_request(
            url=request_url,
            method="POST",
            json_data=team_post_body,
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add M365 Team -> '{}'".format(name),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def delete_team(self, team_id: str, show_error: bool = True) -> bool:
        """Delete a Microsoft 365 Team (and its group) with a specific ID.

        Args:
            team_id (str):
                The ID of the team (= the ID of its group).
            show_error (bool, optional):
                Whether or not an error should be logged if the deletion fails. Defaults to True.

        Returns:
            bool:
                True if the team has been deleted, False otherwise.

        """

        request_url = self.config()["groupsUrl"] + "/" + team_id

        self.logger.debug(
            "Delete Microsoft 365 Teams with ID -> %s; calling -> %s",
            team_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="DELETE",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            warning_message="M365 Team with ID -> {} is already deleted.".format(team_id),
            failure_message="Failed to delete M365 Team with ID -> {}".format(team_id),
            show_error=show_error,
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def delete_teams(self, name: str) -> bool:
        """Delete Microsoft 365 Teams (groups) with a specific name.

        Args:
            name (str):
                The name of the teams to delete.

        Returns:
            bool:
                True if teams have been deleted, False if there are none or they couldn't be read.

        """

        teams = self.get_groups(query=M365GroupQueryModel(display_name=name, select=["id", "displayName"]))
        if teams is None:
            self.logger.error("Failed to retrieve M365 Teams with name -> '%s'!", name)
            return False
        if not teams:
            self.logger.info("No M365 Team with name -> '%s' found.", name)
            return False

        counter = 0
        for team in teams:
            if not self.delete_team(team_id=str(team.id)):
                self.logger.error(
                    "Failed to delete M365 Team -> '%s' (%s)!",
                    name,
                    team.id,
                )
                continue
            counter += 1

        self.logger.info(
            "%s M365 Team%s with name -> '%s' %s been deleted.",
            str(counter),
            "s" if counter > 1 else "",
            name,
            "have" if counter > 1 else "has",
        )

        return True

    # end method definition

    def delete_all_teams(self, exception_list: list | None = None, pattern_list: list | None = None) -> bool:
        """Delete all teams (groups) based on patterns and exceptions.

        Args:
            exception_list (list | None, optional):
                A list of group names that should not be deleted.
            pattern_list (list | None, optional):
                A list of regular expressions - groups with matching names are deleted.

        Returns:
            bool:
                True if the groups could be read, False otherwise.

        """

        self.logger.info(
            "Delete existing M365 groups/teams matching delete pattern and not on exception list...",
        )

        # Phase 1: Build a stable deletion list first, then delete in phase 2.
        # This avoids mutating the paged collection while iterating over it.
        groups = self.iter_groups(query=M365GroupQueryModel(select=["id", "displayName"], page_size=999))
        deletion_candidates: list[tuple[str, str]] = []

        for group in groups:
            group_id = group.id
            group_name = group.display_name
            if not group_name or not group_id:
                continue

            # Check if group is in exception list:
            if group_name in (exception_list or []):
                self.logger.info(
                    "M365 Group -> '%s' (%s) is on the exception list. Skipping...",
                    group_name,
                    group_id,
                )
                continue

            # Check that at least one pattern is found that matches the group:
            for pattern in pattern_list or []:
                result = re.search(pattern, group_name)
                if result:
                    self.logger.info(
                        "M365 Group -> '%s' (%s) is matching pattern -> '%s'. Marking for deletion...",
                        group_name,
                        group_id,
                        pattern,
                    )
                    deletion_candidates.append((group_id, group_name))
                    break
            else:
                self.logger.info(
                    "M365 Group -> '%s' (%s) is not matching any delete pattern. Skipping...",
                    group_name,
                    group_id,
                )

        if groups.failed:
            self.logger.error("Failed to read all M365 groups - deleting only the matching groups read so far!")

        # Phase 2: Delete collected groups by ID.
        deleted_counter = 0
        for group_id, group_name in deletion_candidates:
            self.logger.info(
                "Deleting M365 Group -> '%s' (%s)...",
                group_name,
                group_id,
            )
            if self.delete_team(team_id=group_id, show_error=False):
                deleted_counter += 1

        self.logger.info(
            "Deleted %s of %s matching M365 group%s/team%s.",
            str(deleted_counter),
            str(len(deletion_candidates)),
            "" if len(deletion_candidates) == 1 else "s",
            "" if len(deletion_candidates) == 1 else "s",
        )

        return not groups.failed

    # end method definition

    def get_team_channels(
        self, name: str, query: M365ChannelQueryModel | None = None
    ) -> list[M365ChannelResponseModel] | None:
        """Get the channels of a M365 Team.

        Args:
            name (str):
                The name of the team.
            query (M365ChannelQueryModel | None, optional):
                Criteria for the channels (display_name, membership_type) and properties. Defaults to None
                (all channels).

        Returns:
            list[M365ChannelResponseModel] | None:
                The channels, or None if the team doesn't exist or the request fails.

        """

        team = self.get_team(name=name)
        if not team:
            return None

        channels = self._iter_collection(
            url=self.config()["teamsUrl"] + "/" + str(team.id) + "/channels",
            model=M365ChannelResponseModel,
            query=query or M365ChannelQueryModel(),
            label="channels of Team -> '{}' ({})".format(name, team.id),
        )
        result = list(channels)

        return None if channels.failed else result

    # end method definition

    def get_team_channel_tabs(self, team_name: str, channel_name: str) -> list[M365ChannelTabResponseModel] | None:
        """Get the tabs of a channel of a M365 Team - with their apps.

        Args:
            team_name (str):
                The name of the team.
            channel_name (str):
                The name of the channel, e.g. "General".

        Returns:
            list[M365ChannelTabResponseModel] | None:
                The tabs (teams_app is the app of the tab), or None if the team or channel doesn't exist or the
                request fails.

        """

        team = self.get_team(name=team_name)
        if not team:
            return None

        channels = self.get_team_channels(name=team_name)
        channel = next((item for item in channels or [] if item.display_name == channel_name), None)
        if not channel:
            self.logger.error(
                "Cannot find Channel -> '%s' on M365 Team -> '%s'!",
                channel_name,
                team_name,
            )
            return None

        tabs = self._iter_collection(
            url=self.config()["teamsUrl"] + "/" + str(team.id) + "/channels/" + str(channel.id) + "/tabs",
            model=M365ChannelTabResponseModel,
            query=M365ChannelTabQueryModel(),
            label="tabs of Team -> '{}' ({}) and Channel -> '{}' ({})".format(
                team_name, team.id, channel_name, channel.id
            ),
        )
        result = list(tabs)

        return None if tabs.failed else result

    # end method definition

    def get_teams_apps(self, query: M365TeamsAppQueryModel | None = None) -> list[M365TeamsAppResponseModel] | None:
        """Get the MS Teams apps in the app catalog of the tenant that match a query - with their definitions.

        Example:
            >>> apps = m365.get_teams_apps(query=M365TeamsAppQueryModel(external_id="dd4af790-..."))
            >>> apps[0].id, apps[0].version  # internal app ID and version in the catalog

        Args:
            query (M365TeamsAppQueryModel | None, optional):
                The criteria (external_id, display_name, display_name_contains, distribution_method).
                Defaults to None (all apps).

        Returns:
            list[M365TeamsAppResponseModel] | None:
                The apps, or None if the request fails.

        """

        apps = self._iter_collection(
            url=self.config()["teamsAppsUrl"],
            model=M365TeamsAppResponseModel,
            query=query or M365TeamsAppQueryModel(),
            label="Teams apps",
        )
        result = list(apps)

        return None if apps.failed else result

    # end method definition

    def get_teams_app(self, app_id: str) -> M365TeamsAppResponseModel | None:
        """Get a MS Teams app of the app catalog by its (internal) ID - with its definitions.

        Args:
            app_id (str):
                The ID of the app in the catalog (the internal app ID).

        Returns:
            M365TeamsAppResponseModel | None:
                The app, or None if it doesn't exist or the request fails.

        """

        return self._get_entity(
            url=self.config()["teamsAppsUrl"] + "/" + app_id + "?$expand=appDefinitions",
            model=M365TeamsAppResponseModel,
            label="Teams app with ID -> {}".format(app_id),
        )

    # end method definition

    def get_teams_apps_of_user(
        self, user_id: str, query: M365TeamsAppInstallationQueryModel | None = None
    ) -> list[M365TeamsAppInstallationResponseModel] | None:
        """Get the MS Teams apps installed for a user that match a query.

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            query (M365TeamsAppInstallationQueryModel | None, optional):
                The criteria (app_id, app_external_id, app_display_name, app_display_name_contains).
                Defaults to None (all installed apps).

        Returns:
            list[M365TeamsAppInstallationResponseModel] | None:
                The installations (with teams_app and teams_app_definition), or None if the request fails.

        """

        apps = self._iter_collection(
            url=self.config()["usersUrl"] + "/" + user_id + "/teamwork/installedApps",
            model=M365TeamsAppInstallationResponseModel,
            query=query or M365TeamsAppInstallationQueryModel(),
            label="Teams apps of user -> {}".format(user_id),
        )
        result = list(apps)

        return None if apps.failed else result

    # end method definition

    def get_teams_apps_of_team(
        self, team_id: str, query: M365TeamsAppInstallationQueryModel | None = None
    ) -> list[M365TeamsAppInstallationResponseModel] | None:
        """Get the MS Teams apps installed for a team that match a query.

        Args:
            team_id (str):
                The ID of the team.
            query (M365TeamsAppInstallationQueryModel | None, optional):
                The criteria (app_id, app_external_id, app_display_name, app_display_name_contains).
                Defaults to None (all installed apps).

        Returns:
            list[M365TeamsAppInstallationResponseModel] | None:
                The installations (with teams_app and teams_app_definition), or None if the request fails.

        """

        apps = self._iter_collection(
            url=self.config()["teamsUrl"] + "/" + team_id + "/installedApps",
            model=M365TeamsAppInstallationResponseModel,
            query=query or M365TeamsAppInstallationQueryModel(),
            label="Teams apps of Team -> {}".format(team_id),
        )
        result = list(apps)

        return None if apps.failed else result

    # end method definition

    def extract_version_from_app_manifest(self, app_path: str) -> str | None:
        """Extract the version number from the MS Teams app manifest file.

        This can be used to check if the app package includes a newer
        app version then the already installed one.

        Args:
            app_path (str):
                The file path (with directory) to the app package to extract
                the version from.

        Returns:
            str | None:
                The version number or None in case of an error.

        """

        with zipfile.ZipFile(app_path, "r") as zip_ref:
            manifest_data = zip_ref.read("manifest.json")
            manifest_json = json.loads(manifest_data)
            version = manifest_json.get("version")

            return version

    # end method definition

    def upload_teams_app(
        self,
        app_path: str,
        update_existing_app: bool = False,
        app_catalog_id: str = "",
    ) -> M365TeamsAppResponseModel | None:
        """Upload a new app package to the catalog of MS Teams apps - or a new version of an existing app.

        This is not possible with client secret credentials but requires a token of a user authenticated with
        username + password. See https://learn.microsoft.com/en-us/graph/api/teamsapp-publish (permissions table
        on that page). For updates see https://learn.microsoft.com/en-us/graph/api/teamsapp-update.

        Args:
            app_path (str):
                The file path (with directory) to the app package (zip file) to upload.
            update_existing_app (bool, optional):
                Whether or not to update an existing app. Defaults to False.
            app_catalog_id (str, optional):
                The ID of the app in the catalog (the internal app ID - different from the ID an app gets after
                installation). Required if update_existing_app is True. Defaults to "".

        Returns:
            M365TeamsAppResponseModel | None:
                The app - id is the internal app ID for new apps and for updates alike (Graph returns the new app
                definition for updates; it is the only entry of app_definitions then). None if the request
                fails.

        """

        if update_existing_app and not app_catalog_id:
            self.logger.error(
                "To update an existing M365 Teams app in the app catalog you need to provide the existing App catalog ID!",
            )
            return None

        if not os.path.exists(app_path):
            self.logger.error("M365 Teams app file -> %s does not exist!", app_path)
            return None

        # Ensure that the app file is a zip file
        if not app_path.endswith(".zip"):
            self.logger.error("M365 Teams app file -> %s must be a zip file!", app_path)
            return None

        request_url = self.config()["teamsAppsUrl"]
        # If we want to upgrade an existing app we add the app ID and
        # the specific endpoint:
        if update_existing_app:
            request_url += "/" + app_catalog_id + "/appDefinitions"

        # Here we need the credentials of an authenticated user!
        # (not the application credentials (client_id, client_secret))
        request_header = self.request_header_user(content_type="application/zip")

        with open(app_path, "rb") as f:
            app_data = f.read()

        with zipfile.ZipFile(app_path) as z:
            # Ensure that the app file contains a manifest.json file
            if "manifest.json" not in z.namelist():
                self.logger.error(
                    "M365 Teams app file -> '%s' does not contain a manifest.json file!",
                    app_path,
                )
                return None

        self.logger.debug(
            "Upload M365 Teams app -> '%s' to the MS Teams catalog; calling -> %s",
            app_path,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            data=app_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to {} M365 Teams app -> '{}'{}".format(
                "update existing" if update_existing_app else "upload",
                app_path,
                " (may be because it is not a new version)" if update_existing_app else "",
            ),
        )
        if response is None:
            return None

        try:
            if not update_existing_app:
                return M365TeamsAppResponseModel.model_validate(response)
            # An update returns the new app definition - its teamsAppId is the internal app ID:
            definition = M365TeamsAppDefinitionResponseModel.model_validate(response)
            return M365TeamsAppResponseModel(
                id=definition.teams_app_id or app_catalog_id,
                display_name=definition.display_name,
                app_definitions=[definition],
            )
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret uploaded M365 Teams app; error -> %s", str(validation_error))
            return None

    # end method definition

    def remove_teams_app(self, app_id: str) -> bool:
        """Remove MS Teams App from the app catalog.

        Args:
            app_id (str):
                The ID of the app in the catalog (the internal app ID).

        Returns:
            bool:
                True if the app has been removed, False otherwise.

        """

        request_url = self.config()["teamsAppsUrl"] + "/" + app_id

        # Here we need the credentials of an authenticated user!
        # (not the application credentials (client_id, client_secret))
        response = self.do_request(
            request_url,
            method="DELETE",
            headers=self.request_header_user(),
            timeout=REQUEST_TIMEOUT,
            parse_request_response=False,
            failure_message="Failed to remove M365 Teams app with ID -> {} from app catalog".format(app_id),
        )
        if response is None:
            return False

        self.logger.debug(
            "The M365 Teams app with ID -> %s has been successfully removed from the app catalog.",
            app_id,
        )

        return True

    # end method definition

    def assign_teams_app_to_user(
        self,
        user_id: str,
        app_name: str = "",
        app_internal_id: str = "",
        show_error: bool = False,
    ) -> bool:
        """Assign (add) a M365 Teams app to a M365 user.

        See: https://learn.microsoft.com/en-us/graph/api/userteamwork-post-installedapps

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            app_name (str, optional):
                The (part of the) name of the app - used to find the app if app_internal_id is not given.
            app_internal_id (str, optional):
                The ID of the app in the catalog (the internal app ID).
            show_error (bool, optional):
                Whether or not an error should be logged in case of a failure (it can fail because the app is
                assigned organization-wide). Defaults to False.

        Returns:
            bool:
                True if the app has been assigned, False otherwise.

        """

        if not app_internal_id and not app_name:
            self.logger.error(
                "Either the internal App ID or the App name need to be provided!",
            )
            return False

        if not app_internal_id:
            apps = self.get_teams_apps(query=M365TeamsAppQueryModel(display_name_contains=app_name))
            app_internal_id = apps[0].id if apps else None
            if not app_internal_id:
                self.logger.error(
                    "M365 Teams App -> '%s' not found! Cannot assign App to user -> %s.",
                    app_name,
                    user_id,
                )
                return False

        request_url = self.config()["usersUrl"] + "/" + user_id + "/teamwork/installedApps"

        post_body = {
            "teamsApp@odata.bind": self.config()["teamsAppsUrl"] + "/" + app_internal_id,
        }

        self.logger.debug(
            "Assign M365 Teams app -> '%s' (%s) to M365 user -> %s; calling -> %s",
            app_name,
            app_internal_id,
            user_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to assign M365 Teams app -> '{}' ({}) to M365 user -> {}".format(
                app_name,
                app_internal_id,
                user_id,
            ),
            warning_message="Failed to assign M365 Teams app -> '{}' ({}) to M365 user -> {} (could be the app is assigned organization-wide)".format(
                app_name,
                app_internal_id,
                user_id,
            ),
            show_error=show_error,
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def upgrade_teams_app_of_user(
        self,
        user_id: str,
        app_name: str,
        app_installation_id: str | None = None,
    ) -> bool:
        """Upgrade a MS teams app for a user.

        The call will fail if the user does not already have the app assigned. So this needs to be checked
        before calling this method. This can only be done with delegated permissions or with application
        permissions TeamsAppInstallation.ReadWriteSelfForUser.All / TeamsAppInstallation.ReadWriteForUser.All.

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            app_name (str):
                The (part of the) name of the app.
            app_installation_id (str | None, optional):
                The ID of the installation of the app for the user. Defaults to None (determined via app_name).

        Returns:
            bool:
                True if the app has been upgraded, False otherwise.

        """

        if not app_installation_id:
            apps = self.get_teams_apps_of_user(
                user_id=user_id,
                query=M365TeamsAppInstallationQueryModel(app_display_name_contains=app_name),
            )
            app_installation_id = apps[0].id if apps else None
        if not app_installation_id:
            self.logger.error(
                "M365 Teams app -> '%s' not found for user with ID -> %s. Cannot upgrade app for this user!",
                app_name,
                user_id,
            )
            return False

        request_url = (
            self.config()["usersUrl"] + "/" + user_id + "/teamwork/installedApps/" + app_installation_id + "/upgrade"
        )

        self.logger.debug(
            "Upgrade M365 Teams app -> '%s' (%s) of M365 user with ID -> %s; calling -> %s",
            app_name,
            app_installation_id,
            user_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to upgrade M365 Teams app -> '{}' ({}) of M365 user -> {}".format(
                app_name,
                app_installation_id,
                user_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def remove_teams_app_from_user(
        self,
        user_id: str,
        app_name: str,
        app_installation_id: str | None = None,
    ) -> bool:
        """Remove a M365 Teams app from a M365 user.

        See: https://learn.microsoft.com/en-us/graph/api/userteamwork-delete-installedapps

        Args:
            user_id (str):
                The ID of the user (can also be the email / user principal name).
            app_name (str):
                The (part of the) name of the app.
            app_installation_id (str | None, optional):
                The ID of the installation of the app for the user. Defaults to None (determined via app_name).

        Returns:
            bool:
                True if the app has been removed, False otherwise.

        """

        if not app_installation_id:
            apps = self.get_teams_apps_of_user(
                user_id=user_id,
                query=M365TeamsAppInstallationQueryModel(app_display_name_contains=app_name),
            )
            app_installation_id = apps[0].id if apps else None
        if not app_installation_id:
            self.logger.error(
                "M365 Teams app -> '%s' not found for user with ID -> %s. Cannot remove app from this user!",
                app_name,
                user_id,
            )
            return False

        request_url = self.config()["usersUrl"] + "/" + user_id + "/teamwork/installedApps/" + app_installation_id

        self.logger.debug(
            "Remove M365 Teams app -> '%s' (%s) from M365 user with ID -> %s; calling -> %s",
            app_name,
            app_installation_id,
            user_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="DELETE",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to remove M365 Teams app -> '{}' ({}) from M365 user -> {}".format(
                app_name,
                app_installation_id,
                user_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def assign_teams_app_to_team(self, team_id: str, app_id: str) -> bool:
        """Assign (add) a MS Teams app to a M365 team.

        Afterwards the app can be added as a tab in a M365 Teams channel.

        Args:
            team_id (str):
                The ID of the team.
            app_id (str):
                The ID of the app in the catalog (the internal app ID).

        Returns:
            bool:
                True if the app has been assigned, False otherwise.

        """

        request_url = self.config()["teamsUrl"] + "/" + team_id + "/installedApps"

        post_body = {
            "teamsApp@odata.bind": self.config()["teamsAppsUrl"] + "/" + app_id,
        }

        self.logger.debug(
            "Assign M365 Teams app -> '%s' (%s) to M365 Team -> %s; calling -> %s",
            self.config()["teamsAppName"],
            app_id,
            team_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to assign M365 Teams app -> '{}' ({}) to M365 Team -> {}".format(
                self.config()["teamsAppName"],
                app_id,
                team_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def upgrade_teams_app_of_team(self, team_id: str, app_name: str) -> bool:
        """Upgrade a MS teams app for a specific team.

        The call will fail if the team does not already have the app assigned. So this needs to be checked
        before calling this method.

        Args:
            team_id (str):
                The ID of the team.
            app_name (str):
                The (part of the) name of the app.

        Returns:
            bool:
                True if the app has been upgraded, False otherwise.

        """

        apps = self.get_teams_apps_of_team(
            team_id=team_id,
            query=M365TeamsAppInstallationQueryModel(app_display_name_contains=app_name),
        )
        app_installation_id = apps[0].id if apps else None
        if not app_installation_id:
            self.logger.error(
                "M365 Teams app -> '%s' not found for M365 Team with ID -> %s. Cannot upgrade app for this team!",
                app_name,
                team_id,
            )
            return False

        request_url = self.config()["teamsUrl"] + "/" + team_id + "/installedApps/" + app_installation_id + "/upgrade"

        self.logger.debug(
            "Upgrade app -> '%s' (%s) of M365 team with ID -> %s; calling -> %s",
            app_name,
            app_installation_id,
            team_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to upgrade M365 Teams app -> '{}' ({}) of M365 team with ID -> {}".format(
                app_name,
                app_installation_id,
                team_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def add_teams_app_to_channel(
        self,
        team_name: str,
        channel_name: str,
        app_id: str,
        tab_name: str,
        app_url: str,
        cs_node_id: int,
    ) -> M365ChannelTabResponseModel | None:
        """Add tab for Extended ECM app to an M365 Team channel.

        Args:
            team_name (str):
                The name of the M365 Team.
            channel_name (str):
                The name of the channel.
            app_id (str):
                ID of the MS Teams Application (e.g. the Extended ECM Teams App).
            tab_name (str):
                The name of the tab.
            app_url (str):
                The web URL of the app.
            cs_node_id (int):
                The node ID of the target workspace or container in Extended ECM.

        Returns:
            M365ChannelTabResponseModel | None:
                The new tab, or None if the team or channel doesn't exist or the request fails.

        """

        team = self.get_team(name=team_name)
        if not team:
            return None

        channels = self.get_team_channels(name=team_name)
        channel = next((item for item in channels or [] if item.display_name == channel_name), None)
        if not channel:
            self.logger.error(
                "Cannot find Channel -> '%s' on M365 Team -> '%s'!",
                channel_name,
                team_name,
            )
            return None

        # Configuration of the tab:
        tab_config = {
            "teamsApp@odata.bind": self.config()["teamsAppsUrl"] + "/" + app_id,
            "displayName": tab_name,
            "configuration": {
                "entityId": cs_node_id,  # Unique identifier for the tab
                "contentUrl": app_url,
                "removeUrl": "",
                "websiteUrl": app_url + "&showBW=true&title=" + tab_name,
            },
        }

        return self._get_entity(
            url=self.config()["teamsUrl"] + "/" + str(team.id) + "/channels/" + str(channel.id) + "/tabs",
            model=M365ChannelTabResponseModel,
            label="Tab -> '{}' (app -> {}) for Team -> '{}' ({}) and Channel -> '{}' ({})".format(
                tab_name, app_id, team_name, team.id, channel_name, channel.id
            ),
            method="POST",
            json_data=tab_config,
        )

    # end method definition

    def update_teams_app_of_channel(
        self,
        team_name: str,
        channel_name: str,
        tab_name: str,
        app_url: str,
        cs_node_id: int,
    ) -> bool:
        """Update an existing tab for Extended ECM app in an M365 Team channel.

        Args:
            team_name (str):
                The name of the M365 Team.
            channel_name (str):
                The name of the channel.
            tab_name (str):
                The name of the tab.
            app_url (str):
                The web URL of the app.
            cs_node_id (int):
                The node ID of the target workspace or container in Content Server.

        Returns:
            bool:
                True if the tab has been updated, False otherwise.

        """

        team = self.get_team(name=team_name)
        if not team:
            return False

        channels = self.get_team_channels(name=team_name)
        channel = next((item for item in channels or [] if item.display_name == channel_name), None)
        if not channel:
            self.logger.error(
                "Cannot find Channel -> '%s' for M365 Team -> '%s'!",
                channel_name,
                team_name,
            )
            return False

        tabs = self.get_team_channel_tabs(team_name=team_name, channel_name=channel_name)
        tab = next((item for item in tabs or [] if item.display_name == tab_name), None)
        if not tab:
            self.logger.error(
                "Cannot find Tab -> '%s' on M365 Team -> '%s' (%s) and Channel -> '%s' (%s)!",
                tab_name,
                team_name,
                team.id,
                channel_name,
                channel.id,
            )
            return False

        request_url = (
            self.config()["teamsUrl"] + "/" + str(team.id) + "/channels/" + str(channel.id) + "/tabs/" + str(tab.id)
        )

        # Configuration of the tab:
        tab_config = {
            "configuration": {
                "entityId": cs_node_id,  # Unique identifier for the tab
                "contentUrl": app_url,
                "removeUrl": "",
                "websiteUrl": app_url + "&showBW=true&title=" + tab_name,
            },
        }

        self.logger.debug(
            "Update Tab -> '%s' (%s) of Channel -> '%s' (%s) for Microsoft 365 Teams -> '%s' (%s) with configuration -> %s; calling -> %s",
            tab_name,
            tab.id,
            channel_name,
            channel.id,
            team_name,
            team.id,
            str(tab_config),
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="PATCH",
            headers=self.request_header(),
            json_data=tab_config,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update Tab -> '{}' ({}) for M365 Team -> '{}' ({}) and Channel -> '{}' ({})".format(
                tab_name,
                tab.id,
                team_name,
                team.id,
                channel_name,
                channel.id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def delete_teams_app_from_channel(
        self,
        team_name: str,
        channel_name: str,
        tab_name: str,
    ) -> bool:
        """Delete the tabs with a name from an M365 Team channel.

        Args:
            team_name (str):
                The name of the M365 Team.
            channel_name (str):
                The name of the channel.
            tab_name (str):
                The name of the tab.

        Returns:
            bool:
                True if all tabs with this name have been deleted, False otherwise.

        """

        team = self.get_team(name=team_name)
        if not team:
            return False

        channels = self.get_team_channels(name=team_name)
        channel = next((item for item in channels or [] if item.display_name == channel_name), None)
        if not channel:
            self.logger.error(
                "Cannot find Channel -> '%s' for M365 Team -> '%s'!",
                channel_name,
                team_name,
            )
            return False

        tabs = self.get_team_channel_tabs(team_name=team_name, channel_name=channel_name)
        tab_list = [item for item in tabs or [] if item.display_name == tab_name]
        if not tab_list:
            self.logger.error(
                "Cannot find Tab -> '%s' on M365 Team -> '%s' (%s) and Channel -> '%s' (%s)!",
                tab_name,
                team_name,
                team.id,
                channel_name,
                channel.id,
            )
            return False

        for tab in tab_list:
            request_url = (
                self.config()["teamsUrl"] + "/" + str(team.id) + "/channels/" + str(channel.id) + "/tabs/" + str(tab.id)
            )

            self.logger.debug(
                "Delete Tab -> '%s' (%s) from Channel -> '%s' (%s) of Microsoft 365 Teams -> '%s' (%s); calling -> %s",
                tab_name,
                tab.id,
                channel_name,
                channel.id,
                team_name,
                team.id,
                request_url,
            )

            response = self.do_request(
                url=request_url,
                method="DELETE",
                headers=self.request_header(),
                timeout=REQUEST_TIMEOUT,
                failure_message="Failed to delete Tab -> '{}' ({}) for M365 Team -> '{}' ({}) and Channel -> '{}' ({})".format(
                    tab_name,
                    tab.id,
                    team_name,
                    team.id,
                    channel_name,
                    channel.id,
                ),
                parse_request_response=False,
            )
            if response is None:
                return False

        return True

    # end method definition

    def add_sensitivity_label(
        self,
        name: str,
        display_name: str,
        description: str = "",
        color: str = "red",
        enabled: bool = True,
        admin_description: str = "",
        user_description: str = "",
        enable_encryption: bool = False,
        enable_marking: bool = False,
    ) -> dict | None:
        """Create a new sensitivity label in M365.

        TODO: THIS IS CURRENTLY NOT WORKING!

        Args:
            name (str):
                The name of the label.
            display_name (str):
                The display name of the label.
            description (str, optional):
                Description of the label. Defaults to "".
            color (str, optional):
                Color of the label. Defaults to "red".
            enabled (bool, optional):
                Whether this label is enabled. Defaults to True.
            admin_description (str, optional):
                Description for administrators. Defaults to "".
            user_description (str, optional):
                Description for users. Defaults to "".
            enable_encryption (bool, optional):
                Enable encryption. Defaults to False.
            enable_marking (bool, optional):
                Enable marking. Defaults to False.

        Returns:
            dict | None:
                Request response or None if the request fails.

        """

        # Prepare the request body
        payload = {
            "displayName": display_name,
            "description": description,
            "isEnabled": enabled,
            "labelColor": color,
            "adminDescription": admin_description,
            "userDescription": user_description,
            "encryptContent": enable_encryption,
            "contentMarking": enable_marking,
        }

        request_url = self.config()["securityUrl"] + "/sensitivityLabels"
        request_header = self.request_header()

        self.logger.debug(
            "Create M365 sensitivity label -> '%s'; calling -> %s",
            name,
            request_url,
        )

        response = self.do_request(
            request_url,
            method="POST",
            headers=request_header,
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            parse_request_response=False,
            failure_message="Failed to create the M365 label -> '{}'".format(name),
        )

        if response and response.status_code == 201:
            self.logger.debug("Label -> '%s' has been created successfully!", name)
            return response
        elif response:
            self.logger.error(
                "Failed to create the M365 label -> '%s'! Response status code -> %s",
                name,
                response.status_code,
            )
        return None

    # end method definition

    def assign_sensitivity_label_to_user(self, user_email: str, label_name: str) -> dict | None:
        """Assign an existing sensitivity label to a user.

        TODO: THIS IS CURRENTLY NOT WORKING!

        Args:
            user_email (str):
                The email address of the user (as unique identifier).
            label_name (str):
                The name of the label (need to exist).

        Returns:
            dict | None:
                Return the request response or None if the request fails.

        """

        # Set up the request body with the label name
        body = {"labelName": label_name}

        request_url = self.config()["usersUrl"] + "/" + user_email + "/assignSensitivityLabels"
        request_header = self.request_header()

        self.logger.debug(
            "Assign label -> '%s' to user -> '%s'; calling -> %s",
            label_name,
            user_email,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to assign label -> '{}' to M365 user -> '{}'".format(
                label_name,
                user_email,
            ),
        )

    # end method definition

    def upload_outlook_app(
        self,
        app_path: str,
    ) -> dict | None:
        """Upload the M365 Outlook Add-In as "Integrated" App to M365 Admin Center.

        TODO: THIS IS CURRENTLY NOT IMPLEMENTED DUE TO MISSING MS GRAPH API SUPPORT!

        https://admin.microsoft.com/#/Settings/IntegratedApps

        Args:
            app_path (str):
                Path to manifest file in local file system. Needs to be
                downloaded before.

        Returns:
            dict | None:
                Response of the MS Graph API or None if the request fails.

        """

        self.logger.debug(
            "Install Outlook Add-in from -> '%s' (NOT IMPLEMENTED)",
            app_path,
        )

        response = None

        return response

    # end method definition

    def get_app_registration(
        self,
        app_registration_name: str,
    ) -> dict | None:
        """Find an Azure App Registration based on its name.

        Args:
            app_registration_name (str):
                Name of the App Registration.

        Returns:
            dict | None:
                App Registration data or None if the request fails.

        """

        request_url = self.config()["applicationsUrl"] + "?$filter=displayName eq '{}'".format(app_registration_name)
        request_header = self.request_header()

        self.logger.debug(
            "Get Azure App Registration -> '%s'; calling -> %s",
            app_registration_name,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot find Azure App Registration -> '{}'".format(
                app_registration_name,
            ),
        )

    # end method definition

    def add_app_registration(
        self,
        app_registration_name: str,
        description: str = "",
        api_permissions: list | None = None,
        supported_account_type: str = "AzureADMyOrg",
    ) -> dict:
        """Add an Azure App Registration.

        Args:
            app_registration_name (str):
                The name of the App Registration.
            description (str, optional):
                The description of the app. Defaults to "".
            api_permissions (list | None, optional):
                The API permissions. Defaults to None.
            supported_account_type (str, optional):
                The type of account that is supposed to use
                the App Registration. Defaults to "AzureADMyOrg".

        Returns:
            dict:
                App Registration data or None if the request fails.

            Example data:
            {
                'id': 'd70bee91-3689-4239-a626-30756968e99c',
                'deletedDateTime': None,
                'appId': 'd288ba5f-9313-4b38-b4a4-d7edcce089b0',
                'applicationTemplateId': None,
                'disabledByMicrosoftStatus': None,
                'createdDateTime': '2023-09-06T21:06:05Z',
                'displayName': 'Test 1',
                'description': None,
                'groupMembershipClaims': None,
                'identifierUris': [],
                'isDeviceOnlyAuthSupported': None,
                'isFallbackPublicClient': None,
                'notes': None,
                'publisherDomain': 'M365x12345678.onmicrosoft.com',
                'signInAudience': 'AzureADMyOrg',
                ...
                'requiredResourceAccess': [
                    {
                        'resourceAppId': '00000003-0000-0ff1-ce00-000000000000',
                        'resourceAccess': [
                            {
                                'id': '741f803b-c850-494e-b5df-cde7c675a1ca',
                                'type': 'Role'
                            },
                            {
                                'id': 'c8e3537c-ec53-43b9-bed3-b2bd3617ae97',
                                'type': 'Role'
                            },
                        ]
                    },
                ]
            }

        """

        # Define the request body to create the App Registration
        app_registration_data = {
            "displayName": app_registration_name,
            "signInAudience": supported_account_type,
        }
        if api_permissions:
            app_registration_data["requiredResourceAccess"] = api_permissions
        if description:
            app_registration_data["description"] = description

        request_url = self.config()["applicationsUrl"]
        request_header = self.request_header()

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=app_registration_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot add App Registration -> '{}'".format(
                app_registration_name,
            ),
        )

    # end method definition

    def update_app_registration(
        self,
        app_registration_id: str,
        app_registration_name: str,
        api_permissions: list,
        supported_account_type: str = "AzureADMyOrg",
    ) -> dict:
        """Update an Azure App Registration.

        Args:
            app_registration_id (str):
                The ID of the existing App Registration.
            app_registration_name (str):
                The name of the App Registration.
            api_permissions (list):
                The API permissions.
            supported_account_type (str, optional):
                The type of account that is supposed to use
                the App Registration. Defaults to "AzureADMyOrg".

        Returns:
            dict:
                App Registration data or None if the request fails.

        """

        # Define the request body to create the App Registration
        app_registration_data = {
            "displayName": app_registration_name,
            "requiredResourceAccess": api_permissions,
            "signInAudience": supported_account_type,
        }

        request_url = self.config()["applicationsUrl"] + "/" + app_registration_id
        request_header = self.request_header()

        self.logger.debug(
            "Update App Registration -> '%s' (%s); calling -> %s",
            app_registration_name,
            app_registration_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=app_registration_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot update App Registration -> '{}' ({})".format(
                app_registration_name,
                app_registration_id,
            ),
        )

    # end method definition

    def get_mail(
        self,
        user_id: str,
        sender: str = "",
        subject: str = "",
        num_emails: int | None = None,
        show_error: bool = False,
        folder: str = "inbox",
        select_fields: list[str] | None = None,
        order_by: str = "receivedDateTime desc",
        received_after: str | None = None,
        include_attachments: bool = False,
        use_server_filter: bool = False,
        additional_filter: str | None = None,
        exact_sender_match: bool = True,
        case_sensitive_subject: bool = False,
    ) -> dict | None:
        """Get email from inbox of a given user and a given sender (from).

        This requires Mail.Read Application permissions for the Azure App being used.

        Args:
            user_id (str):
                The M365 ID of the user.
            sender (str, optional):
                The sender email address to filter for.
                If empty no sender filtering is performed. Defaults to "".
            subject (str, optional):
                The subject to filter for.
                If empty no subject filtering is performed. Defaults to "".
            num_emails (int | None, optional):
                The number of matching emails to retrieve. Defaults to None.
            show_error (bool, optional):
                Whether or not an error should be displayed if the
                user is not found. Defaults to False.
            folder (str, optional):
                Mail folder to query (e.g. "inbox", "sentitems").
                Defaults to "inbox".
            select_fields (list[str] | None, optional):
                Optional list of fields for $select.
            order_by (str, optional):
                Value for $orderby. Defaults to "receivedDateTime desc".
            received_after (str | None, optional):
                If set, adds a receivedDateTime ge filter. Use ISO8601 format
                (e.g. "2026-05-03T00:00:00Z").
            include_attachments (bool, optional):
                Whether to expand attachments in the response. Defaults to False.
            use_server_filter (bool, optional):
                If True, applies sender/subject/date filters via Graph $filter.
                If False (default), sender/subject filtering happens client-side
                for maximum compatibility.
            additional_filter (str | None, optional):
                Additional raw Graph $filter expression combined with "and".
            exact_sender_match (bool, optional):
                For client-side filtering: exact sender match if True,
                substring match if False.
            case_sensitive_subject (bool, optional):
                For client-side filtering: case-sensitive subject matching if True.

        Returns:
            dict | None:
                Email or None if the request fails.

        """

        request_url = self.config()["usersUrl"] + "/" + user_id
        if folder:
            request_url += "/mailFolders/{}/messages".format(folder)
        else:
            request_url += "/messages"

        query_params: dict[str, str] = {}
        if order_by:
            query_params["$orderby"] = order_by
        if num_emails:
            query_params["$top"] = str(num_emails)
        if select_fields:
            query_params["$select"] = ",".join(select_fields)
        if include_attachments:
            query_params["$expand"] = "attachments"

        if use_server_filter:
            filter_parts: list[str] = []
            if sender:
                escaped_sender = sender.replace("'", "''")
                filter_parts.append("from/emailAddress/address eq '{}'".format(escaped_sender))
            if subject:
                escaped_subject = subject.replace("'", "''")
                filter_parts.append("contains(subject, '{}')".format(escaped_subject))
            if received_after:
                filter_parts.append("receivedDateTime ge {}".format(received_after))
            if additional_filter:
                filter_parts.append(additional_filter)
            if filter_parts:
                query_params["$filter"] = " and ".join(filter_parts)

        request_header = self.request_header()

        self.logger.debug(
            "Get mails for user -> %s from -> '%s' with subject -> '%s'; folder -> '%s'; server_filter -> %s; calling -> %s",
            user_id,
            sender,
            subject,
            folder,
            use_server_filter,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            params=query_params,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot retrieve emails for M365 user -> {}".format(user_id),
            show_error=show_error,
        )

        if response and "value" in response:
            messages = response["value"]

            # Client-side filtering remains default for compatibility because
            # some Graph combinations of sort/filter can fail with complexity errors.
            if not use_server_filter:
                filtered_messages = []
                sender_cmp = sender.lower()
                subject_cmp = subject if case_sensitive_subject else subject.lower()

                for msg in messages:
                    sender_ok = True
                    subject_ok = True
                    date_ok = True

                    if sender:
                        message_sender = msg.get("from", {}).get("emailAddress", {}).get("address", "")
                        message_sender_cmp = message_sender.lower()
                        if exact_sender_match:
                            sender_ok = message_sender_cmp == sender_cmp
                        else:
                            sender_ok = sender_cmp in message_sender_cmp

                    if subject:
                        message_subject = msg.get("subject", "")
                        message_subject_cmp = message_subject if case_sensitive_subject else message_subject.lower()
                        subject_ok = subject_cmp in message_subject_cmp

                    if received_after:
                        message_received = msg.get("receivedDateTime", "")
                        date_ok = bool(message_received and message_received >= received_after)

                    if sender_ok and subject_ok and date_ok:
                        filtered_messages.append(msg)

                response["value"] = filtered_messages

            return response

        return None

    # end method definition

    def get_mail_body(self, user_id: str, email_id: str) -> str | None:
        """Get full email body for a given email ID.

        This requires Mail.Read Application permissions for the Azure App being used.

        Args:
            user_id (str):
                The M365 ID of the user.
            email_id (str):
                The M365 ID of the email.

        Returns:
            str | None:
                Email body or None if the request fails.

        """

        request_url = self.config()["usersUrl"] + "/" + user_id + "/messages/" + email_id + "/$value"

        request_header = self.request_header()

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot get email body for M365 user -> {} and email with ID -> {}".format(
                user_id,
                email_id,
            ),
            parse_request_response=False,
        )

        if response and response.ok and response.content:
            return response.content.decode("utf-8")

        return None

    # end method definition

    def extract_url_from_message_body(
        self,
        message_body: str,
        search_pattern: str,
        multi_line: bool = False,
        multi_line_end_marker: str = "%3D",
        line_end_marker: str = "=",
        replacements: list | None = None,
    ) -> str | None:
        """Parse the email body to extract (a potentially multi-line) URL from the body.

        Args:
            message_body (str):
                Text of the Email body.
            search_pattern (str):
                Pattern that needs to be in first line of the URL. This
                makes sure it is the right URL we are looking for.
            multi_line (bool, optional):
                Is the URL spread over multiple lines?. Defaults to False.
            multi_line_end_marker (str, optional):
                If it is a multi-line URL, what marks the end
                of the URL in the last line? Defaults to "%3D".
            line_end_marker (str, optional):
                What marks the end of lines 1-(n-1)? Defaults to "=".
            replacements (list, optional):
                A list of replacements.

        Returns:
            str | None:
                The URL text that has been extracted. None in case of an error.

        """

        if not message_body:
            return None

        # Treat None replacements as empty list
        if replacements is None:
            replacements = []

        # Split all the lines after a CRLF:
        lines = [line.strip() for line in message_body.split("\r\n")]

        # Filter out the complete URL from the extracted URLs
        found = False

        url = ""

        for line in lines:
            if found:
                # Remove line end marker - many times a "="
                if line.endswith(line_end_marker):
                    line = line[:-1]
                for replacement in replacements:
                    line = line.replace(replacement["from"], replacement["to"])
                # We consider an empty line after we found the URL to indicate the end of the URL:
                if line == "":
                    break
                url += line
            if multi_line and line.endswith(multi_line_end_marker):
                break
            if search_pattern not in line:
                continue
            # Find https:// in the current line:
            index = line.find("https://")
            if index == -1:
                continue
            # If there's any text in front of https in that line cut it:
            line = line[index:]
            # Remove line end marker - many times a "="
            if line.endswith(line_end_marker):
                line = line[:-1]
            for replacement in replacements:
                line = line.replace(replacement["from"], replacement["to"])
            found = True
            url += line
            if not multi_line:
                break

        return url

    # end method definition

    def delete_mail(self, user_id: str, email_id: str) -> dict | None:
        """Delete email from inbox of a given user and a given email ID.

        This requires Mail.ReadWrite Application permissions for the Azure App being used.

        Args:
            user_id (str):
                The M365 ID of the user.
            email_id (str):
                The M365 ID of the email.

        Returns:
            dict | None:
                Email or None if the request fails.

        """

        request_url = self.config()["usersUrl"] + "/" + user_id + "/messages/" + email_id

        request_header = self.request_header()

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot delete email with ID -> {} from inbox of M365 user -> {}".format(
                email_id,
                user_id,
            ),
        )

    # end method definition

    def email_verification(
        self,
        user_email: str,
        sender: str,
        subject: str,
        url_search_pattern: str,
        line_end_marker: str = "=",
        multi_line: bool = True,
        multi_line_end_marker: str = "%3D",
        replacements: list | None = None,
        max_retries: int = 6,
        use_browser_automation: bool = False,
        password: str = "",
        password_field_id: str = "",
        password_confirmation_field_id: str = "",
        password_submit_xpath: str = "",
        terms_of_service_xpath: str = "",
    ) -> bool:
        """Process email verification.

        Args:
            user_email (str):
                Email address of user receiving the verification mail.
            sender (str):
                Email sender (address)
            subject (str):
                Email subject to look for (can be substring)
            url_search_pattern (str):
                String the URL needs to contain to identify it.
            line_end_marker (str, optional):
                The character that marks line ends in the mail. Defaults to "=".
            multi_line (bool, optional):
                Whether or not this is a multi-line mail. Defaults to True.
            multi_line_end_marker (str, optional):
                If the URL spans multiple lines this is the "end" marker for the last line.
                Defaults to "%3D".
            replacements (list, optional):
                If the URL needs some treatment these replacements can be applied.
                Defaults to None, which means that "=3D" is replaced by "=".
            max_retries (int, optional):
                The number of retries in case of an error. Defaults to 6.
            use_browser_automation (bool, optional):
                If Selenium-based browser automation should be used or not. Default = False.
            password (str, optional):
                In case a password is required for browser automation. Default = "",
            password_field_id (str, optional):
                The password field name in the HTML page of a confirmation dialog. Default = "",
            password_confirmation_field_id (str, optional):
                The password confirmation field name in the HTML page of a confirmation dialog.
                Default = "".
            password_submit_xpath (str, optional):
                Default = "".
            terms_of_service_xpath (str, optional):
                Default = "".

        Returns:
            bool:
                True = Success, False = Failure.

        """

        # Determine the M365 user for the current user by
        # the email address:
        m365_user = self.get_user(user_email=user_email)
        m365_user_id = m365_user.id if m365_user else None
        if not m365_user_id:
            self.logger.warning("Cannot find M365 user -> %s", user_email)
            return False

        if replacements is None:
            replacements = [{"from": "=3D", "to": "="}]

        retries = 0
        while retries < max_retries:
            response = self.get_mail(
                user_id=m365_user_id,
                sender=sender,
                subject=subject,
                show_error=False,
            )
            if response and response["value"]:
                emails = response["value"]
                # potentially there may be multiple matching emails,
                # we want the most recent one (from today):
                latest_email = max(emails, key=lambda x: x["receivedDateTime"])
                # Extract just the date:
                latest_email_date = latest_email["receivedDateTime"].split("T")[0]
                # Get the current date (today):
                today_date = datetime.now(UTC).strftime("%Y-%m-%d")
                # We do a sanity check here: the verification mail should be from today,
                # otherwise we assume it is an old mail and we need to wait for the
                # new verification mail to yet arrive:
                if latest_email_date != today_date:
                    self.logger.info(
                        "Verification email not yet received (latest mail from -> %s). Waiting %s seconds...",
                        latest_email_date,
                        10 * (retries + 1),
                    )
                    time.sleep(10 * (retries + 1))
                    retries += 1
                    continue
                email_id = latest_email["id"]
                # The full email body needs to be loaded with a separate REST call:
                body_text = self.get_mail_body(user_id=m365_user_id, email_id=email_id)
                # Extract the verification URL.
                if body_text:
                    url = self.extract_url_from_message_body(
                        message_body=body_text,
                        search_pattern=url_search_pattern,
                        line_end_marker=line_end_marker,
                        multi_line=multi_line,
                        multi_line_end_marker=multi_line_end_marker,
                        replacements=replacements,
                    )
                else:
                    url = ""
                if not url:
                    self.logger.warning(
                        "Cannot find verification link in the email body!",
                    )
                    return False
                # Simulate a "click" on this URL:
                if use_browser_automation:
                    self.logger.info("Using browser automation for email verification...")
                    # Core Share needs a full browser:
                    try:
                        browser_automation_object = BrowserAutomation(
                            take_screenshots=True,
                            automation_name="email-verification",
                            logger=self.logger,
                        )
                    except Exception:
                        self.logger.error("Failed to create browser automation object. Bailing out...")
                        return False

                    self.logger.info(
                        "Open URL -> %s to verify account or email address change...",
                        url,
                    )
                    success = browser_automation_object.get_page(url=url)
                    if success:
                        user_interaction_required = False
                        self.logger.info(
                            "Successfully opened URL. Browser title is -> '%s'.",
                            browser_automation_object.get_title(),
                        )
                        if password_field_id:
                            password_field = browser_automation_object.find_elem(
                                selector=password_field_id,
                                show_error=False,
                            )
                            if password_field:
                                # The subsequent processing is only required if
                                # the returned page requests a password change:
                                user_interaction_required = True
                                self.logger.info(
                                    "Found password field on returned page - it seems email verification requests password entry!",
                                )
                                result = browser_automation_object.find_elem_and_set(
                                    selector=password_field_id,
                                    value=password,
                                    is_sensitive=True,
                                )
                                if not result:
                                    self.logger.error(
                                        "Failed to enter password in field -> '%s'!",
                                        password_field_id,
                                    )
                                    success = False
                            else:
                                self.logger.info(
                                    "No user interaction required (no password change or terms of service acceptance).",
                                )
                        if user_interaction_required and password_confirmation_field_id:
                            password_confirm_field = browser_automation_object.find_elem(
                                selector=password_confirmation_field_id,
                                show_error=False,
                            )
                            if password_confirm_field:
                                self.logger.info(
                                    "Found password confirmation field on returned page - it seems email verification requests consecutive password.",
                                )
                                result = browser_automation_object.find_elem_and_set(
                                    selector=password_confirmation_field_id,
                                    value=password,
                                    is_sensitive=True,
                                )
                                if not result:
                                    self.logger.error(
                                        "Failed to enter password in field -> '%s'!",
                                        password_confirmation_field_id,
                                    )
                                    success = False
                        if user_interaction_required and password_submit_xpath:
                            password_submit_button = browser_automation_object.find_elem(
                                selector=password_submit_xpath,
                                selector_type="xpath",
                                show_error=False,
                            )
                            if password_submit_button:
                                self.logger.info(
                                    "Submit password change dialog with button -> '%s' (found with XPath -> %s).",
                                    password_submit_button.inner_text(),
                                    password_submit_xpath,
                                )
                                result = browser_automation_object.find_elem_and_click(
                                    selector=password_submit_xpath,
                                    selector_type="xpath",
                                )
                                if not result:
                                    self.logger.error(
                                        "Failed to press submit button -> %s",
                                        password_submit_xpath,
                                    )
                                    success = False
                            # The Terms of service dialog has some weird animation
                            # which require a short wait time. It seems it is required!
                            time.sleep(1)
                            terms_accept_button = browser_automation_object.find_elem(
                                selector=terms_of_service_xpath,
                                selector_type="xpath",
                                show_error=False,
                            )
                            if terms_accept_button:
                                self.logger.info(
                                    "Accept terms of service with button -> '%s' (found with XPath -> %s).",
                                    terms_accept_button.inner_text(),
                                    terms_of_service_xpath,
                                )
                                result = browser_automation_object.find_elem_and_click(
                                    selector=terms_of_service_xpath,
                                    selector_type="xpath",
                                )
                                if not result:
                                    self.logger.error(
                                        "Failed to accept terms of service with button -> '%s'!",
                                        terms_accept_button.inner_text(),
                                    )
                                    success = False
                            else:
                                self.logger.info(
                                    "No Terms of Service acceptance required.",
                                )
                        # end if user_interaction_required and password_submit_xpath:
                    # end if success:
                # end if use_browser_automation
                else:
                    # Salesforce (other than Core Share) is OK with the simple HTTP GET request:
                    self.logger.info(
                        "Open URL -> %s to verify account or email change...",
                        url,
                    )
                    response = self._http_object.http_request(url=url, method="GET")
                    success = response and response.ok

                if success:
                    self.logger.info(
                        "Remove email from inbox of user -> %s...",
                        user_email,
                    )
                    response = self.delete_mail(user_id=m365_user_id, email_id=email_id)
                    if not response:
                        self.logger.warning(
                            "Couldn't remove the mail from the inbox of user -> %s!",
                            user_email,
                        )
                    # We have success now and can break from the while loop
                    return True
                else:
                    self.logger.error(
                        "Failed to process e-mail verification for user -> %s!",
                        user_email,
                    )
                    return False
            # end if response and response["value"]
            else:
                self.logger.info(
                    "Verification email not yet received (no mails with sender -> %s and subject -> '%s' found). Waiting %s seconds...",
                    sender,
                    subject,
                    10 * (retries + 1),
                )
                time.sleep(10 * (retries + 1))
                retries += 1
        # end while

        self.logger.warning(
            "Verification mail for user -> %s has not arrived in time.",
            user_email,
        )

        return False

    # end method definition

    def iter_sharepoint_sites(
        self, query: M365SiteQueryModel | None = None
    ) -> M365ODataIterator[M365SiteResponseModel]:
        """Iterate over the SharePoint sites that match a query - read page by page.

        Example:
            >>> for site in m365.iter_sharepoint_sites(query=M365SiteQueryModel(search="Sales")):
            ...     print(site.display_name, site.web_url)

        Args:
            query (M365SiteQueryModel | None, optional):
                The search term, root_sites_only, properties and limit. Defaults to None (all sites).

        Returns:
            M365ODataIterator[M365SiteResponseModel]:
                The sites (see M365ODataIterator.failed for errors).

        """

        return self._iter_collection(
            url=self.config()["sitesUrl"],
            model=M365SiteResponseModel,
            query=query or M365SiteQueryModel(),
            label="SharePoint sites",
        )

    # end method definition

    def get_sharepoint_sites(self, query: M365SiteQueryModel | None = None) -> list[M365SiteResponseModel] | None:
        """Get the SharePoint sites that match a query.

        Args:
            query (M365SiteQueryModel | None, optional):
                The search term, root_sites_only, properties and limit. Defaults to None (all sites).

        Returns:
            list[M365SiteResponseModel] | None:
                The sites, or None if the request fails.

        """

        sites = self.iter_sharepoint_sites(query=query)
        result = list(sites)

        return None if sites.failed else result

    # end method definition

    def get_sharepoint_root_sites(self) -> list[M365SiteResponseModel] | None:
        """Get the root sites of all SharePoint site collections.

        Returns:
            list[M365SiteResponseModel] | None:
                The root sites (with site_collection and web_url), or None if the request fails.

        """

        return self.get_sharepoint_sites(
            query=M365SiteQueryModel(root_sites_only=True, select=["id", "siteCollection", "webUrl"]),
        )

    # end method definition

    def get_sharepoint_site(self, site_id: str) -> M365SiteResponseModel | None:
        """Get a SharePoint site by its ID.

        Args:
            site_id (str):
                The ID of the site: '<host name>,<site collection ID>,<web ID>'.

        Returns:
            M365SiteResponseModel | None:
                The site, or None if it doesn't exist or the request fails.

        """

        return self._get_entity(
            url=self.config()["sitesUrl"] + "/" + site_id,
            model=M365SiteResponseModel,
            label="SharePoint site with ID -> '{}'".format(site_id),
        )

    # end method definition

    def get_sharepoint_site_by_name(self, site_name: str) -> M365SiteResponseModel | None:
        """Get a SharePoint site by its name (title).

        Args:
            site_name (str):
                The title (display name) of the site.

        Returns:
            M365SiteResponseModel | None:
                The site with exactly this title, or None if there is none or the request fails.

        """

        sites = self.get_sharepoint_sites(query=M365SiteQueryModel(search=site_name))

        return next((site for site in sites or [] if site.display_name == site_name), None)

    # end method definition

    def get_sharepoint_site_for_group(self, group_id: str) -> M365SiteResponseModel | None:
        """Get the SharePoint (team) site of a M365 group.

        Args:
            group_id (str):
                The ID of the group.

        Returns:
            M365SiteResponseModel | None:
                The site, or None if the group has no site or the request fails.

        """

        return self._get_entity(
            url=self.config()["groupsUrl"] + "/" + group_id + "/sites/root",
            model=M365SiteResponseModel,
            label="SharePoint site for group with ID -> '{}'".format(group_id),
        )

    # end method definition

    def get_sharepoint_site_drive(self, site_id: str) -> M365DriveResponseModel | None:
        """Get the default document library (drive) of a SharePoint site.

        Args:
            site_id (str):
                The ID of the site.

        Returns:
            M365DriveResponseModel | None:
                The drive, or None if the request fails.

        """

        return self._get_entity(
            url=self.config()["sitesUrl"] + "/" + site_id + "/drive",
            model=M365DriveResponseModel,
            label="drive for SharePoint site with ID -> '{}'".format(site_id),
        )

    # end method definition

    def get_sharepoint_pages(self, site_id: str) -> list[M365SitePageResponseModel] | None:
        """Get the pages of a SharePoint site.

        Args:
            site_id (str):
                The ID of the site.

        Returns:
            list[M365SitePageResponseModel] | None:
                The pages, or None if the request fails.

        """

        pages = self._iter_collection(
            url=self.config()["sitesUrl"] + "/" + str(site_id) + "/pages",
            model=M365SitePageResponseModel,
            query=M365QueryModel(),
            label="pages of SharePoint site with ID -> '{}'".format(site_id),
        )
        result = list(pages)

        return None if pages.failed else result

    # end method definition

    def get_sharepoint_page(self, site_id: str, page_id: str) -> M365SitePageResponseModel | None:
        """Get a page of a SharePoint site.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.

        Returns:
            M365SitePageResponseModel | None:
                The page, or None if it doesn't exist or the request fails.

        """

        return self._get_entity(
            url=self.config()["sitesUrl"] + "/" + site_id + "/pages/" + page_id,
            model=M365SitePageResponseModel,
            label="SharePoint page -> '{}' for site -> '{}'".format(page_id, site_id),
        )

    # end method definition

    def add_sharepoint_page(
        self, site_id: str, page_name: str, publish: bool = True
    ) -> M365SitePageResponseModel | None:
        """Add a new page to a SharePoint site.

        Args:
            site_id (str):
                The ID of the site.
            page_name (str):
                The name (title) of the page - the file name is the name with ".aspx".
            publish (bool, optional):
                Whether the page should be published. Defaults to True.

        Returns:
            M365SitePageResponseModel | None:
                The new page, or None if the request fails.

        """

        payload = {
            "@odata.type": "#microsoft.graph.sitePage",
            "name": page_name + ".aspx",
            "title": page_name,
            "publishingState": {
                "level": "published",
            },
        }

        page = self._get_entity(
            url=self.config()["sitesUrl"] + "/" + site_id + "/pages",
            model=M365SitePageResponseModel,
            label="SharePoint page -> '{}' in SharePoint site -> '{}'".format(page_name, site_id),
            method="POST",
            json_data=payload,
        )

        # Publish the page if requested:
        if page and page.id and publish:
            self.publish_sharepoint_page(site_id=site_id, page_id=page.id)

        return page

    # end method definition

    def publish_sharepoint_page(self, site_id: str, page_id: str) -> bool:
        """Publish a page of a SharePoint site.

        Args:
            site_id (str):
                The ID of the SharePoint site the page should be published on.
            page_id (str):
                The ID of the page to be published.

        Returns:
            bool:
                True = Success, False = Error.

        """

        request_url = (
            self.config()["sitesUrl"] + "/" + site_id + "/pages/" + page_id + "/microsoft.graph.sitePage/publish"
        )

        request_header = self.request_header()

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot publish SharePoint page -> '{}' on SharePoint site -> '{}'".format(
                page_id,
                site_id,
            ),
            parse_request_response=False,
        )

        return bool(response) and bool(response.ok)

    # end method definition

    def get_sharepoint_sections(
        self,
        site_id: str,
        page_id: str,
        section_type: str = "horizontalSections",
        show_error: bool = True,
    ) -> list[M365PageSectionResponseModel] | None:
        """Get the sections of a SharePoint page.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            section_type (str, optional):
                "horizontalSections" (note the plural!) or "verticalSection" (note the singular - a page has at
                most one vertical section). Defaults to "horizontalSections".
            show_error (bool, optional):
                Whether an error should be logged if the request fails. Defaults to True.

        Returns:
            list[M365PageSectionResponseModel] | None:
                The sections (an empty list if the page has no vertical section), or None if the request of the
                horizontal sections fails.

        """

        request_url = (
            self.config()["sitesUrl"] + "/" + site_id + "/pages/" + page_id + "/microsoft.graph.sitePage/canvasLayout/"
        )

        if section_type != "horizontalSections":
            # The vertical section is a single entity:
            section = self._get_entity(
                url=request_url + section_type,
                model=M365PageSectionResponseModel,
                label="vertical section of SharePoint page -> '{}' of site -> '{}'".format(page_id, site_id),
                show_error=show_error,
            )
            return [section] if section else []

        sections = self._iter_collection(
            url=request_url + section_type,
            model=M365PageSectionResponseModel,
            query=M365QueryModel(),
            label="sections of SharePoint page -> '{}' of site -> '{}'".format(page_id, site_id),
            show_error=show_error,
        )
        result = list(sections)

        return None if sections.failed else result

    # end method definition

    def get_sharepoint_section(
        self,
        site_id: str,
        page_id: str,
        section_type: str = "horizontalSections",
        section_id: int | str = 1,
        show_error: bool = True,
    ) -> M365PageSectionResponseModel | None:
        """Get a section of a SharePoint page.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            section_type (str, optional):
                "horizontalSections" (note the plural!) or "verticalSection" (note the singular!).
                Defaults to "horizontalSections".
            section_id (int | str, optional):
                The ID of the section (1, 2, 3, ...). Only relevant for horizontal sections. Defaults to 1.
            show_error (bool, optional):
                Whether an error should be logged if the section is not found. Defaults to True.

        Returns:
            M365PageSectionResponseModel | None:
                The section, or None if it doesn't exist or the request fails.

        """

        request_url = (
            self.config()["sitesUrl"]
            + "/"
            + site_id
            + "/pages/"
            + page_id
            + "/microsoft.graph.sitePage/canvasLayout/"
            + section_type
        )
        if section_type == "horizontalSections":
            request_url += "/" + str(section_id)

        return self._get_entity(
            url=request_url,
            model=M365PageSectionResponseModel,
            label="section -> {} of SharePoint page -> '{}' of site -> '{}'".format(section_id, page_id, site_id),
            show_error=show_error,
        )

    # end method definition

    def add_sharepoint_section(
        self,
        site_id: str,
        page_id: str,
        section_type: str = "horizontalSections",
        section_id: int | str = 1,
        columns: str = "oneColumn",
        emphasis: str = "none",
        republish: bool = True,
    ) -> M365PageSectionResponseModel | None:
        """Create a section (horizontal or vertical) on a SharePoint page.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            section_type (str, optional):
                "horizontalSections" (note the plural!) or "verticalSection" (note the singular!).
                Defaults to "horizontalSections".
            section_id (int | str, optional):
                The ID of the section (1, 2, 3, ...). Only relevant for horizontal sections. Defaults to 1.
            columns (str, optional):
                "fullWidth", "oneColumn" (default), "twoColumns" or "threeColumns".
            emphasis (str, optional):
                "none" (default), "neutral", "soft" or "strong".
            republish (bool, optional):
                If True, the page is republished to make the section active. Defaults to True.

        Returns:
            M365PageSectionResponseModel | None:
                The new section, or None if the request fails.

        """

        request_url = (
            self.config()["sitesUrl"]
            + "/"
            + site_id
            + "/pages/"
            + page_id
            + "/microsoft.graph.sitePage/canvasLayout/"
            + section_type
        )

        payload = {
            "@odata.type": "#microsoft.graph.{}".format(
                section_type.rstrip("s"),
            ),
        }
        if section_type == "horizontalSections":
            payload["layout"] = columns
            payload["emphasis"] = emphasis
            payload["id"] = str(section_id)

        section = self._get_entity(
            url=request_url,
            model=M365PageSectionResponseModel,
            label="SharePoint section of type -> '{}' ({}) on page -> '{}' in site -> '{}'".format(
                section_type, columns, page_id, site_id
            ),
            method="POST",
            json_data=payload,
        )

        # Make the section active:
        if section and republish:
            self.publish_sharepoint_page(site_id=site_id, page_id=page_id)

        return section

    # end method definition

    def delete_sharepoint_section(
        self,
        site_id: str,
        page_id: str,
        section_type: str = "horizontalSections",
        section_id: int | str = 1,
    ) -> bool:
        """Delete a section (horizontal or vertical) of a SharePoint page.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            section_type (str, optional):
                "horizontalSections" (note the plural!) or "verticalSection" (note the singular!).
                Defaults to "horizontalSections".
            section_id (int | str, optional):
                The ID of the section (1, 2, 3, ...). Only relevant for horizontal sections. Defaults to 1.

        Returns:
            bool:
                True if the section has been deleted, False otherwise.

        """

        request_url = (
            self.config()["sitesUrl"]
            + "/"
            + site_id
            + "/pages/"
            + page_id
            + "/microsoft.graph.sitePage/canvasLayout/"
            + section_type
        )
        if section_type == "horizontalSections":
            request_url += "/" + str(section_id)

        response = self.do_request(
            url=request_url,
            method="DELETE",
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete SharePoint section of type -> '{}' on SharePoint page -> '{}' in Sharepoint site -> '{}'".format(
                section_type,
                page_id,
                site_id,
            ),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def get_sharepoint_webparts(
        self,
        site_id: str,
        page_id: str,
        section_type: str | None = None,
        section_id: str | int = 1,
        column_id: int | str = 1,
    ) -> list[M365WebPartResponseModel] | None:
        """Get the web parts of a SharePoint page - all of them or the ones of a section.

        OpenText web part type IDs:
            Content Browser: 'cecfdba4-2e82-4538-9436-dbd1c4c01a80'
            Related Workspaces: 'e24d7154-4554-4db6-a44f-d306b6b3a5d4'
            Team members of Workspace: '635a2800-8833-410d-b1f1-f209b28ea2ad'

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            section_type (str | None, optional):
                "horizontalSections" (note the plural!) or "verticalSection" (note the singular!).
                Defaults to None (all web parts of the page).
            section_id (str | int, optional):
                The ID of the section (1, 2, 3, ...). Only relevant for horizontal sections. Defaults to 1.
            column_id (int | str, optional):
                The column of the horizontal section. Defaults to 1.

        Returns:
            list[M365WebPartResponseModel] | None:
                The web parts (web_part_type, data), or None if the request fails.

        """

        request_url = self.config()["sitesUrl"] + "/" + site_id + "/pages/" + page_id + "/microsoft.graph.sitePage"
        if section_type:
            request_url += "/canvasLayout/" + section_type
        if section_type == "horizontalSections":
            request_url += "/" + str(section_id)
            request_url += "/columns/" + str(column_id)
        request_url += "/webparts"

        webparts = self._iter_collection(
            url=request_url,
            model=M365WebPartResponseModel,
            query=M365QueryModel(),
            label="webparts for page -> '{}' of SharePoint site -> '{}'".format(page_id, site_id),
        )
        result = list(webparts)

        return None if webparts.failed else result

    # end method definition

    def get_sharepoint_webpart(self, site_id: str, page_id: str, webpart_id: str) -> M365WebPartResponseModel | None:
        """Get a web part of a SharePoint page.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            webpart_id (str):
                The ID of the web part.

        Returns:
            M365WebPartResponseModel | None:
                The web part, or None if it doesn't exist or the request fails.

        """

        return self._get_entity(
            url=self.config()["sitesUrl"]
            + "/"
            + site_id
            + "/pages/"
            + page_id
            + "/microsoft.graph.sitePage/webparts/"
            + webpart_id,
            model=M365WebPartResponseModel,
            label="SharePoint webpart -> '{}' on page -> '{}' in site -> '{}'".format(webpart_id, page_id, site_id),
        )

    # end method definition

    def add_sharepoint_webpart(
        self,
        site_id: str,
        page_id: str,
        webpart_type_id: str,
        create_data: dict,
        section_type: str = "horizontalSections",
        section_id: int | str = 1,
        column_id: int | str = 1,
        republish: bool = True,
    ) -> M365WebPartResponseModel | None:
        """Create a (standard) web part on a SharePoint page.

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            webpart_type_id (str):
                The ID of the web part type, e.g.
                Content Browser: 'cecfdba4-2e82-4538-9436-dbd1c4c01a80'
                Related Workspaces: 'e24d7154-4554-4db6-a44f-d306b6b3a5d4'
                Team members of Workspace: '635a2800-8833-410d-b1f1-f209b28ea2ad'
            create_data (dict):
                The "data" structure of the web part (title, description, properties, ...).
            section_type (str, optional):
                "horizontalSections" (note the plural!) or "verticalSection" (note the singular!).
                Defaults to "horizontalSections".
            section_id (str | int, optional):
                The ID of the section (1, 2, 3, ...). Only relevant for horizontal sections. Defaults to 1.
            column_id (int | str, optional):
                The column of the horizontal section. Defaults to 1.
            republish (bool, optional):
                If True, the page is republished to make the web part active. Defaults to True.

        Returns:
            M365WebPartResponseModel | None:
                The new web part, or None if the request fails.

        """

        request_url = (
            self.config()["sitesUrl"]
            + "/"
            + site_id
            + "/pages/"
            + page_id
            + "/microsoft.graph.sitePage/canvasLayout/"
            + section_type
        )
        if section_type == "horizontalSections":
            request_url += "/" + str(section_id)
            request_url += "/columns/" + str(column_id)
        request_url += "/webparts"

        payload = {
            "@odata.type": "#microsoft.graph.standardWebPart",  # this is mandatory!
            "webPartType": webpart_type_id,  # this is mandatory!
            "data": create_data,
        }

        webpart = self._get_entity(
            url=request_url,
            model=M365WebPartResponseModel,
            label="SharePoint webpart of type -> '{}' on page -> '{}'{} in site -> '{}'".format(
                webpart_type_id,
                page_id,
                " (horizontal section -> {}, column -> {})".format(section_id, column_id)
                if section_type == "horizontalSections"
                else " (vertical section)",
                site_id,
            ),
            method="POST",
            json_data=payload,
        )

        # Make the web part active:
        if webpart and republish:
            self.publish_sharepoint_page(site_id=site_id, page_id=page_id)

        return webpart

    # end method definition

    def update_sharepoint_webpart(
        self,
        site_id: str,
        page_id: str,
        webpart_id: str,
        update_data: dict,
        republish: bool = True,
    ) -> bool:
        """Update the data of a web part on a SharePoint page.

        The changes are merged into the current data of the web part (the changes take precedence).

        Args:
            site_id (str):
                The ID of the site.
            page_id (str):
                The ID of the page.
            webpart_id (str):
                The ID of the web part.
            update_data (dict):
                The changes of the "data" structure of the web part, e.g. {"properties": {"...": "..."}}.
            republish (bool, optional):
                If True, the page is republished to make the changes active. Defaults to True.

        Returns:
            bool:
                True if the web part has been updated, False otherwise.

        """

        def deep_merge(source: dict, destination: dict) -> dict:
            """Recursively merge the source dictionary into the destination dictionary.

            Values of the destination take precedence.

            Args:
                source (dict):
                    The dictionary with the default values.
                destination (dict):
                    The dictionary with the values that take precedence.

            Returns:
                dict:
                    The merged dictionary.

            """

            for key, value in source.items():
                if isinstance(value, dict) and key in destination and isinstance(destination[key], dict):
                    destination[key] = deep_merge(value, destination[key])
                else:
                    destination.setdefault(key, value)
            return destination

        webpart = self.get_sharepoint_webpart(site_id=site_id, page_id=page_id, webpart_id=webpart_id)
        if not webpart:
            self.logger.error(
                "Cannot find web part for site ID -> '%s', page -> '%s', webpart ID -> '%s'!",
                site_id,
                page_id,
                webpart_id,
            )
            return False

        payload = {
            "@odata.type": webpart.odata_type,  # like "#microsoft.graph.standardWebPart" - this is mandatory!
            "webPartType": webpart.web_part_type,  # this is mandatory!
            "data": deep_merge(webpart.data or {}, update_data),  # update_data takes precedence
        }

        request_url = (
            self.config()["sitesUrl"]
            + "/"
            + site_id
            + "/pages/"
            + page_id
            + "/microsoft.graph.sitePage/webparts/"
            + webpart_id
        )

        response = self.do_request(
            url=request_url,
            method="PATCH",
            json_data=payload,
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Cannot update SharePoint webpart -> '{}' on SharePoint page -> '{}' for Sharepoint site -> '{}'".format(
                webpart_id,
                page_id,
                site_id,
            ),
            parse_request_response=False,
        )
        if response is None:
            return False

        # Make the changes active:
        if republish:
            self.publish_sharepoint_page(site_id=site_id, page_id=page_id)

        return True

    # end method definition

    def follow_sharepoint_site(
        self,
        site_id: str,
        username: str | None = None,
        user_id: str | None = None,
    ) -> bool:
        """Let a user follow a SharePoint site.

        The user's mySite (drive) needs to be provisioned first (see get_user_drive()).

        Args:
            site_id (str):
                The ID of the site.
            username (str | None, optional):
                The email (user principal name) of the user. Defaults to None.
            user_id (str | None, optional):
                The ID of the user (alternatively to username). Defaults to None.

        Returns:
            bool:
                True if the user follows the site, False otherwise.

        """

        if not user_id and not username:
            self.logger.error("No user given to follow SharePoint site. Provide the user ID or its email address!")
            return False

        if not user_id or not username:
            user = self.get_user(user_email=username, user_id=user_id)
            if user:
                user_id = user_id or user.id
                username = username or user.user_principal_name

        request_url = self.config()["usersUrl"] + "/" + str(user_id or username) + "/followedSites/add"

        payload = {
            "value": [{"id": site_id}],
        }

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            warning_message="Failed to follow SharePoint site -> '{}' as user -> '{}'".format(
                site_id,
                username or user_id,
            ),
            show_error=False,
            show_warning=True,
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - Container Type Methods
    #####################################################################

    def get_container_types(self) -> dict | None:
        """Get a list of container types in the tenant.

        Container types are managed via the beta endpoint. Non-administrator
        users see only container types they have a permission on. SharePoint
        Embedded Administrators and Global Administrators see every container
        type in the tenant.

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of container
                types, or None if the request fails.

        Example:
            {
                '@odata.context': 'https://graph.microsoft.com/beta/$metadata#storage/fileStorage/containerTypes',
                'value': [
                    {
                        'id': 'e2756c4d-fa33-4452-9c36-2325686e1082',
                        'displayName': 'My Container Type',
                        'owningAppId': 'd288ba5f-9313-4b38-b4a4-d7edcce089b0',
                        'billingClassification': 'standard',
                        'createdDateTime': '2024-01-15T10:00:00Z'
                    }
                ]
            }

        """

        request_url = self.config()["containerTypesUrl"]
        request_header = self.request_header()

        self.logger.debug(
            "Get SPE container types; calling -> %s",
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get SPE container types",
        )

    # end method definition

    def get_container_type(self, container_type_id: str) -> dict | None:
        """Get a specific container type by its ID.

        Args:
            container_type_id (str):
                The ID of the container type.

        Returns:
            dict | None:
                The container type data or None if the request fails.

        Example:
            {
                '@odata.context': 'https://graph.microsoft.com/beta/$metadata#storage/fileStorage/containerTypes/$entity',
                'id': 'e2756c4d-fa33-4452-9c36-2325686e1082',
                'displayName': 'My Container Type',
                'owningAppId': 'd288ba5f-9313-4b38-b4a4-d7edcce089b0',
                'billingClassification': 'standard',
                'createdDateTime': '2024-01-15T10:00:00Z'
            }

        """

        request_url = self.config()["containerTypesUrl"] + "/" + container_type_id
        request_header = self.request_header()

        self.logger.debug(
            "Get SPE container type with ID -> %s; calling -> %s",
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get SPE container type with ID -> {}".format(
                container_type_id,
            ),
        )

    # end method definition

    def add_container_type(
        self,
        name: str,
        owning_app_id: str,
        billing_classification: Literal["trial", "standard", "directToCustomer"] = "trial",
        settings: dict | None = None,
    ) -> dict | None:
        """Create a new container type.

        The calling user must be a non-guest member of the owning tenant.
        The calling user is automatically assigned as an owner of the new
        container type. Requires the FileStorageContainerType.Manage.All
        delegated permission.

        Container type settings control platform-level features for all
        containers of this type. These settings are managed via the beta
        API endpoint.

        Args:
            name (str):
                A user-friendly name for the container type.
            owning_app_id (str):
                The application ID of the owning app registration.
            billing_classification (Literal["trial", "standard", "directToCustomer"], optional):
                The billing classification. Valid values are "trial",
                "standard", or "directToCustomer". Defaults to "trial".

                **Important**: Once a container type is created, its billing
                model cannot be changed — create a new container type to
                switch billing models.

                Billing Model Details:

                - ``trial``: Trial billing model for testing and evaluation.
                - ``standard``: Best for ISVs where you want to centralize
                  and own all costs. Also suited for enterprises that have
                  many departments and need to charge back costs to them.
                - ``directToCustomer``: The customer pays for SPE Containers
                  and consumption directly.
            settings (dict | None, optional):
                Optional settings for the container type. Supported keys:

                - ``isSearchEnabled`` (bool): Whether search is enabled for
                  containers of this type. When True, content in containers
                  is indexed and searchable. Defaults to False.
                - ``isDiscoverabilityEnabled`` (bool): Whether items from
                  containers are surfaced in experiences such as My Activity
                  or Microsoft 365 search results.
                - ``isItemVersioningEnabled`` (bool): Whether versioning is
                  enabled for items in containers of this type.
                - ``itemMajorVersionLimit`` (int): Maximum number of major
                  versions. Requires ``isItemVersioningEnabled`` to be True.
                - ``isSharingRestricted`` (bool): When True, only managers
                  and owners can share files in the container.
                - ``sharingCapability`` (str): Sharing capabilities permitted
                  for containers. Possible values: "disabled",
                  "externalUserSharingOnly", "externalUserAndGuestSharing",
                  "existingExternalUserSharingOnly".
                - ``maxStoragePerContainerInBytes`` (int): Maximum storage
                  size per container in bytes. Only applied at container
                  creation time; changing this later does not affect
                  existing containers.
                - ``urlTemplate`` (str): URL pattern used to redirect files
                  opened from the container.
                - ``agent`` (dict): Agent (Copilot) settings. Use
                  ``{"isAgentContainerDefault": True}`` to enable Copilot
                  agent integration for containers of this type.
                - ``consumingTenantOverridables`` (str): Comma-separated
                  list of settings that consuming tenants can override.
                  Possible values: "urlTemplate",
                  "isDiscoverabilityEnabled", "isSearchEnabled",
                  "isItemVersioningEnabled", "itemMajorVersionLimit",
                  "maxStoragePerContainerInBytes".

        Returns:
            dict | None:
                The created container type data or None if the request fails.

        Example:
            {
                'id': 'e2756c4d-fa33-4452-9c36-2325686e1082',
                'displayName': 'My Container Type',
                'owningAppId': 'd288ba5f-9313-4b38-b4a4-d7edcce089b0',
                'billingClassification': 'trial',
                'createdDateTime': '2024-01-15T10:00:00Z'
            }

            Example settings to enable search, Copilot, and versioning:

            {
                'isSearchEnabled': True,
                'isDiscoverabilityEnabled': True,
                'isItemVersioningEnabled': True,
                'itemMajorVersionLimit': 50,
                'agent': {
                    'isAgentContainerDefault': True
                }
            }

        """

        request_url = self.config()["containerTypesUrl"]
        request_header = self.request_header()

        post_body = {
            "name": name,
            "owningAppId": owning_app_id,
            "billingClassification": billing_classification,
        }
        if settings:
            post_body["settings"] = settings

        self.logger.debug(
            "Create SPE container type -> '%s' for app -> %s; calling -> %s",
            name,
            owning_app_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create SPE container type -> '{}'".format(name),
        )

    # end method definition

    def update_container_type(
        self,
        container_type_id: str,
        display_name: str | None = None,
        settings: dict | None = None,
    ) -> dict | None:
        """Update an existing container type.

        Updating settings on a container type may take up to 24 hours
        for the new values to be replicated on all consuming tenants.
        If a consuming tenant applied overrides on container type settings,
        the new values are not applied and the overrides remain in place.

        Args:
            container_type_id (str):
                The ID of the container type to update.
            display_name (str | None, optional):
                The new display name for the container type.
            settings (dict | None, optional):
                The updated settings for the container type. See
                ``add_container_type()`` for the full list of supported
                settings keys (``isSearchEnabled``, ``isDiscoverabilityEnabled``,
                ``agent``, ``isItemVersioningEnabled``, etc.).

        Returns:
            dict | None:
                The updated container type data or None if the request fails.

        """

        request_url = self.config()["containerTypesUrl"] + "/" + container_type_id
        request_header = self.request_header()

        patch_body = {}
        if display_name:
            patch_body["displayName"] = display_name
        if settings:
            patch_body["settings"] = settings

        self.logger.debug(
            "Update SPE container type with ID -> %s; calling -> %s",
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update SPE container type with ID -> {}".format(
                container_type_id,
            ),
        )

    # end method definition

    def delete_container_type(self, container_type_id: str) -> dict | None:
        """Delete a trial container type.

        Only trial container types can be deleted. Before deleting a container
        type, all containers of that type must be removed, including from
        the deleted container collection.

        Args:
            container_type_id (str):
                The ID of the container type to delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["containerTypesUrl"] + "/" + container_type_id
        request_header = self.request_header()

        self.logger.debug(
            "Delete SPE container type with ID -> %s; calling -> %s",
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete SPE container type with ID -> {}".format(
                container_type_id,
            ),
        )

    # end method definition

    def register_container_type(
        self,
        container_type_id: str,
        application_permissions: list | None = None,
        delegated_permissions: list | None = None,
    ) -> dict | None:
        """Register a container type in a consuming tenant.

        The owning application defines the permissions for the container type.
        This step is required before containers of this type can be created
        or accessed in the consuming tenant.

        Args:
            container_type_id (str):
                The ID of the container type to register.
            application_permissions (list | None, optional):
                A list of application permission strings (e.g. ["full", "readContent"]).
            delegated_permissions (list | None, optional):
                A list of delegated permission strings.

        Returns:
            dict | None:
                The registration response or None if the request fails.

        """

        request_url = self.config()["containerTypesUrl"] + "/" + container_type_id + "/registrations"
        request_header = self.request_header()

        post_body = {}
        if application_permissions:
            post_body["applicationPermissions"] = application_permissions
        if delegated_permissions:
            post_body["delegatedPermissions"] = delegated_permissions

        self.logger.debug(
            "Register SPE container type with ID -> %s; calling -> %s",
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to register SPE container type with ID -> {}".format(
                container_type_id,
            ),
        )

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - File Storage Container Methods
    #####################################################################

    def get_containers(
        self,
        container_type_id: str,
        filter_expression: str | None = None,
    ) -> dict | None:
        """Get a list of file storage containers for a given container type.

        The containerTypeId filter parameter is required by the Graph API.

        Args:
            container_type_id (str):
                The ID of the container type to filter by (required).
            filter_expression (str | None, optional):
                Additional OData filter expression to combine with the
                required containerTypeId filter (e.g.
                "viewpoint/effectiveRole eq 'principalOwner'").

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of
                containers, or None if the request fails.

        Example:
            {
                '@odata.context': 'https://graph.microsoft.com/v1.0/storage/fileStorage/containers',
                '@odata.count': 1,
                'value': [
                    {
                        'id': 'b!ISJs1WRro0y0EWgkUYcktDa0mE8zSlFEqFzqRn70Zwp1CEtDEBZgQICPkRbil_5Z',
                        'displayName': 'My File Storage Container',
                        'containerTypeId': 'e2756c4d-fa33-4452-9c36-2325686e1082',
                        'createdDateTime': '2021-11-24T15:41:52.347Z'
                    }
                ]
            }

        """

        filter_value = "containerTypeId eq {}".format(container_type_id)
        if filter_expression:
            filter_value += " and " + filter_expression

        query = {"$filter": filter_value}
        encoded_query = urllib.parse.urlencode(query, doseq=True)
        request_url = self.config()["fileStorageContainersUrl"] + "?" + encoded_query

        request_header = self.request_header()

        self.logger.debug(
            "Get SPE containers for container type -> %s; calling -> %s",
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get SPE containers for container type -> {}".format(
                container_type_id,
            ),
        )

    # end method definition

    def get_container(self, container_id: str) -> dict | None:
        """Get a specific file storage container by its ID.

        Args:
            container_id (str):
                The ID of the file storage container.

        Returns:
            dict | None:
                The container data or None if the request fails.

        Example:
            {
                '@odata.type': '#microsoft.graph.fileStorageContainer',
                'id': 'b!ISJs1WRro0y0EWgkUYcktDa0mE8zSlFEqFzqRn70Zwp1CEtDEBZgQICPkRbil_5Z',
                'displayName': 'My File Storage Container',
                'description': 'Description of My Application Storage Container',
                'containerTypeId': 'e2756c4d-fa33-4452-9c36-2325686e1082',
                'status': 'active',
                'createdDateTime': '2021-11-24T15:41:52.347Z'
            }

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id
        request_header = self.request_header()

        self.logger.debug(
            "Get SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def add_container(
        self,
        display_name: str,
        container_type_id: str,
        description: str = "",
        settings: dict | None = None,
    ) -> dict | None:
        """Create a new file storage container.

        The container type identified by containerTypeId must be registered
        in the tenant. For delegated calls, the calling user is set as the
        owner of the container. Newly created containers have status "inactive"
        and must be activated within 24 hours or they are automatically deleted.

        Note: Platform-level features like Search, Copilot, Discoverability,
        and Sharing are controlled at the **container type** level (see
        ``add_container_type()`` and ``update_container_type()``). The
        container-level settings below only control OCR and versioning
        overrides.

        Args:
            display_name (str):
                The display name of the container.
            container_type_id (str):
                The container type ID for the new container.
            description (str, optional):
                A user-visible description of the container.
            settings (dict | None, optional):
                Optional container-level settings. Supported keys:

                - ``isOcrEnabled`` (bool): Whether Optical Character
                  Recognition (OCR) is enabled for this container. When
                  True, OCR extraction is performed for new and updated
                  documents of supported types, making extracted text
                  searchable. Defaults to False.
                - ``isItemVersioningEnabled`` (bool): Whether versioning
                  is enabled for items in this container. Overrides the
                  container type setting if the container type allows it.
                - ``itemMajorVersionLimit`` (int): Maximum number of major
                  versions for items in this container.

        Returns:
            dict | None:
                The created container data or None if the request fails.

        Example:
            {
                'id': 'b!ISJs1WRro0y0EWgkUYcktDa0mE8zSlFEqFzqRn70Zwp1CEtDEBZgQICPkRbil_5Z',
                'displayName': 'My Application Storage Container',
                'description': 'Description of My Application Storage Container',
                'containerTypeId': '91710488-5756-407f-9046-fbe5f0b4de73',
                'status': 'inactive',
                'createdDateTime': '2021-11-24T15:41:52.347Z',
                'settings': {
                    'isOcrEnabled': True,
                    'isItemVersioningEnabled': True,
                    'itemMajorVersionLimit': 50
                }
            }

        """

        request_url = self.config()["fileStorageContainersUrl"]
        request_header = self.request_header()

        post_body = {
            "displayName": display_name,
            "containerTypeId": container_type_id,
        }
        if description:
            post_body["description"] = description
        if settings:
            post_body["settings"] = settings

        self.logger.debug(
            "Create SPE container -> '%s' of type -> %s; calling -> %s",
            display_name,
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create SPE container -> '{}'".format(
                display_name,
            ),
        )

    # end method definition

    def update_container(
        self,
        container_id: str,
        display_name: str | None = None,
        description: str | None = None,
        settings: dict | None = None,
    ) -> dict | None:
        """Update an existing file storage container.

        Note: Platform-level features like Search, Copilot, Discoverability,
        and Sharing are controlled at the **container type** level (see
        ``add_container_type()`` and ``update_container_type()``). Only
        OCR and versioning settings can be changed at the container level.

        Args:
            container_id (str):
                The ID of the container to update.
            display_name (str | None, optional):
                The new display name for the container.
            description (str | None, optional):
                The new description for the container.
            settings (dict | None, optional):
                Updated container-level settings. Supported keys:

                - ``isOcrEnabled`` (bool): Enable or disable OCR for
                  this container.
                - ``isItemVersioningEnabled`` (bool): Enable or disable
                  versioning for items in this container.
                - ``itemMajorVersionLimit`` (int): Maximum number of
                  major versions.

        Returns:
            dict | None:
                The updated container data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id
        request_header = self.request_header()

        patch_body = {}
        if display_name is not None:
            patch_body["displayName"] = display_name
        if description is not None:
            patch_body["description"] = description
        if settings:
            patch_body["settings"] = settings

        self.logger.debug(
            "Update SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def delete_container(self, container_id: str) -> dict | None:
        """Delete (soft-delete) a file storage container.

        The container is moved to the deleted container collection and
        can be restored within the retention period.

        Args:
            container_id (str):
                The ID of the container to delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id
        request_header = self.request_header()

        self.logger.debug(
            "Delete SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def activate_container(self, container_id: str) -> dict | None:
        """Activate a newly created file storage container.

        Containers are created as inactive and require activation within
        24 hours. Inactive containers that are not activated are
        automatically deleted.

        Args:
            container_id (str):
                The ID of the container to activate.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/activate"
        request_header = self.request_header()

        self.logger.debug(
            "Activate SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to activate SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def restore_container(self, container_id: str) -> dict | None:
        """Restore a soft-deleted file storage container.

        Args:
            container_id (str):
                The ID of the deleted container to restore.

        Returns:
            dict | None:
                The restored container data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/restore"
        request_header = self.request_header()

        self.logger.debug(
            "Restore deleted SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to restore deleted SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def permanently_delete_container(self, container_id: str) -> dict | None:
        """Permanently delete a file storage container.

        This action is irreversible. The container and all its contents
        will be permanently removed.

        Args:
            container_id (str):
                The ID of the container to permanently delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permanentDelete"
        request_header = self.request_header()

        self.logger.debug(
            "Permanently delete SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to permanently delete SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def lock_container(self, container_id: str) -> dict | None:
        """Lock a file storage container.

        A locked container is set to read-only. No new content can be
        added and existing content cannot be modified.

        Args:
            container_id (str):
                The ID of the container to lock.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/lock"
        request_header = self.request_header()

        self.logger.debug(
            "Lock SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to lock SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def unlock_container(self, container_id: str) -> dict | None:
        """Unlock a locked file storage container.

        Removes the read-only lock from the container, allowing
        content modifications again.

        Args:
            container_id (str):
                The ID of the container to unlock.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/unlock"
        request_header = self.request_header()

        self.logger.debug(
            "Unlock SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to unlock SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - Container Permission Methods
    #####################################################################

    def get_container_permissions(self, container_id: str) -> dict | None:
        """List permissions on a file storage container.

        Args:
            container_id (str):
                The ID of the container.

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of
                permissions, or None if the request fails.

        Example:
            {
                '@odata.context': '...',
                'value': [
                    {
                        'id': 'cmVhZGVyX2...',
                        'roles': ['reader'],
                        'grantedToV2': {
                            'user': {
                                'id': 'user-id',
                                'displayName': 'John Doe'
                            }
                        }
                    }
                ]
            }

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permissions"
        request_header = self.request_header()

        self.logger.debug(
            "Get permissions for SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get permissions for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def get_container_permission(self, container_id: str, permission_id: str) -> dict | None:
        """Get a specific permission on a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            permission_id (str):
                The ID of the permission.

        Returns:
            dict | None:
                The permission data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permissions/" + permission_id
        request_header = self.request_header()

        self.logger.debug(
            "Get permission -> %s for SPE container with ID -> %s; calling -> %s",
            permission_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get permission -> {} for SPE container with ID -> {}".format(
                permission_id,
                container_id,
            ),
        )

    # end method definition

    def add_container_permission(
        self,
        container_id: str,
        user_id: str,
        role: str = "reader",
    ) -> dict | None:
        """Add a permission to a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            user_id (str):
                The M365 user ID to grant access to.
            role (str, optional):
                The role to assign. Valid values are "reader", "writer",
                "manager", or "owner". Defaults to "reader".

        Returns:
            dict | None:
                The created permission data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permissions"
        request_header = self.request_header()

        post_body = {
            "roles": [role],
            "grantedToV2": {
                "user": {
                    "userPrincipalName": user_id,
                },
            },
        }

        self.logger.debug(
            "Add permission (role -> '%s') for user -> %s on SPE container with ID -> %s; calling -> %s",
            role,
            user_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add permission for user -> {} on SPE container with ID -> {}".format(
                user_id,
                container_id,
            ),
        )

    # end method definition

    def update_container_permission(
        self,
        container_id: str,
        permission_id: str,
        role: str,
    ) -> dict | None:
        """Update a permission on a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            permission_id (str):
                The ID of the permission to update.
            role (str):
                The new role. Valid values are "reader", "writer",
                "manager", or "owner".

        Returns:
            dict | None:
                The updated permission data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permissions/" + permission_id
        request_header = self.request_header()

        patch_body = {
            "roles": [role],
        }

        self.logger.debug(
            "Update permission -> %s (new role -> '%s') on SPE container with ID -> %s; calling -> %s",
            permission_id,
            role,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update permission -> {} on SPE container with ID -> {}".format(
                permission_id,
                container_id,
            ),
        )

    # end method definition

    def delete_container_permission(self, container_id: str, permission_id: str) -> dict | None:
        """Delete a permission from a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            permission_id (str):
                The ID of the permission to delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permissions/" + permission_id
        request_header = self.request_header()

        self.logger.debug(
            "Delete permission -> %s from SPE container with ID -> %s; calling -> %s",
            permission_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete permission -> {} from SPE container with ID -> {}".format(
                permission_id,
                container_id,
            ),
        )

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - Container Custom Property Methods
    #####################################################################

    def get_container_custom_properties(self, container_id: str) -> dict | None:
        """List custom properties of a file storage container.

        Args:
            container_id (str):
                The ID of the container.

        Returns:
            dict | None:
                The custom properties dictionary or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/customProperties"
        request_header = self.request_header()

        self.logger.debug(
            "Get custom properties for SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get custom properties for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def add_container_custom_property(
        self,
        container_id: str,
        property_name: str,
        value: str,
        is_searchable: bool = False,
    ) -> dict | None:
        """Add a custom property to a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            property_name (str):
                The name (key) of the custom property.
            value (str):
                The value of the custom property.
            is_searchable (bool, optional):
                Whether the property should be searchable.
                Defaults to False.

        Returns:
            dict | None:
                The updated custom properties or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/customProperties"
        request_header = self.request_header()

        post_body = {
            property_name: {
                "value": value,
                "isSearchable": is_searchable,
            },
        }

        self.logger.debug(
            "Add custom property -> '%s' to SPE container with ID -> %s; calling -> %s",
            property_name,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add custom property -> '{}' to SPE container with ID -> {}".format(
                property_name,
                container_id,
            ),
        )

    # end method definition

    def update_container_custom_property(
        self,
        container_id: str,
        property_name: str,
        value: str,
        is_searchable: bool = False,
    ) -> dict | None:
        """Update a custom property on a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            property_name (str):
                The name (key) of the custom property.
            value (str):
                The new value of the custom property.
            is_searchable (bool, optional):
                Whether the property should be searchable.
                Defaults to False.

        Returns:
            dict | None:
                The updated custom properties or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/customProperties"
        request_header = self.request_header()

        patch_body = {
            property_name: {
                "value": value,
                "isSearchable": is_searchable,
            },
        }

        self.logger.debug(
            "Update custom property -> '%s' on SPE container with ID -> %s; calling -> %s",
            property_name,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update custom property -> '{}' on SPE container with ID -> {}".format(
                property_name,
                container_id,
            ),
        )

    # end method definition

    def delete_container_custom_property(
        self,
        container_id: str,
        property_name: str,
    ) -> dict | None:
        """Delete a custom property from a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            property_name (str):
                The name (key) of the custom property to delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = (
            self.config()["fileStorageContainersUrl"] + "/" + container_id + "/customProperties/" + property_name
        )
        request_header = self.request_header()

        self.logger.debug(
            "Delete custom property -> '%s' from SPE container with ID -> %s; calling -> %s",
            property_name,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete custom property -> '{}' from SPE container with ID -> {}".format(
                property_name,
                container_id,
            ),
        )

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - Container Column Methods
    #####################################################################

    def get_container_columns(self, container_id: str) -> dict | None:
        """List column definitions of a file storage container.

        Columns define custom structured metadata supported by the container.

        Args:
            container_id (str):
                The ID of the container.

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of
                column definitions, or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/columns"
        request_header = self.request_header()

        self.logger.debug(
            "Get columns for SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get columns for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def get_container_column(self, container_id: str, column_id: str) -> dict | None:
        """Get a specific column definition of a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            column_id (str):
                The ID of the column.

        Returns:
            dict | None:
                The column definition data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/columns/" + column_id
        request_header = self.request_header()

        self.logger.debug(
            "Get column -> %s for SPE container with ID -> %s; calling -> %s",
            column_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get column -> {} for SPE container with ID -> {}".format(
                column_id,
                container_id,
            ),
        )

    # end method definition

    def add_container_column(
        self,
        container_id: str,
        name: str,
        column_definition: dict | None = None,
    ) -> dict | None:
        """Create a column for a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            name (str):
                The name of the column.
            column_definition (dict | None, optional):
                The column definition body. If not provided, a basic text
                column is created. The dict should follow the Graph API
                columnDefinition resource schema (e.g. include "text",
                "number", "dateTime", "choice", etc.).

        Returns:
            dict | None:
                The created column definition or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/columns"
        request_header = self.request_header()

        post_body = column_definition or {}
        post_body["name"] = name
        if "text" not in post_body and not any(
            key in post_body for key in ("number", "dateTime", "choice", "boolean", "lookup", "personOrGroup")
        ):
            post_body["text"] = {}

        self.logger.debug(
            "Add column -> '%s' to SPE container with ID -> %s; calling -> %s",
            name,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add column -> '{}' to SPE container with ID -> {}".format(
                name,
                container_id,
            ),
        )

    # end method definition

    def update_container_column(
        self,
        container_id: str,
        column_id: str,
        column_definition: dict,
    ) -> dict | None:
        """Update a column definition of a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            column_id (str):
                The ID of the column to update.
            column_definition (dict):
                The updated column definition body following the Graph
                API columnDefinition resource schema.

        Returns:
            dict | None:
                The updated column definition or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/columns/" + column_id
        request_header = self.request_header()

        self.logger.debug(
            "Update column -> %s on SPE container with ID -> %s; calling -> %s",
            column_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=column_definition,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update column -> {} on SPE container with ID -> {}".format(
                column_id,
                container_id,
            ),
        )

    # end method definition

    def delete_container_column(self, container_id: str, column_id: str) -> dict | None:
        """Delete a column definition from a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            column_id (str):
                The ID of the column to delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/columns/" + column_id
        request_header = self.request_header()

        self.logger.debug(
            "Delete column -> %s from SPE container with ID -> %s; calling -> %s",
            column_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete column -> {} from SPE container with ID -> {}".format(
                column_id,
                container_id,
            ),
        )

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - Container Drive & Recycle Bin Methods
    #####################################################################

    def get_container_drive(self, container_id: str) -> dict | None:
        """Get the drive resource of a file storage container.

        The drive is the entry point for accessing files (driveItems)
        stored within the container using the standard OneDrive/SharePoint
        drive API.

        Args:
            container_id (str):
                The ID of the container.

        Returns:
            dict | None:
                The drive resource data or None if the request fails.

        Example:
            {
                'id': 'b!ISJs1WRro0y0EWgkUYcktDa0mE8zSlFEqFzqRn70Zwp1CEtDEBZgQICPkRbil_5Z',
                'driveType': 'documentLibrary',
                'name': 'My Application Storage Container',
                'webUrl': 'https://contoso.sharepoint.com/contentstorage/...',
                'owner': {...},
                'quota': {
                    'total': 27487790694400,
                    'used': 0,
                    'remaining': 27487790694400
                }
            }

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/drive"
        request_header = self.request_header()

        self.logger.debug(
            "Get drive for SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get drive for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def get_container_recycle_bin_items(self, container_id: str) -> dict | None:
        """List recycle bin items in a file storage container.

        Args:
            container_id (str):
                The ID of the container.

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of
                recycle bin items, or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/recycleBin/items"
        request_header = self.request_header()

        self.logger.debug(
            "Get recycle bin items for SPE container with ID -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get recycle bin items for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def restore_container_recycle_bin_items(
        self,
        container_id: str,
        item_ids: list,
    ) -> dict | None:
        """Restore recycle bin items in a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            item_ids (list):
                A list of recycle bin item IDs to restore.

        Returns:
            dict | None:
                The restored items data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/recycleBin/items/restore"
        request_header = self.request_header()

        post_body = {
            "ids": item_ids,
        }

        self.logger.debug(
            "Restore %d recycle bin item(s) for SPE container with ID -> %s; calling -> %s",
            len(item_ids),
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to restore recycle bin items for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def delete_container_recycle_bin_item(
        self,
        container_id: str,
        item_id: str,
    ) -> dict | None:
        """Permanently delete a recycle bin item from a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            item_id (str):
                The ID of the recycle bin item to permanently delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/recycleBin/items/" + item_id
        request_header = self.request_header()

        self.logger.debug(
            "Delete recycle bin item -> %s from SPE container with ID -> %s; calling -> %s",
            item_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete recycle bin item -> {} from SPE container with ID -> {}".format(
                item_id,
                container_id,
            ),
        )

    # end method definition

    def update_container_recycle_bin_settings(
        self,
        container_id: str,
        retention_period_days: int,
    ) -> dict | None:
        """Update recycle bin settings for a file storage container.

        Args:
            container_id (str):
                The ID of the container.
            retention_period_days (int):
                The number of days items are retained in the recycle bin
                before automatic permanent deletion.

        Returns:
            dict | None:
                The updated recycle bin settings or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/recycleBinSettings"
        request_header = self.request_header()

        patch_body = {
            "retentionPeriodInDays": retention_period_days,
        }

        self.logger.debug(
            "Update recycle bin settings (retention -> %d days) for SPE container with ID -> %s; calling -> %s",
            retention_period_days,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update recycle bin settings for SPE container with ID -> {}".format(
                container_id,
            ),
        )

    # end method definition

    #####################################################################
    # Drive Item Methods (SPE Containers, OneDrive, SharePoint Drives)
    #####################################################################

    def get_drive_items(
        self,
        drive_id: str,
        folder_path: str = "",
        select: str | None = None,
        filter_expression: str | None = None,
        order_by: str | None = None,
        limit: int | None = None,
    ) -> dict | None:
        """List items (files and folders) in the root or a specific folder of a drive.

        This method works with any drive — SPE container drives, OneDrive,
        or SharePoint document library drives. To get the drive ID for an
        SPE container, use ``get_container_drive()`` first:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            items = m365.get_drive_items(drive_id=drive_id)

        Args:
            drive_id (str):
                The ID of the drive. Obtain this from ``get_container_drive()``,
                ``get_user_drive()``, or the SharePoint site's drive.
            folder_path (str, optional):
                A path relative to the drive root (e.g. "Documents/Reports").
                If empty, lists items in the drive root. Use forward slashes.
            select (str | None, optional):
                Comma-separated list of fields to select
                (e.g. "id,name,size,lastModifiedDateTime").
            filter_expression (str | None, optional):
                OData filter expression (e.g. "file ne null" to list only files).
            order_by (str | None, optional):
                Field(s) to order results by (e.g. "name asc").
            limit (int | None, optional):
                Maximum number of items to return ($top).

        Returns:
            dict | None:
                A dictionary with a "value" key containing a list of driveItem
                resources, or None if the request fails.

        Example:
            {
                '@odata.context': '...',
                'value': [
                    {
                        'id': '01ABCDEF...',
                        'name': 'Report.pdf',
                        'size': 1048576,
                        'file': {'mimeType': 'application/pdf'},
                        'lastModifiedDateTime': '2024-03-15T10:30:00Z',
                        'createdBy': {'user': {'displayName': 'John Doe'}}
                    },
                    {
                        'id': '01GHIJKL...',
                        'name': 'Archive',
                        'folder': {'childCount': 5},
                        'lastModifiedDateTime': '2024-03-10T08:00:00Z'
                    }
                ]
            }

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id
        if folder_path:
            request_url += "/root:/" + quote(folder_path, safe="/") + ":/children"
        else:
            request_url += "/root/children"

        query = {}
        if select:
            query["$select"] = select
        if filter_expression:
            query["$filter"] = filter_expression
        if order_by:
            query["$orderby"] = order_by
        if limit:
            query["$top"] = limit

        if query:
            encoded_query = urllib.parse.urlencode(query, doseq=True)
            request_url += "?" + encoded_query

        request_header = self.request_header()

        self.logger.debug(
            "Get drive items for drive -> %s, path -> '%s'; calling -> %s",
            drive_id,
            folder_path or "/",
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get items for drive -> {} path -> '{}'".format(
                drive_id,
                folder_path or "/",
            ),
        )

    # end method definition

    def get_drive_item_children(
        self,
        drive_id: str,
        item_id: str,
        select: str | None = None,
        filter_expression: str | None = None,
        order_by: str | None = None,
        limit: int | None = None,
    ) -> dict | None:
        """List children of a specific folder (by item ID) in a drive.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the drive.
            item_id (str):
                The ID of the folder item to list children for.
            select (str | None, optional):
                Comma-separated list of fields to select.
            filter_expression (str | None, optional):
                OData filter expression.
            order_by (str | None, optional):
                Field(s) to order results by.
            limit (int | None, optional):
                Maximum number of items to return ($top).

        Returns:
            dict | None:
                A dictionary with a "value" key containing a list of driveItem
                resources (children), or None if the request fails.

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/children"

        query = {}
        if select:
            query["$select"] = select
        if filter_expression:
            query["$filter"] = filter_expression
        if order_by:
            query["$orderby"] = order_by
        if limit:
            query["$top"] = limit

        if query:
            encoded_query = urllib.parse.urlencode(query, doseq=True)
            request_url += "?" + encoded_query

        request_header = self.request_header()

        self.logger.debug(
            "Get children of item -> %s in drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get children of item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def get_drive_item(
        self,
        drive_id: str,
        item_id: str | None = None,
        item_path: str | None = None,
        select: str | None = None,
    ) -> dict | None:
        """Get metadata for a specific item (file or folder) in a drive.

        You can identify the item either by its ID or by its path relative
        to the drive root. Exactly one of ``item_id`` or ``item_path`` must
        be provided.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the drive.
            item_id (str | None, optional):
                The ID of the item. Provide either this or ``item_path``.
            item_path (str | None, optional):
                The path to the item relative to the drive root
                (e.g. "Documents/Report.pdf"). Provide either this or
                ``item_id``.
            select (str | None, optional):
                Comma-separated list of fields to select.

        Returns:
            dict | None:
                The driveItem resource data or None if the request fails.

        Example:
            {
                'id': '01ABCDEF...',
                'name': 'Report.pdf',
                'size': 1048576,
                'file': {'mimeType': 'application/pdf'},
                'lastModifiedDateTime': '2024-03-15T10:30:00Z',
                'webUrl': 'https://contoso.sharepoint.com/...',
                'parentReference': {
                    'driveId': '...',
                    'id': '...',
                    'path': '/drive/root:'
                },
                'createdBy': {'user': {'displayName': 'John Doe'}},
                'lastModifiedBy': {'user': {'displayName': 'John Doe'}}
            }

        """

        if not item_id and not item_path:
            self.logger.error("Either item_id or item_path must be provided!")
            return None

        request_url = self.config()["drivesUrl"] + "/" + drive_id
        if item_id:
            request_url += "/items/" + item_id
        else:
            request_url += "/root:/" + quote(item_path, safe="/")

        if select:
            query = {"$select": select}
            encoded_query = urllib.parse.urlencode(query, doseq=True)
            request_url += "?" + encoded_query

        request_header = self.request_header()

        self.logger.debug(
            "Get drive item (id -> %s, path -> '%s') in drive -> %s; calling -> %s",
            item_id or "N/A",
            item_path or "N/A",
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get item (id -> {}, path -> '{}') in drive -> {}".format(
                item_id or "N/A",
                item_path or "N/A",
                drive_id,
            ),
        )

    # end method definition

    def add_drive_folder(
        self,
        drive_id: str,
        folder_name: str,
        parent_item_id: str | None = None,
        parent_path: str | None = None,
        conflict_behavior: str = "rename",
    ) -> dict | None:
        """Create a new folder in a drive.

        The folder is created either under a specific parent item (by ID)
        or under a path relative to the drive root. If neither is provided,
        the folder is created in the drive root.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            folder = m365.add_drive_folder(drive_id=drive_id, folder_name="Reports")

        Args:
            drive_id (str):
                The ID of the drive.
            folder_name (str):
                The name of the new folder.
            parent_item_id (str | None, optional):
                The ID of the parent folder. If not provided and
                ``parent_path`` is also not provided, the folder is
                created in the drive root.
            parent_path (str | None, optional):
                The path of the parent folder relative to the drive root
                (e.g. "Documents/Archive"). Used if ``parent_item_id``
                is not provided.
            conflict_behavior (str, optional):
                Behavior when a folder with the same name already exists.
                Valid values: "rename" (default), "replace", "fail".

        Returns:
            dict | None:
                The created driveItem (folder) data or None if the request
                fails.

        Example:
            {
                'id': '01GHIJKL...',
                'name': 'Reports',
                'folder': {'childCount': 0},
                'createdDateTime': '2024-03-15T10:00:00Z',
                'parentReference': {
                    'driveId': '...',
                    'id': '...',
                    'path': '/drive/root:'
                }
            }

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id
        if parent_item_id:
            request_url += "/items/" + parent_item_id + "/children"
        elif parent_path:
            request_url += "/root:/" + quote(parent_path, safe="/") + ":/children"
        else:
            request_url += "/root/children"

        request_header = self.request_header()

        post_body = {
            "name": folder_name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": conflict_behavior,
        }

        self.logger.debug(
            "Create folder -> '%s' in drive -> %s (parent -> %s); calling -> %s",
            folder_name,
            drive_id,
            parent_item_id or parent_path or "root",
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create folder -> '{}' in drive -> {}".format(
                folder_name,
                drive_id,
            ),
        )

    # end method definition

    def upload_drive_item(
        self,
        drive_id: str,
        file_path: str,
        target_filename: str | None = None,
        parent_item_id: str | None = None,
        parent_path: str | None = None,
        conflict_behavior: str = "replace",
    ) -> dict | None:
        """Upload a small file (up to 4 MB) to a drive.

        For files larger than 4 MB, use ``upload_drive_item_session()`` instead.

        The file is uploaded to the drive root unless a parent folder is
        specified via ``parent_item_id`` or ``parent_path``.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            result = m365.upload_drive_item(
                drive_id=drive_id,
                file_path="/local/path/report.pdf",
            )

        Args:
            drive_id (str):
                The ID of the drive.
            file_path (str):
                The local file system path to the file to upload.
            target_filename (str | None, optional):
                The filename to use in the drive. If not provided, the
                local filename is used.
            parent_item_id (str | None, optional):
                The ID of the parent folder. If not provided and
                ``parent_path`` is also not provided, the file is
                uploaded to the drive root.
            parent_path (str | None, optional):
                The path of the parent folder relative to the drive root
                (e.g. "Documents/Reports").
            conflict_behavior (str, optional):
                Behavior when a file with the same name already exists.
                Valid values: "replace" (default), "rename", "fail".

        Returns:
            dict | None:
                The created/updated driveItem data or None if the request fails.

        Example:
            {
                'id': '01ABCDEF...',
                'name': 'report.pdf',
                'size': 1048576,
                'file': {'mimeType': 'application/pdf'},
                'createdDateTime': '2024-03-15T10:30:00Z',
                'webUrl': 'https://contoso.sharepoint.com/...'
            }

        """

        if not os.path.exists(file_path):
            self.logger.error("File -> %s does not exist!", file_path)
            return None

        file_size = os.path.getsize(file_path)
        if file_size > 4 * 1024 * 1024:
            self.logger.error(
                "File -> %s is too large (%d bytes) for simple upload. Use upload_drive_item_session() for files > 4 MB!",
                file_path,
                file_size,
            )
            return None

        filename = target_filename or os.path.basename(file_path)
        encoded_filename = quote(filename, safe="")

        request_url = self.config()["drivesUrl"] + "/" + drive_id
        if parent_item_id:
            request_url += "/items/" + parent_item_id + ":/" + encoded_filename + ":/content"
        elif parent_path:
            request_url += "/root:/" + quote(parent_path, safe="/") + "/" + encoded_filename + ":/content"
        else:
            request_url += "/root:/" + encoded_filename + ":/content"

        request_url += "?@microsoft.graph.conflictBehavior=" + conflict_behavior

        request_header = self.request_header(content_type="application/octet-stream")

        with open(file_path, "rb") as f:
            file_data = f.read()

        self.logger.debug(
            "Upload file -> '%s' (%d bytes) to drive -> %s; calling -> %s",
            filename,
            file_size,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PUT",
            headers=request_header,
            data=file_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to upload file -> '{}' to drive -> {}".format(
                filename,
                drive_id,
            ),
        )

    # end method definition

    def upload_drive_item_session(
        self,
        drive_id: str,
        file_path: str,
        target_filename: str | None = None,
        parent_item_id: str | None = None,
        parent_path: str | None = None,
        conflict_behavior: str = "replace",
        chunk_size: int = 10 * 1024 * 1024,
    ) -> dict | None:
        """Upload a large file (> 4 MB) to a drive using an upload session.

        This method handles the full upload session lifecycle: creates the
        session, uploads the file in chunks, and returns the completed
        driveItem. Suitable for files of any size.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            result = m365.upload_drive_item_session(
                drive_id=drive_id,
                file_path="/local/path/large-video.mp4",
                parent_path="Media",
            )

        Args:
            drive_id (str):
                The ID of the drive.
            file_path (str):
                The local file system path to the file to upload.
            target_filename (str | None, optional):
                The filename to use in the drive. If not provided, the
                local filename is used.
            parent_item_id (str | None, optional):
                The ID of the parent folder. If not provided and
                ``parent_path`` is also not provided, the file is
                uploaded to the drive root.
            parent_path (str | None, optional):
                The path of the parent folder relative to the drive root.
            conflict_behavior (str, optional):
                Behavior when a file with the same name already exists.
                Valid values: "replace" (default), "rename", "fail".
            chunk_size (int, optional):
                The size of each upload chunk in bytes. Must be a multiple
                of 320 KiB. Defaults to 10 MiB.

        Returns:
            dict | None:
                The created/updated driveItem data or None if the upload fails.

        """

        if not os.path.exists(file_path):
            self.logger.error("File -> %s does not exist!", file_path)
            return None

        filename = target_filename or os.path.basename(file_path)
        encoded_filename = quote(filename, safe="")
        file_size = os.path.getsize(file_path)

        # Step 1: Create the upload session
        request_url = self.config()["drivesUrl"] + "/" + drive_id
        if parent_item_id:
            request_url += "/items/" + parent_item_id + ":/" + encoded_filename + ":/createUploadSession"
        elif parent_path:
            request_url += "/root:/" + quote(parent_path, safe="/") + "/" + encoded_filename + ":/createUploadSession"
        else:
            request_url += "/root:/" + encoded_filename + ":/createUploadSession"

        request_header = self.request_header()

        session_body = {
            "item": {
                "@microsoft.graph.conflictBehavior": conflict_behavior,
                "name": filename,
            },
        }

        self.logger.debug(
            "Create upload session for file -> '%s' (%d bytes) in drive -> %s; calling -> %s",
            filename,
            file_size,
            drive_id,
            request_url,
        )

        session_response = self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=session_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create upload session for file -> '{}' in drive -> {}".format(
                filename,
                drive_id,
            ),
        )

        if not session_response or "uploadUrl" not in session_response:
            self.logger.error("Failed to obtain upload URL for file -> '%s'!", filename)
            return None

        upload_url = session_response["uploadUrl"]

        # Step 2: Upload file in chunks
        self.logger.debug(
            "Uploading file -> '%s' in chunks of %d bytes...",
            filename,
            chunk_size,
        )

        result = None
        with open(file_path, "rb") as f:
            offset = 0
            while offset < file_size:
                chunk_data = f.read(chunk_size)
                chunk_end = offset + len(chunk_data) - 1

                chunk_header = {
                    "Content-Length": str(len(chunk_data)),
                    "Content-Range": "bytes {}-{}/{}".format(offset, chunk_end, file_size),
                }

                try:
                    response = self._request_session.put(
                        url=upload_url,
                        data=chunk_data,
                        headers=chunk_header,
                        timeout=REQUEST_TIMEOUT,
                    )
                except requests.exceptions.RequestException as e:
                    self.logger.error(
                        "Upload session request failed for file -> '%s'; error -> %s",
                        filename,
                        str(e),
                    )
                    return None

                if response.status_code in [200, 201]:
                    # Upload complete — final response contains the driveItem
                    result = self.parse_request_response(response)
                    break
                if response.status_code == 202:
                    # Chunk accepted, continue uploading
                    offset += len(chunk_data)
                    continue
                self.logger.error(
                    "Upload chunk failed for file -> '%s'; status -> %s; error -> %s",
                    filename,
                    response.status_code,
                    response.text,
                )
                return None

        if result:
            self.logger.debug("Successfully uploaded file -> '%s' to drive -> %s.", filename, drive_id)

        return result

    # end method definition

    def download_drive_item(
        self,
        drive_id: str,
        target_path: str,
        item_id: str | None = None,
        item_path: str | None = None,
    ) -> str | None:
        """Download a file from a drive to the local file system.

        You can identify the file either by its item ID or by its path
        relative to the drive root. Exactly one of ``item_id`` or
        ``item_path`` must be provided.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            local_file = m365.download_drive_item(
                drive_id=drive_id,
                item_path="Documents/Report.pdf",
                target_path="/tmp/Report.pdf",
            )

        Args:
            drive_id (str):
                The ID of the drive.
            target_path (str):
                The local file system path where the file should be saved.
            item_id (str | None, optional):
                The ID of the file item. Provide either this or ``item_path``.
            item_path (str | None, optional):
                The path to the file relative to the drive root.
                Provide either this or ``item_id``.

        Returns:
            str | None:
                The local file path where the file was saved, or None if
                the download fails.

        """

        if not item_id and not item_path:
            self.logger.error("Either item_id or item_path must be provided!")
            return None

        request_url = self.config()["drivesUrl"] + "/" + drive_id
        if item_id:
            request_url += "/items/" + item_id + "/content"
        else:
            request_url += "/root:/" + quote(item_path, safe="/") + ":/content"

        request_header = self.request_header()

        self.logger.debug(
            "Download drive item (id -> %s, path -> '%s') from drive -> %s; calling -> %s",
            item_id or "N/A",
            item_path or "N/A",
            drive_id,
            request_url,
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to download item (id -> {}, path -> '{}') from drive -> {}".format(
                item_id or "N/A",
                item_path or "N/A",
                drive_id,
            ),
            parse_request_response=False,
            stream=True,
        )

        if not response or not response.ok:
            return None

        # Write the file content to disk
        target_dir = os.path.dirname(target_path)
        if target_dir:
            os.makedirs(target_dir, exist_ok=True)

        with open(target_path, "wb") as f:
            f.writelines(response.iter_content(chunk_size=8192))

        self.logger.debug(
            "Downloaded file to -> '%s' (%d bytes).",
            target_path,
            os.path.getsize(target_path),
        )

        return target_path

    # end method definition

    def update_drive_item(
        self,
        drive_id: str,
        item_id: str,
        name: str | None = None,
        description: str | None = None,
        parent_reference: dict | None = None,
    ) -> dict | None:
        """Update metadata of a drive item (file or folder).

        This can be used to rename an item, update its description, or
        move it to a different parent folder (by providing a new
        ``parent_reference``).

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the drive.
            item_id (str):
                The ID of the item to update.
            name (str | None, optional):
                The new name for the item (rename).
            description (str | None, optional):
                The new description for the item.
            parent_reference (dict | None, optional):
                A new parent reference to move the item. Must include
                "id" (the target folder ID). Example:
                ``{"id": "01GHIJKL..."}``. Can also include "driveId"
                to move across drives.

        Returns:
            dict | None:
                The updated driveItem data or None if the request fails.

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id
        request_header = self.request_header()

        patch_body = {}
        if name is not None:
            patch_body["name"] = name
        if description is not None:
            patch_body["description"] = description
        if parent_reference is not None:
            patch_body["parentReference"] = parent_reference

        self.logger.debug(
            "Update drive item -> %s in drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def delete_drive_item(self, drive_id: str, item_id: str) -> dict | None:
        """Delete a drive item (file or folder).

        Deleted items are moved to the recycle bin (if enabled for the
        drive/container). Use ``get_container_recycle_bin_items()`` and
        ``restore_container_recycle_bin_items()`` to manage recycled items
        for SPE containers.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            m365.delete_drive_item(drive_id=drive_id, item_id="01ABCDEF...")

        Args:
            drive_id (str):
                The ID of the drive.
            item_id (str):
                The ID of the item to delete.

        Returns:
            dict | None:
                The response or None if the request fails.

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id
        request_header = self.request_header()

        self.logger.debug(
            "Delete drive item -> %s from drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete item -> {} from drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def copy_drive_item(
        self,
        drive_id: str,
        item_id: str,
        target_parent_id: str,
        target_name: str | None = None,
        target_drive_id: str | None = None,
    ) -> dict | None:
        """Copy a drive item (file or folder) to a new location.

        The copy operation is asynchronous. The response includes a
        ``Location`` header with a URL to monitor the copy progress.
        This method returns the response from the initial copy request.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the source drive.
            item_id (str):
                The ID of the item to copy.
            target_parent_id (str):
                The ID of the target parent folder.
            target_name (str | None, optional):
                The new name for the copied item. If not provided,
                the original name is used.
            target_drive_id (str | None, optional):
                The ID of the target drive. If not provided, the item
                is copied within the same drive.

        Returns:
            dict | None:
                The response or None if the request fails. For successful
                copy requests the Graph API returns 202 Accepted.

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/copy"
        request_header = self.request_header()

        post_body = {
            "parentReference": {
                "id": target_parent_id,
            },
        }
        if target_drive_id:
            post_body["parentReference"]["driveId"] = target_drive_id
        if target_name:
            post_body["name"] = target_name

        self.logger.debug(
            "Copy drive item -> %s to parent -> %s (drive -> %s); calling -> %s",
            item_id,
            target_parent_id,
            target_drive_id or drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to copy item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def move_drive_item(
        self,
        drive_id: str,
        item_id: str,
        target_parent_id: str,
        new_name: str | None = None,
        target_drive_id: str | None = None,
    ) -> dict | None:
        """Move a drive item (file or folder) to a new location.

        Moving is done by updating the ``parentReference`` of the item.
        You can optionally rename the item at the same time.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]
            m365.move_drive_item(
                drive_id=drive_id,
                item_id="01ABCDEF...",
                target_parent_id="01GHIJKL...",
            )

        Args:
            drive_id (str):
                The ID of the drive.
            item_id (str):
                The ID of the item to move.
            target_parent_id (str):
                The ID of the target parent folder.
            new_name (str | None, optional):
                A new name for the item (combine move and rename).
            target_drive_id (str | None, optional):
                The ID of the target drive. If not provided, the item
                is moved within the same drive.

        Returns:
            dict | None:
                The updated driveItem data or None if the request fails.

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id
        request_header = self.request_header()

        patch_body = {
            "parentReference": {
                "id": target_parent_id,
            },
        }
        if target_drive_id:
            patch_body["parentReference"]["driveId"] = target_drive_id
        if new_name:
            patch_body["name"] = new_name

        self.logger.debug(
            "Move drive item -> %s to parent -> %s (drive -> %s); calling -> %s",
            item_id,
            target_parent_id,
            target_drive_id or drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to move item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def get_drive_item_fields(
        self,
        drive_id: str,
        item_id: str,
    ) -> dict | None:
        """Get the custom column (field) values of a drive item.

        Each drive item in an SPE container has a ``listItem`` facet that
        stores custom metadata defined by the container's columns. This
        method retrieves those field values.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item.

        Returns:
            dict | None:
                A dictionary of field name/value pairs or None if the
                request fails.

        Example:
            {
                'Color': 'Fuchsia',
                'Quantity': 934,
                'Status': 'Active',
                '@odata.etag': '"abc123"'
            }

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/listItem/fields"
        request_header = self.request_header()

        self.logger.debug(
            "Get fields for drive item -> %s in drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get fields for item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def add_drive_item_permission(
        self,
        drive_id: str,
        item_id: str,
        recipient_emails: list[str],
        role: Literal["read", "write"] = "write",
        require_user_token: bool = True,
    ) -> dict | None:
        """Grant an additive permission on a drive item.

        Uses ``POST /drives/{drive-id}/items/{item-id}/invite`` with
        ``sendInvitation`` forced to ``False`` as required for SharePoint
        Embedded additive permissions.

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item (file or folder).
            recipient_emails (list[str]):
                Recipient e-mail addresses to grant access to.
            role (Literal["read", "write"], optional):
                The role to grant. Defaults to "write".
            require_user_token (bool, optional):
                If True (default), uses delegated user token via
                ``request_header_user()``. App-only token calls are not
                supported for this operation in SharePoint Embedded.

        Returns:
            dict | None:
                Invite operation response or None if the request fails.

        """

        if not recipient_emails:
            self.logger.error("recipient_emails is required to grant drive item permission.")
            return None

        if item_id == "root":
            self.logger.error(
                "Cannot grant additive permissions on drive root. Use container role permissions instead."
            )
            return None

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/invite"
        request_header = self.request_header_user() if require_user_token else self.request_header()

        post_body = {
            "recipients": [{"email": email} for email in recipient_emails],
            "roles": [role],
            "sendInvitation": False,
            "requireSignIn": True,
        }

        self.logger.debug(
            "Grant additive permission '%s' on item -> %s in drive -> %s for %d recipient(s); calling -> %s",
            role,
            item_id,
            drive_id,
            len(recipient_emails),
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to grant additive permission on item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def get_drive_item_permissions(
        self,
        drive_id: str,
        item_id: str,
        require_user_token: bool = True,
    ) -> dict | None:
        """List permissions on a drive item.

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item.
            require_user_token (bool, optional):
                If True (default), uses delegated user token via
                ``request_header_user()``.

        Returns:
            dict | None:
                Permission collection response or None if the request fails.

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/permissions"
        request_header = self.request_header_user() if require_user_token else self.request_header()

        self.logger.debug(
            "Get permissions for item -> %s in drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get permissions for item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def get_drive_item_permission(
        self,
        drive_id: str,
        item_id: str,
        permission_id: str,
        require_user_token: bool = True,
    ) -> dict | None:
        """Get a specific permission on a drive item.

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item.
            permission_id (str):
                The ID of the permission.
            require_user_token (bool, optional):
                If True (default), uses delegated user token via
                ``request_header_user()``.

        Returns:
            dict | None:
                Permission response or None if the request fails.

        """

        request_url = (
            self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/permissions/" + permission_id
        )
        request_header = self.request_header_user() if require_user_token else self.request_header()

        self.logger.debug(
            "Get permission -> %s for item -> %s in drive -> %s; calling -> %s",
            permission_id,
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get permission -> {} for item -> {} in drive -> {}".format(
                permission_id,
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def delete_drive_item_permission(
        self,
        drive_id: str,
        item_id: str,
        permission_id: str,
        require_user_token: bool = True,
    ) -> dict | None:
        """Delete an additive permission from a drive item.

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item.
            permission_id (str):
                The ID of the permission to delete.
            require_user_token (bool, optional):
                If True (default), uses delegated user token via
                ``request_header_user()``.

        Returns:
            dict | None:
                Delete response or None if the request fails.

        """

        request_url = (
            self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/permissions/" + permission_id
        )
        request_header = self.request_header_user() if require_user_token else self.request_header()

        self.logger.debug(
            "Delete permission -> %s from item -> %s in drive -> %s; calling -> %s",
            permission_id,
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="DELETE",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete permission -> {} from item -> {} in drive -> {}".format(
                permission_id,
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def update_drive_item_fields(
        self,
        drive_id: str,
        item_id: str,
        fields: dict,
    ) -> dict | None:
        """Update the custom column (field) values of a drive item.

        Use this method to set or update custom metadata on a file or
        folder within an SPE container. The field names must correspond
        to columns defined on the container (see ``add_container_column()``).

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item.
            fields (dict):
                A dictionary of field name/value pairs to set. Keys must
                match column names defined on the container. To clear a
                field, set its value to None.

        Returns:
            dict | None:
                The updated field values or None if the request fails.

        Example:
            ::

                m365.update_drive_item_fields(
                    drive_id="b!abc123",
                    item_id="01ABCDEF",
                    fields={
                        "Status": "Approved",
                        "ReviewDate": "2025-06-01",
                        "Priority": 1,
                    },
                )

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/items/" + item_id + "/listItem/fields"
        request_header = self.request_header()

        self.logger.debug(
            "Update fields for drive item -> %s in drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=fields,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update fields for item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def search_drive_items(
        self,
        drive_id: str,
        query: str,
    ) -> dict | None:
        """Search for drive items within a drive.

        Searches the full text of items (file names, content, and metadata)
        in the specified drive. The search uses the Microsoft Search index
        and results may be slightly delayed for newly uploaded content.

        To get the drive ID for an SPE container, use ``get_container_drive()``:

            response = m365.get_container_drive(container_id="...")
            drive_id = response["id"]

        Args:
            drive_id (str):
                The ID of the drive to search.
            query (str):
                The search query string. Supports KQL (Keyword Query
                Language) syntax for advanced queries.

        Returns:
            dict | None:
                Search results containing matching drive items or None
                if the request fails.

        Example:
            {
                'value': [
                    {
                        'hitsContainers': [
                            {
                                'hits': [
                                    {
                                        'hitId': '01ABCDEF',
                                        'resource': {
                                            'id': '01ABCDEF',
                                            'name': 'Report.docx',
                                            ...
                                        }
                                    }
                                ],
                                'total': 1,
                                'moreResultsAvailable': False
                            }
                        ]
                    }
                ]
            }

        """

        request_url = self.config()["drivesUrl"] + "/" + drive_id + "/root/search(q='" + query + "')"
        request_header = self.request_header()

        self.logger.debug(
            "Search drive items in drive -> %s with query -> '%s'; calling -> %s",
            drive_id,
            query,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to search items in drive -> {} with query -> '{}'".format(
                drive_id,
                query,
            ),
        )

    # end method definition

    def search_containers(
        self,
        container_type_id: str,
        title: str | None = None,
        description: str | None = None,
        custom_property_name: str | None = None,
        custom_property_value: str | None = None,
        include_hidden_content: bool = True,
    ) -> dict | None:
        """Search SharePoint Embedded containers with Microsoft Search.

        This method uses the Graph Search API endpoint ``/beta/search/query``
        and scopes searches to a specific container type via ``ContainerTypeId``.

        The Graph Search API for SharePoint Embedded is in preview and supports
        delegated permissions only.

        Args:
            container_type_id (str):
                The SPE container type ID to scope the search.
            title (str | None, optional):
                Optional container title filter. Mapped to ``Title:'...'``.
            description (str | None, optional):
                Optional container description filter. Mapped to
                ``Description:'...'``.
            custom_property_name (str | None, optional):
                Optional custom property name for search.
                Per Microsoft documentation this is queried as
                ``<PropertyName>OWSTEXT:<value>``.
            custom_property_value (str | None, optional):
                Optional value for ``custom_property_name``.
            include_hidden_content (bool, optional):
                Sets ``sharePointOneDriveOptions.includeHiddenContent``.
                Required when the app opted out of M365 discoverability.

        Returns:
            dict | None:
                Graph Search response or None if the request fails.

        """

        if not container_type_id:
            self.logger.error("container_type_id is required to search SPE containers.")
            return None

        def _escape_value(value: str) -> str:
            return value.replace("'", "''")

        query_clauses = ["ContainerTypeId:{}".format(container_type_id)]

        if title:
            query_clauses.append("Title:'{}'".format(_escape_value(title)))

        if description:
            query_clauses.append("Description:'{}'".format(_escape_value(description)))

        if custom_property_name and custom_property_value is not None:
            property_name = custom_property_name
            if not property_name.endswith("OWSTEXT"):
                property_name += "OWSTEXT"
            query_clauses.append("{}:{}".format(property_name, _escape_value(custom_property_value)))

        query_string = " AND ".join(query_clauses)

        request_url = self.config()["searchQueryUrl"]
        request_header = self.request_header()
        post_body = {
            "requests": [
                {
                    "entityTypes": ["drive"],
                    "query": {"queryString": query_string},
                    "sharePointOneDriveOptions": {
                        "includeHiddenContent": include_hidden_content,
                    },
                }
            ]
        }

        self.logger.debug(
            "Search SPE containers for type -> %s with query -> '%s'; calling -> %s",
            container_type_id,
            query_string,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to search SPE containers for container type -> {}".format(container_type_id),
        )

    # end method definition

    def search_container_content(
        self,
        query_text: str,
        container_type_id: str | None = None,
        container_id: str | None = None,
        include_hidden_content: bool = True,
        fields: list[str] | None = None,
        sort_properties: list[dict] | None = None,
    ) -> dict | None:
        """Search content in SharePoint Embedded containers.

        This method uses ``/beta/search/query`` with ``entityTypes=['driveItem']``.
        Scope the query with ``container_type_id`` and/or ``container_id``.

        Args:
            query_text (str):
                Full-text query string to search in content.
            container_type_id (str | None, optional):
                Optional container type scope. Recommended to avoid
                cross-container-type leakage.
            container_id (str | None, optional):
                Optional single-container scope.
            include_hidden_content (bool, optional):
                Sets ``sharePointOneDriveOptions.includeHiddenContent``.
            fields (list[str] | None, optional):
                Optional list of fields to include in the response.
            sort_properties (list[dict] | None, optional):
                Optional Graph search sort properties, e.g.
                ``[{"name": "Created", "isDescending": False}]``.

        Returns:
            dict | None:
                Graph Search response or None if the request fails.

        """

        if not query_text:
            self.logger.error("query_text is required to search container content.")
            return None

        query_clauses = [query_text]
        if container_type_id:
            query_clauses.append("ContainerTypeId:{}".format(container_type_id))
        if container_id:
            query_clauses.append("ContainerId:{}".format(container_id))

        query_string = " AND ".join(query_clauses)

        request_url = self.config()["searchQueryUrl"]
        request_header = self.request_header()

        request_item = {
            "entityTypes": ["driveItem"],
            "query": {"queryString": query_string},
            "sharePointOneDriveOptions": {
                "includeHiddenContent": include_hidden_content,
            },
        }
        if fields:
            request_item["fields"] = fields
        if sort_properties:
            request_item["sortProperties"] = sort_properties

        post_body = {"requests": [request_item]}

        self.logger.debug(
            "Search container content with query -> '%s'; calling -> %s",
            query_string,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to search container content with query -> '{}'".format(query_string),
        )

    # end method definition

    def update_container_sensitivity_label(
        self,
        container_id: str,
        sensitivity_label_id: str,
    ) -> dict | None:
        """Assign or update the sensitivity label on a file storage container.

        Sensitivity labels (from Microsoft Purview Information Protection)
        allow you to classify containers for data governance and compliance.
        Once assigned, the label's policies (encryption, access restrictions,
        visual markings) apply to the container.

        Args:
            container_id (str):
                The ID of the container.
            sensitivity_label_id (str):
                The GUID of the sensitivity label to assign.
                Use Microsoft Purview or the Graph Security API to
                retrieve available label IDs.

        Returns:
            dict | None:
                The updated container data or None if the request fails.

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id
        request_header = self.request_header()

        patch_body = {
            "assignedSensitivityLabel": {
                "labelId": sensitivity_label_id,
                "assignmentMethod": "standard",
            },
        }

        self.logger.debug(
            "Assign sensitivity label -> %s to container -> %s; calling -> %s",
            sensitivity_label_id,
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to assign sensitivity label -> {} to container -> {}".format(
                sensitivity_label_id,
                container_id,
            ),
        )

    # end method definition

    def get_deleted_containers(
        self,
        container_type_id: str,
    ) -> dict | None:
        """List deleted (soft-deleted) file storage containers.

        Returns containers that have been deleted but not yet permanently
        removed. Deleted containers are retained for a limited period and
        can be restored using ``restore_container()``.

        This is an admin-level method that requires
        ``FileStorageContainer.Selected`` or
        ``FileStorageContainer.Manage.All`` permissions.

        Args:
            container_type_id (str):
                The GUID of the container type to filter by. Required
                by the Graph API — you can only list deleted containers
                for a specific container type.

        Returns:
            dict | None:
                A collection of deleted container objects or None if the
                request fails.

        Example:
            {
                'value': [
                    {
                        'id': 'b!ISJs1WRro0y0...',
                        'displayName': 'My Container',
                        'createdDateTime': '2021-11-24T15:41:52.347Z'
                    }
                ]
            }

        """

        request_url = self.config()["deletedContainersUrl"] + "?$filter=containerTypeId eq " + container_type_id
        request_header = self.request_header()

        self.logger.debug(
            "List deleted containers for type -> %s; calling -> %s",
            container_type_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to list deleted containers for type -> {}".format(
                container_type_id,
            ),
        )

    # end method definition

    def upsert_container_permissions(
        self,
        container_id: str,
        permissions: list[dict],
        conflict_behavior: str = "fail",
    ) -> dict | None:
        """Upsert (create or update) multiple permissions on a container in one request.

        This delta-patch operation allows you to create new permissions and
        update existing ones in a single API call (up to 40 permissions).

        - To **create** a permission: omit ``id``, provide ``roles`` and
          ``grantedToV2``.
        - To **update** a permission: include the existing ``id`` and new
          ``roles``. Do not include ``grantedToV2`` for updates.

        Args:
            container_id (str):
                The ID of the container.
            permissions (list[dict]):
                A list of permission objects (up to 40). Each dict should
                contain:

                - ``roles`` (list[str]): Required. One of ``reader``,
                  ``writer``, ``manager``, ``owner``.
                - ``grantedToV2`` (dict): Required for creates. Contains
                  a ``user`` dict with ``userPrincipalName``.
                - ``id`` (str): Required for updates. The ID of an existing
                  permission to modify.
            conflict_behavior (str, optional):
                Controls behavior when a create target already has a
                different role. ``"fail"`` (default) returns a 409 error
                for that item. ``"replace"`` overwrites the existing role.

        Returns:
            dict | None:
                A collection of processed permission results (including
                per-item errors for failed entries) or None if the
                entire request fails.

        Example:
            ::

                m365.upsert_container_permissions(
                    container_id="b!abc123",
                    permissions=[
                        {
                            "roles": ["reader"],
                            "grantedToV2": {
                                "user": {"userPrincipalName": "alex@contoso.com"}
                            },
                        },
                        {
                            "id": "existing-permission-id",
                            "roles": ["manager"],
                        },
                    ],
                    conflict_behavior="replace",
                )

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/permissions"
        request_header = self.request_header()

        # Apply conflict_behavior annotation to create items (those without id)
        value_items = []
        for perm in permissions:
            item = dict(perm)
            if "id" not in item and conflict_behavior != "fail":
                item["@microsoft.graph.conflictBehavior"] = conflict_behavior
            value_items.append(item)

        patch_body = {
            "@context": "#$delta",
            "value": value_items,
        }

        self.logger.debug(
            "Upsert %d permissions on container -> %s; calling -> %s",
            len(permissions),
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="PATCH",
            headers=request_header,
            json_data=patch_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to upsert permissions on container -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def provision_migration_containers(
        self,
        container_id: str,
    ) -> dict | None:
        """Provision temporary Azure blob containers for content migration.

        This provisions SharePoint-managed Azure blob containers that serve
        as temporary staging storage for migration content and metadata.
        The returned URIs (with SAS tokens) can be used to upload content
        and metadata packages before triggering a migration job.

        Args:
            container_id (str):
                The ID of the target SPE container that will receive
                the migrated content.

        Returns:
            dict | None:
                The provisioned migration container info or None if
                the request fails.

        Example:
            {
                'dataContainerUri': 'https://spoxxx.blob.core.windows.net/data?sp=rw&sig=...',
                'metadataContainerUri': 'https://spoxxx.blob.core.windows.net/metadata?sp=rw&sig=...',
                'encryptionKey': 'AES-256-CBC encryption key'
            }

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/provisionMigrationContainers"
        request_header = self.request_header()

        self.logger.debug(
            "Provision migration containers for SPE container -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to provision migration containers for -> {}".format(
                container_id,
            ),
        )

    # end method definition

    def create_container_migration_job(
        self,
        container_id: str,
        data_container_uri: str,
        metadata_container_uri: str,
        encryption_key: str,
    ) -> dict | None:
        """Create a migration job to import content into an SPE container.

        Schedules a migration job that imports content from temporary Azure
        blob storage (previously provisioned via
        ``provision_migration_containers()``) into the target container.

        The migration process:
            1. Call ``provision_migration_containers()`` to get staging URIs.
            2. Upload content packages to ``dataContainerUri`` and metadata
               to ``metadataContainerUri`` using the Azure Blob API.
            3. Call this method to trigger the actual migration.

        Args:
            container_id (str):
                The ID of the target SPE container.
            data_container_uri (str):
                The Azure blob container URI (with SAS token) where the
                migration content data is staged.
            metadata_container_uri (str):
                The Azure blob container URI (with SAS token) where the
                migration metadata is staged.
            encryption_key (str):
                The base64-encoded AES-256-CBC encryption key used to
                encrypt the migration packages.

        Returns:
            dict | None:
                The created migration job object (containing the job ID)
                or None if the request fails.

        Example:
            {
                'id': '31090ce2-3b99-fa40-7ec5-46ebeeb5900b'
            }

        """

        request_url = self.config()["fileStorageContainersUrl"] + "/" + container_id + "/migrationJobs"
        request_header = self.request_header()

        post_body = {
            "containerInfo": {
                "dataContainerUri": data_container_uri,
                "metadataContainerUri": metadata_container_uri,
                "encryptionKey": encryption_key,
            },
        }

        self.logger.debug(
            "Create migration job for SPE container -> %s; calling -> %s",
            container_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create migration job for container -> {}".format(
                container_id,
            ),
        )

    # end method definition

    #####################################################################
    # SharePoint Embedded (SPE) - Audit Trail Methods
    #####################################################################

    def get_drive_item_activities(
        self,
        drive_id: str,
        item_id: str,
        limit: int | None = None,
    ) -> dict | None:
        """Get the activity history (audit trail) of a single drive item.

        Returns the recent actions performed on a drive item (file or
        folder) such as create, edit, delete, rename, move, comment and
        access. This works with any drive, including SPE container drives.
        To get the drive ID for an SPE container, use ``get_container_drive()``.

        Note: This uses the Microsoft Graph beta drive activities endpoint
        and provides per-item, short-retention activity. For a complete,
        compliance-grade record of every access event across all users and
        containers, use ``get_audit_events()`` (Office 365 unified audit
        log) instead. Requires the Sites.Read.All application permission.

        Args:
            drive_id (str):
                The ID of the drive containing the item.
            item_id (str):
                The ID of the drive item.
            limit (int | None, optional):
                Maximum number of activity entries to return ($top).

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of
                item activities, or None if the request fails.

        Example:
            {
                'value': [
                    {
                        'id': 'ZjU4MjA2...',
                        'action': {'edit': {}},
                        'actor': {
                            'user': {
                                'displayName': 'John Doe',
                                'email': 'jdoe@contoso.com'
                            }
                        },
                        'times': {
                            'recordedDateTime': '2024-03-15T10:30:00Z'
                        }
                    }
                ]
            }

        """

        request_url = self.config()["drivesUrlBeta"] + "/" + drive_id + "/items/" + item_id + "/activities"

        if limit:
            request_url += "?$top=" + str(limit)

        request_header = self.request_header()

        self.logger.debug(
            "Get activities for drive item -> %s in drive -> %s; calling -> %s",
            item_id,
            drive_id,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get activities for drive item -> {} in drive -> {}".format(
                item_id,
                drive_id,
            ),
        )

    # end method definition

    def get_audit_events(
        self,
        content_type: str = "Audit.SharePoint",
        start_time: str | None = None,
        end_time: str | None = None,
        access_token: str | None = None,
    ) -> dict | None:
        """Get tenant-wide audit events from the Office 365 unified audit log.

        This is the authoritative "who accessed which file in which way"
        record. SharePoint Embedded containers emit standard SharePoint
        file-operation events (FileAccessed, FileModified, FileDeleted,
        FileMoved, FileRenamed, ...) into the unified audit log, queryable
        via the Office 365 Management Activity API.

        This API runs on a separate host (manage.office.com) and requires
        its own ActivityFeed.Read application permission and an access token
        whose scope is the Management Activity API resource. Pass that token
        via ``access_token``; the default Graph token does not work here.
        A subscription for the given content type must already exist
        (created once via the subscriptions/start endpoint).

        Args:
            content_type (str, optional):
                The audit content type to query. For SPE/SharePoint use
                "Audit.SharePoint". Other values: "Audit.General",
                "Audit.AzureActiveDirectory", "Audit.Exchange",
                "DLP.All". Defaults to "Audit.SharePoint".
            start_time (str | None, optional):
                ISO8601 start of the time window (e.g. "2026-06-28T00:00:00").
                Window cannot exceed 24 hours. Defaults to None.
            end_time (str | None, optional):
                ISO8601 end of the time window. Defaults to None.
            access_token (str | None, optional):
                A bearer token scoped to the Management Activity API. If not
                provided the standard Graph token is used (which will fail
                for this host) — provide a dedicated token.

        Returns:
            dict | None:
                A dictionary with a "value" key containing the list of
                available content blobs, or None if the request fails. Each
                blob URI must be fetched separately to read the actual events.

        Example:
            {
                'value': [
                    {
                        'contentType': 'Audit.SharePoint',
                        'contentId': '20260629...',
                        'contentUri': 'https://manage.office.com/api/v1.0/.../content/20260629...',
                        'contentCreated': '2026-06-29T10:00:00Z',
                        'contentExpiration': '2026-07-06T10:00:00Z'
                    }
                ]
            }

        """

        query = {"contentType": content_type}
        if start_time:
            query["startTime"] = start_time
        if end_time:
            query["endTime"] = end_time

        encoded_query = urllib.parse.urlencode(query, doseq=True)
        request_url = self.config()["managementActivityUrl"] + "/subscriptions/content?" + encoded_query

        request_header = self.request_header()
        if access_token:
            request_header["Authorization"] = "Bearer " + access_token

        self.logger.debug(
            "Get audit events for content type -> '%s'; calling -> %s",
            content_type,
            request_url,
        )

        return self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get audit events for content type -> {}".format(
                content_type,
            ),
        )

    # end method definition

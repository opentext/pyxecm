"""Guidewire module to read and automate resources of Guidewire PolicyCenter and ClaimCenter (the Cloud API).

APIs used (all through do_request(), the one place that talks to Guidewire):
* Admin API (/admin/v1): groups and users.
* Account API (/account/v1): accounts - list, read, search, create, update and delete.
* Policy API (/policy/v1): policies - list, read and search.
* Claim API (/claim/v1): claims - list (claim infos), read, search, create (first notice of loss), update and
  delete.
See https://docs.guidewire.com/cloud/pc/202407/apiref/.

Login (see Guidewire.__init__()): basic authentication, or OAuth2 with client credentials (optionally with
username and password - the resource owner password flow). do_request() logs in on the first request and again
once if Guidewire answers 401.

Resources and models (see guidewire_models.py):
* The list methods take a query model with the criteria (they become Guidewire filters) and return typed
  resources:
      get_<objects>(query)    -> list[Guidewire<Object>ResponseModel] | None   (all matching resources)
      iter_<objects>(query)   -> GuidewireResourceIterator[...]                (page by page; see 'failed')
  for groups, users, accounts, policies and claims.
* get_<object>(id) reads one resource; search_<objects>(search) runs the search resource of accounts, policies
  and claims with a search model.
* create_<object>(data) creates a resource from a create model (or a dict validated against it);
  update_<object>(id, changes) changes attributes (PATCH) and delete_<object>(id) deletes a resource.
* The response models type the standard fields and keep all other fields - extension fields ("..._Ext")
  included - as they are (GuidewireResponseModel.get_field()).

Errors: the methods don't raise for Guidewire or connection errors. Read methods return None (iterators set
'failed'), write methods None or False; the reason is logged. Invalid query criteria are rejected when the query
model is created (pydantic.ValidationError, a ValueError).

Example:
    >>> gw = Guidewire(base_url="https://<tenant>.guidewire.net", as_url="", auth_type="basic", username="su", password="...")
    >>> for account in gw.iter_accounts(GuidewireAccountQueryModel(account_status="Active")):
    ...     print(account.account_number, account.account_holder.display_name)

"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import logging
import platform
import re
import sys
import time
from collections.abc import Iterator
from http import HTTPStatus
from importlib.metadata import version

import requests
from pydantic import BaseModel, ValidationError
from requests.auth import HTTPBasicAuth

from .guidewire_models import (
    GUIDEWIRE_ID_PATTERN,
    GuidewireAccountModel,
    GuidewireAccountQueryModel,
    GuidewireAccountResponseModel,
    GuidewireAccountSearchModel,
    GuidewireClaimModel,
    GuidewireClaimQueryModel,
    GuidewireClaimResponseModel,
    GuidewireClaimSearchModel,
    GuidewireGroupQueryModel,
    GuidewireGroupResponseModel,
    GuidewirePolicyQueryModel,
    GuidewirePolicyResponseModel,
    GuidewirePolicySearchModel,
    GuidewireQueryModel,
    GuidewireSearchModel,
    GuidewireUserModel,
    GuidewireUserQueryModel,
    GuidewireUserResponseModel,
)

__all__ = ["Guidewire", "GuidewireResourceIterator"]

APP_NAME = "pyxecm"
APP_VERSION = version("pyxecm")
MODULE_NAME = APP_NAME + ".customizer.guidewire"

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

default_logger = logging.getLogger(MODULE_NAME)


class _GuidewireReadError(Exception):
    """Internal signal that reading resources failed (the error has been logged already)."""


def _failed_read() -> Iterator:
    """Return the resources of a read that already failed (a GuidewireResourceIterator sets 'failed' on first use)."""

    raise _GuidewireReadError
    yield  # pragma: no cover - makes this function a generator


def _resource_data(resource: dict) -> dict:
    """Return the attributes of a Guidewire resource ({"attributes", "checksum", "links"}) with its checksum."""

    data = dict(resource.get("attributes") or {})
    if resource.get("checksum") is not None:
        data["checksum"] = resource["checksum"]

    return data


class GuidewireResourceIterator[T](Iterator[T]):
    """Iterator over Guidewire resources (e.g. accounts), read page by page while iterating.

    Guidewire returns lists in pages (see the page_size of the query models) - only one page is held in memory at
    a time. Errors are logged and end the iteration; afterwards the attribute 'failed' tells whether the iteration
    ended because of an error (True) or because all resources have been read (False).

    Example:
        >>> accounts = gw.iter_accounts(GuidewireAccountQueryModel(frozen=False))
        >>> for account in accounts:
        ...     print(account.account_number)
        >>> if accounts.failed:
        ...     print("Not all accounts could be read!")

    """

    def __init__(self, resources: Iterator[T]) -> None:
        """Initialize the iterator.

        Args:
            resources (Iterator[T]):
                The underlying generator that reads the resources page by page.

        """

        self._resources = resources
        self.failed = False

    # end method definition

    def __next__(self) -> T:
        """Return the next resource (reading the next page from Guidewire if required).

        Returns:
            T:
                The next resource.

        Raises:
            StopIteration:
                If all resources have been read or an error occurred (see 'failed').

        """

        try:
            return next(self._resources)
        except _GuidewireReadError:
            self.failed = True
            raise StopIteration from None

    # end method definition


class Guidewire:
    """Class Guidewire is used to retrieve and automate settings and objects in Guidewire."""

    logger: logging.Logger = default_logger

    def __init__(
        self,
        base_url: str,
        as_url: str,
        auth_type: str = "",
        client_id: str = "",
        client_secret: str = "",
        username: str = "",
        password: str = "",
        scope: str = "",
        token_url: str = "",
        logger: logging.Logger = default_logger,
    ) -> None:
        """Initialize the Guidewire API client.

        Args:
            base_url (str):
                The base URL of the Guidewire Cloud API.
            as_url (str):
                The application server endpoint of the Guidewire system.
            auth_type (str, optional):
                The authorization type, either "oauth" or "basic".
            client_id (str, optional):
                The Client ID for authentication (required for client credential flow).
            client_secret (str, optional):
                The Client Secret for authentication (required for client credential flow).
            username (str, optional):
                The username for authentication (required for password-based authentication).
            password (str, optional):
                The password for authentication (required for password-based authentication).
            scope (str, optional):
                The OAuth2 scope(s). Multiple scopes need to be separated by spaces.
                Typical scopes for Guidewire:
                    "grantedAuthorities",
                    "groups",
                    "openid",
                    "profile",
                    "email",
                    "address",
                    "phone",
                    "offline_access",
                    "device_sso"
                You can get the IDP configuration via the IDP URL - like this for OKTA:
                https://guidewire-hub.okta.com/oauth2/default/.well-known/openid-configuration
            token_url (str, optional):
                If native OAuth2 is not enabled in Guidewire but an external IDP (like OKTA) is used
                then the IDP token URL can be provided via this parameter.
            logger (logging.Logger, optional):
                The logging object used for all log messages. Default is default_logger.

        """

        if logger != default_logger:
            self.logger = logger.getChild("guidewire")
            for logfilter in logger.filters:
                self.logger.addFilter(logfilter)

        self._scope = scope
        self._access_token = None

        guidewire_config = {}
        # Store the credentials and parameters in a config dictionary:
        guidewire_config["baseUrl"] = base_url.rstrip("/")
        guidewire_config["asUrl"] = as_url.rstrip("/")
        guidewire_config["authType"] = auth_type
        guidewire_config["clientId"] = client_id
        guidewire_config["clientSecret"] = client_secret
        guidewire_config["username"] = username
        guidewire_config["password"] = password
        guidewire_config["restUrl"] = (
            guidewire_config["baseUrl"] + "/rest"
            if guidewire_config["baseUrl"]
            else guidewire_config["asUrl"] + "/rest"
        )
        if token_url:
            guidewire_config["tokenUrl"] = token_url
        else:
            guidewire_config["tokenUrl"] = (
                guidewire_config["baseUrl"] + "/oauth2/token"
                if guidewire_config["baseUrl"]
                else guidewire_config["asUrl"] + "/oauth2/token"
            )

        guidewire_config["adminUrl"] = guidewire_config["restUrl"] + "/admin/v1"
        guidewire_config["accountUrl"] = guidewire_config["restUrl"] + "/account/v1"
        guidewire_config["accountSearchUrl"] = guidewire_config["accountUrl"] + "/search/accounts"
        guidewire_config["policyUrl"] = guidewire_config["restUrl"] + "/policy/v1"
        guidewire_config["policySearchUrl"] = guidewire_config["policyUrl"] + "/search/policies"
        guidewire_config["claimUrl"] = guidewire_config["restUrl"] + "/claim/v1"
        guidewire_config["claimSearchUrl"] = guidewire_config["claimUrl"] + "/search/claims-v2"

        self._config = guidewire_config

        self._session = requests.Session()

    # end method definition

    def config(self) -> dict:
        """Return the configuration dictionary.

        Returns:
            dict:
                The configuration dictionary with all settings.

        """

        return self._config

    # end method definition

    def authenticate(self, auth_type: str | None = None) -> HTTPBasicAuth | str | None:
        """Authenticate with the Guidewire API using either client credentials or username/password.

        Args:
            auth_type (str | None, optional):
                The Authorization type. This can be "basic" or "oauth".

        Returns:
            HTTPBasicAuth | str | None:
                The authentication object if authentication is successful, None otherwise.

        """

        header = self.request_header()
        self._session.headers.update(header)

        if auth_type is None:
            auth_type = self.config()["authType"]

        if auth_type == "basic":
            username = self.config()["username"]
            password = self.config()["password"]
            if not self._session:
                self._session = requests.Session()
            self._session.auth = HTTPBasicAuth(username, password)
            return self._session.auth

        request_url = self.config()["tokenUrl"]

        # Check if both Resource Owner credentials (username/password) AND client credentials (clientId/clientSecret) are provided
        if (
            self.config()["username"]
            and self.config()["password"]
            and self.config()["clientId"]
            and self.config()["clientSecret"]
        ):
            # Use the OAuth2 "Resource Owner Password Credentials Grant" (ROPC)
            # This flow is suitable when the application has direct access to the user's credentials (e.g., in highly trusted apps).
            # It's generally discouraged in modern apps due to security concerns.
            # Required parameters:
            # - grant_type: must be "password"
            # - username: the resource owner (user)'s username
            # - password: the resource owner (user)'s password
            # - client_id/client_secret: the app's credentials issued by the authorization server
            auth_data = {
                "grant_type": "password",
                "username": self.config()["username"],
                "password": self.config()["password"],
                "client_id": self.config()["clientId"],  # Required for some OAuth2 flows
                "client_secret": self.config()["clientSecret"],  # Required for some OAuth2 flows
            }
        # If only clientId and clientSecret are provided, use the Client Credentials Grant
        elif self.config()["clientId"] and self.config()["clientSecret"]:
            # Use the OAuth2 "Client Credentials Grant"
            # This flow is used when the application (client) is acting on its own behalf, not on behalf of a user.
            # Suitable for service-to-service interactions or background jobs (no user context).
            # Required parameters:
            # - grant_type: must be "client_credentials"
            # - client_id/client_secret: the app's credentials issued by the authorization server
            auth_data = {
                "grant_type": "client_credentials",
                "client_id": self.config()["clientId"],
                "client_secret": self.config()["clientSecret"],
            }
        # If neither of the above combinations is satisfied, authentication can't proceed
        else:
            # Log an error if required credentials are missing
            # Either username/password AND client credentials (for ROPC)
            # OR just client credentials (for Client Credentials Grant)
            self.logger.error(
                "Authentication of type -> '%s' requires either client credentials or username/password.", auth_type
            )
            return None

        if self._scope:
            auth_data["scope"] = self._scope

        try:
            response = self._session.post(request_url, data=auth_data, timeout=REQUEST_TIMEOUT)
            if response.status_code == 200:
                self._access_token = response.json().get("access_token")
                return self._access_token
            else:
                self.logger.error("OAuth2 authentication failed: %s - %s", response.status_code, response.text)
        except requests.RequestException as e:
            self.logger.error("OAuth2 token request failed; error -> %s", str(e))

        return None

    # end method definition

    def request_header(self, content_type: str = "application/json") -> dict:
        """Generate request headers including authentication token.

        Args:
            content_type (str, optional):
                Custom content type for the request.
                Typical value for Guidewire is application/json.

        Returns:
            dict:
                A dictionary containing authorization headers.

        """

        request_header = {
            "User-Agent": USER_AGENT,
            "Content-Type": content_type,
        }

        if self.config()["authType"] == "oauth" and self._access_token:
            request_header["Authorization"] = "Bearer {}".format(self._access_token)

        return request_header

    # end method definition

    def do_request(
        self,
        method: str,
        url: str,
        json_data: dict | None = None,
        params: dict | list[tuple[str, str]] | None = None,
        failure_message: str = "",
        show_error: bool = True,
        max_retries: int = REQUEST_MAX_RETRIES,
    ) -> dict | None:
        """Call the Guidewire Cloud API in a safe way - the one place that talks to Guidewire.

        Logs in before the first request, and once more if Guidewire answers 401 (an expired token). Timeouts and
        connection errors are retried.

        Args:
            method (str):
                The HTTP method (GET, POST, PATCH, DELETE).
            url (str):
                The URL of the resource.
            json_data (dict | None, optional):
                The request body (sent as JSON). Defaults to None.
            params (dict | list[tuple[str, str]] | None, optional):
                The query parameters - a list of tuples can repeat a parameter (e.g. "filter"). Defaults to None.
            failure_message (str, optional):
                The message logged if the request fails. Defaults to "".
            show_error (bool, optional):
                Log a failure as an error (True) or as a warning (False). Defaults to True.
            max_retries (int, optional):
                Retries on timeouts and connection errors. Defaults to REQUEST_MAX_RETRIES.

        Returns:
            dict | None:
                The response body ({} if it is empty, e.g. of a DELETE), or None in case of an error.

        """

        if self._session.auth is None and not self._access_token and not self.authenticate():
            self.logger.error("%s; cannot authenticate with Guidewire!", failure_message)
            return None

        reauthenticated = False
        retries = 0

        while True:
            try:
                response = self._session.request(
                    method=method,
                    url=url,
                    headers=self.request_header(),
                    json=json_data,
                    params=params,
                    timeout=REQUEST_TIMEOUT,
                )
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as error:
                if retries < max_retries:
                    self.logger.warning(
                        "Guidewire request failed (%s). Retrying in %s seconds...", type(error).__name__,
                        str(REQUEST_RETRY_DELAY),
                    )  # fmt: skip
                    retries += 1
                    time.sleep(REQUEST_RETRY_DELAY)
                    continue
                self.logger.error("%s; error -> %s", failure_message, str(error))
                return None

            if response.ok:
                if not response.content:
                    return {}
                try:
                    return response.json()
                except ValueError as error:
                    self.logger.error("%s; cannot decode the response as JSON; error -> %s", failure_message, error)
                    return None

            if response.status_code == HTTPStatus.UNAUTHORIZED and not reauthenticated:
                self.logger.debug("Guidewire session has expired - try to re-authenticate...")
                reauthenticated = True
                if self.authenticate():
                    continue

            log = self.logger.error if show_error else self.logger.warning
            log(
                "%s; status -> %s/%s; error -> %s",
                failure_message,
                response.status_code,
                HTTPStatus(response.status_code).phrase if response.status_code in HTTPStatus else "",
                response.text,
            )
            return None

    # end method definition

    def _iter_resources[T: BaseModel](
        self,
        url: str,
        query: GuidewireQueryModel,
        model: type[T],
        label: str,
    ) -> GuidewireResourceIterator[T]:
        """Return an iterator over the resources of a list resource that match a query model.

        The foundation of the list and iterator methods (get_accounts() / iter_accounts(), ...). The first page is
        requested with the parameters of the query (see GuidewireQueryModel.to_params()), further pages through
        the "next" link of the previous page. Reading stops at the limit of the query.

        Args:
            url (str):
                The URL of the list resource, e.g. ".../account/v1/accounts".
            query (GuidewireQueryModel):
                The criteria, fields, sort order, page size and limit.
            model (type[T]):
                The response model the resources are validated into.
            label (str):
                The (plural) name of the resources for log messages, e.g. "accounts".

        Returns:
            GuidewireResourceIterator[T]:
                The iterator over the resources (see GuidewireResourceIterator.failed for errors).

        """

        limit = query.limit

        def read_resources() -> Iterator[T]:
            count = 0
            request_url, params = url, query.to_params()
            while True:
                response = self.do_request(
                    method="GET",
                    url=request_url,
                    params=params,
                    failure_message="Failed to get Guidewire {}".format(label),
                )
                if response is None:
                    raise _GuidewireReadError
                for resource in response.get("data") or []:
                    if limit is not None and count >= limit:
                        return
                    try:
                        yield model.model_validate(_resource_data(resource))
                    except ValidationError as validation_error:
                        self.logger.error("Cannot interpret Guidewire %s; error -> %s", label, validation_error)
                        raise _GuidewireReadError from validation_error
                    count += 1
                next_href = ((response.get("links") or {}).get("next") or {}).get("href")
                if not next_href or (limit is not None and count >= limit):
                    return
                # The "next" link is relative to the REST URL and carries all query parameters:
                request_url, params = self.config()["restUrl"] + next_href, None

        self.logger.info("Get Guidewire %s (limit -> %s)...", label, str(limit))

        return GuidewireResourceIterator(read_resources())

    # end method definition

    def _search_resources[T: BaseModel](
        self,
        url: str,
        search: GuidewireSearchModel,
        model: type[T],
        label: str,
    ) -> list[T] | None:
        """Run a Guidewire search resource (POST) and return the found resources.

        The foundation of search_accounts(), search_policies() and search_claims().

        Args:
            url (str):
                The URL of the search resource, e.g. ".../account/v1/search/accounts".
            search (GuidewireSearchModel):
                The validated search criteria.
            model (type[T]):
                The response model the resources are validated into.
            label (str):
                The (plural) name of the resources for log messages, e.g. "accounts".

        Returns:
            list[T] | None:
                The found resources (an empty list if none match), or None in case of an error.

        """

        response = self.do_request(
            method="POST",
            url=url,
            json_data=search.to_guidewire(),
            failure_message="Failed to search Guidewire {} with -> {}".format(label, search),
        )
        if response is None:
            return None

        try:
            results = [model.model_validate(_resource_data(resource)) for resource in response.get("data") or []]
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret the found Guidewire %s; error -> %s", label, validation_error)
            return None

        self.logger.info("Found %d Guidewire %s with -> %s.", len(results), label, search)

        return results

    # end method definition

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    def iter_groups(self, query: GuidewireGroupQueryModel) -> GuidewireResourceIterator[GuidewireGroupResponseModel]:
        """Iterate over Guidewire groups - reading them page by page.

        Args:
            query (GuidewireGroupQueryModel):
                The criteria (all must match), fields, sort order, page size and limit.

        Returns:
            GuidewireResourceIterator[GuidewireGroupResponseModel]:
                The iterator over the groups (check its 'failed' attribute afterwards).

        """

        return self._iter_resources(
            url=self.config()["adminUrl"] + "/groups", query=query, model=GuidewireGroupResponseModel, label="groups"
        )

    # end method definition

    def get_groups(self, query: GuidewireGroupQueryModel | None = None) -> list[GuidewireGroupResponseModel] | None:
        """Get Guidewire groups as a list.

        Args:
            query (GuidewireGroupQueryModel | None, optional):
                The criteria (all must match), fields, sort order, page size and limit. Defaults to all groups.

        Returns:
            list[GuidewireGroupResponseModel] | None:
                The groups (an empty list if none match), or None in case of an error.

        Example:
            >>> gw.get_groups(GuidewireGroupQueryModel(name_starts_with="Western", limit=10))

        """

        groups = self.iter_groups(query=query or GuidewireGroupQueryModel())
        results = list(groups)
        if groups.failed:
            return None

        self.logger.info("Got %d Guidewire groups.", len(results))

        return results

    # end method definition

    def get_group(self, group_id: str, fields: list[str] | None = None) -> GuidewireGroupResponseModel | None:
        """Get a Guidewire group by its ID.

        Args:
            group_id (str):
                The ID of the group, e.g. "pc:S_I-NOU3hb3FU0qTfu8fd".
            fields (list[str] | None, optional):
                The fields to read, e.g. ["*all"]. Defaults to None (the default fields).

        Returns:
            GuidewireGroupResponseModel | None:
                The group, or None if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, group_id or ""):
            self.logger.error("Invalid Guidewire group ID -> '%s'!", group_id)
            return None

        request_url = self.config()["adminUrl"] + "/groups/" + group_id
        self.logger.debug("Get Guidewire group with ID -> %s; calling -> %s", group_id, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            params={"fields": ",".join(fields)} if fields else None,
            failure_message="Failed to get Guidewire group with ID -> {}".format(group_id),
        )
        if response is None:
            return None

        try:
            return GuidewireGroupResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Guidewire group -> %s; error -> %s", group_id, validation_error)
            return None

    # end method definition

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def iter_users(self, query: GuidewireUserQueryModel) -> GuidewireResourceIterator[GuidewireUserResponseModel]:
        """Iterate over Guidewire users - reading them page by page.

        Args:
            query (GuidewireUserQueryModel):
                The criteria (all must match), fields, sort order, page size and limit.

        Returns:
            GuidewireResourceIterator[GuidewireUserResponseModel]:
                The iterator over the users (check its 'failed' attribute afterwards).

        """

        return self._iter_resources(
            url=self.config()["adminUrl"] + "/users", query=query, model=GuidewireUserResponseModel, label="users"
        )

    # end method definition

    def get_users(self, query: GuidewireUserQueryModel | None = None) -> list[GuidewireUserResponseModel] | None:
        """Get Guidewire users as a list.

        Args:
            query (GuidewireUserQueryModel | None, optional):
                The criteria (all must match), fields, sort order, page size and limit. Defaults to all users.

        Returns:
            list[GuidewireUserResponseModel] | None:
                The users (an empty list if none match), or None in case of an error.

        Example:
            >>> gw.get_users(GuidewireUserQueryModel(usernames=["aapplegate"]))

        """

        users = self.iter_users(query=query or GuidewireUserQueryModel())
        results = list(users)
        if users.failed:
            return None

        self.logger.info("Got %d Guidewire users.", len(results))

        return results

    # end method definition

    def get_user(self, user_id: str, fields: list[str] | None = None) -> GuidewireUserResponseModel | None:
        """Get a Guidewire user by its ID.

        Args:
            user_id (str):
                The ID of the user, e.g. "pc:Si6MBM-35EAhneDubeFsl".
            fields (list[str] | None, optional):
                The fields to read, e.g. ["*all"]. Defaults to None (the default fields).

        Returns:
            GuidewireUserResponseModel | None:
                The user, or None if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, user_id or ""):
            self.logger.error("Invalid Guidewire user ID -> '%s'!", user_id)
            return None

        request_url = self.config()["adminUrl"] + "/users/" + user_id
        self.logger.debug("Get Guidewire user with ID -> %s; calling -> %s", user_id, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            params={"fields": ",".join(fields)} if fields else None,
            failure_message="Failed to get Guidewire user with ID -> {}".format(user_id),
        )
        if response is None:
            return None

        try:
            return GuidewireUserResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Guidewire user -> %s; error -> %s", user_id, validation_error)
            return None

    # end method definition

    def update_user(self, user_id: str, changes: dict, checksum: str | None = None) -> bool:
        """Update attributes of a Guidewire user (PATCH).

        Args:
            user_id (str):
                The ID of the user.
            changes (dict):
                The attributes to change - snake case or Guidewire names, validated with the field definitions of
                GuidewireUserModel, e.g. {"email_address1": "a@b.com", "active": False}.
            checksum (str | None, optional):
                The checksum of the read user - Guidewire rejects the update if the user changed since. Defaults
                to None (no check).

        Returns:
            bool:
                True if Guidewire updated the user (or there is nothing to change), False if the ID or changes are
                invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, user_id or ""):
            self.logger.error("Invalid Guidewire user ID -> '%s'!", user_id)
            return False

        try:
            attributes = GuidewireUserModel.to_guidewire_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for Guidewire user -> '%s'; error -> %s", user_id, value_error)
            return False
        if not attributes:
            self.logger.warning("No changes given for Guidewire user -> '%s' - nothing to update.", user_id)
            return True

        body: dict = {"data": {"attributes": attributes}}
        if checksum is not None:
            body["data"]["checksum"] = checksum

        request_url = self.config()["adminUrl"] + "/users/" + user_id
        self.logger.debug("Update Guidewire user with ID -> %s; calling -> %s", user_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            json_data=body,
            failure_message="Failed to update Guidewire user with ID -> {}".format(user_id),
        )

        return response is not None

    # end method definition

    # ------------------------------------------------------------------
    # Accounts
    # ------------------------------------------------------------------

    def iter_accounts(
        self, query: GuidewireAccountQueryModel
    ) -> GuidewireResourceIterator[GuidewireAccountResponseModel]:
        """Iterate over Guidewire accounts - reading them page by page.

        Args:
            query (GuidewireAccountQueryModel):
                The criteria (all must match), fields, sort order, page size and limit.

        Returns:
            GuidewireResourceIterator[GuidewireAccountResponseModel]:
                The iterator over the accounts (check its 'failed' attribute afterwards).

        """

        return self._iter_resources(
            url=self.config()["accountUrl"] + "/accounts",
            query=query,
            model=GuidewireAccountResponseModel,
            label="accounts",
        )

    # end method definition

    def get_accounts(
        self, query: GuidewireAccountQueryModel | None = None
    ) -> list[GuidewireAccountResponseModel] | None:
        """Get Guidewire accounts as a list.

        Args:
            query (GuidewireAccountQueryModel | None, optional):
                The criteria (all must match), fields, sort order, page size and limit. Defaults to all accounts.

        Returns:
            list[GuidewireAccountResponseModel] | None:
                The accounts (an empty list if none match), or None in case of an error.

        Example:
            >>> gw.get_accounts(GuidewireAccountQueryModel(account_numbers=["C000212105"]))

        """

        accounts = self.iter_accounts(query=query or GuidewireAccountQueryModel())
        results = list(accounts)
        if accounts.failed:
            return None

        self.logger.info("Got %d Guidewire accounts.", len(results))

        return results

    # end method definition

    def get_account(self, account_id: str, fields: list[str] | None = None) -> GuidewireAccountResponseModel | None:
        """Get a Guidewire account by its ID. search_accounts() finds accounts by number, name or address.

        Args:
            account_id (str):
                The ID of the account, e.g. "pc:ds:1" (not the account number).
            fields (list[str] | None, optional):
                The fields to read, e.g. ["*all"]. Defaults to None (the default fields).

        Returns:
            GuidewireAccountResponseModel | None:
                The account, or None if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, account_id or ""):
            self.logger.error("Invalid Guidewire account ID -> '%s'!", account_id)
            return None

        request_url = self.config()["accountUrl"] + "/accounts/" + account_id
        self.logger.debug("Get Guidewire account with ID -> %s; calling -> %s", account_id, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            params={"fields": ",".join(fields)} if fields else None,
            failure_message="Failed to get Guidewire account with ID -> {}".format(account_id),
        )
        if response is None:
            return None

        try:
            return GuidewireAccountResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Guidewire account -> %s; error -> %s", account_id, validation_error)
            return None

    # end method definition

    def search_accounts(self, search: GuidewireAccountSearchModel | dict) -> list[GuidewireAccountResponseModel] | None:
        """Search Guidewire accounts (account search resource).

        Args:
            search (GuidewireAccountSearchModel | dict):
                The search criteria. A dictionary is validated against GuidewireAccountSearchModel and can use the
                snake case or the Guidewire names, e.g. {"accountNumber": "C000212105"} or
                {"company_name": "Armstrong and Company", "city": "Metter"}.

        Returns:
            list[GuidewireAccountResponseModel] | None:
                The found accounts (an empty list if none match), or None if the criteria are invalid or the
                request fails.

        """

        if isinstance(search, dict):
            try:
                search = GuidewireAccountSearchModel.model_validate(search)
            except ValidationError as validation_error:
                self.logger.error("Invalid Guidewire account search; error -> %s", validation_error)
                return None

        return self._search_resources(
            url=self.config()["accountSearchUrl"], search=search, model=GuidewireAccountResponseModel, label="accounts"
        )

    # end method definition

    def create_account(self, account: GuidewireAccountModel | dict) -> GuidewireAccountResponseModel | None:
        """Create a Guidewire account.

        Args:
            account (GuidewireAccountModel | dict):
                The data of the new account. A dictionary is validated against GuidewireAccountModel and can use
                the snake case or the Guidewire names; attributes that are not modelled (e.g. extension fields)
                are set with their Guidewire name.

        Returns:
            GuidewireAccountResponseModel | None:
                The new account (with its ID and account number), or None if the data is invalid or the request
                fails.

        Example:
            >>> gw.create_account({"account_holder": {"contactSubtype": "Company", "companyName": "Acme", ...},
            ...                    "producer_codes": ["pc:6"], "organization_type": "commonownership"})

        """

        if isinstance(account, dict):
            try:
                account = GuidewireAccountModel.model_validate(account)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Guidewire account; error -> %s", validation_error)
                return None

        request_url = self.config()["accountUrl"] + "/accounts"
        self.logger.debug("Create Guidewire account; calling -> %s", request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            json_data=account.to_guidewire(),
            failure_message="Failed to create Guidewire account",
        )
        if response is None:
            return None

        try:
            return GuidewireAccountResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret the new Guidewire account; error -> %s", validation_error)
            return None

    # end method definition

    def update_account(self, account_id: str, changes: dict, checksum: str | None = None) -> bool:
        """Update attributes of a Guidewire account (PATCH).

        Args:
            account_id (str):
                The ID of the account.
            changes (dict):
                The attributes to change - snake case or Guidewire names, validated with the field definitions of
                GuidewireAccountModel, e.g. {"business_operations_description": "Wholesale"}.
            checksum (str | None, optional):
                The checksum of the read account - Guidewire rejects the update if the account changed since.
                Defaults to None (no check).

        Returns:
            bool:
                True if Guidewire updated the account (or there is nothing to change), False if the ID or changes
                are invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, account_id or ""):
            self.logger.error("Invalid Guidewire account ID -> '%s'!", account_id)
            return False

        try:
            attributes = GuidewireAccountModel.to_guidewire_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for Guidewire account -> '%s'; error -> %s", account_id, value_error)
            return False
        if not attributes:
            self.logger.warning("No changes given for Guidewire account -> '%s' - nothing to update.", account_id)
            return True

        body: dict = {"data": {"attributes": attributes}}
        if checksum is not None:
            body["data"]["checksum"] = checksum

        request_url = self.config()["accountUrl"] + "/accounts/" + account_id
        self.logger.debug("Update Guidewire account with ID -> %s; calling -> %s", account_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            json_data=body,
            failure_message="Failed to update Guidewire account with ID -> {}".format(account_id),
        )

        return response is not None

    # end method definition

    def delete_account(self, account_id: str) -> bool:
        """Delete a Guidewire account.

        Args:
            account_id (str):
                The ID of the account.

        Returns:
            bool:
                True if Guidewire deleted the account, False if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, account_id or ""):
            self.logger.error("Invalid Guidewire account ID -> '%s'!", account_id)
            return False

        request_url = self.config()["accountUrl"] + "/accounts/" + account_id
        self.logger.debug("Delete Guidewire account with ID -> %s; calling -> %s", account_id, request_url)

        response = self.do_request(
            method="DELETE",
            url=request_url,
            failure_message="Failed to delete Guidewire account with ID -> {}".format(account_id),
        )

        return response is not None

    # end method definition

    # ------------------------------------------------------------------
    # Policies
    # ------------------------------------------------------------------

    def iter_policies(
        self, query: GuidewirePolicyQueryModel
    ) -> GuidewireResourceIterator[GuidewirePolicyResponseModel]:
        """Iterate over Guidewire policies - reading them page by page.

        Args:
            query (GuidewirePolicyQueryModel):
                The criteria (all must match), fields, sort order, page size and limit.

        Returns:
            GuidewireResourceIterator[GuidewirePolicyResponseModel]:
                The iterator over the policies (check its 'failed' attribute afterwards).

        """

        return self._iter_resources(
            url=self.config()["policyUrl"] + "/policies",
            query=query,
            model=GuidewirePolicyResponseModel,
            label="policies",
        )

    # end method definition

    def get_policies(self, query: GuidewirePolicyQueryModel | None = None) -> list[GuidewirePolicyResponseModel] | None:
        """Get Guidewire policies as a list.

        Args:
            query (GuidewirePolicyQueryModel | None, optional):
                The criteria (all must match), fields, sort order, page size and limit. Defaults to all policies.

        Returns:
            list[GuidewirePolicyResponseModel] | None:
                The policies (an empty list if none match), or None in case of an error.

        """

        policies = self.iter_policies(query=query or GuidewirePolicyQueryModel())
        results = list(policies)
        if policies.failed:
            return None

        self.logger.info("Got %d Guidewire policies.", len(results))

        return results

    # end method definition

    def get_policy(self, policy_id: str, fields: list[str] | None = None) -> GuidewirePolicyResponseModel | None:
        """Get a Guidewire policy by its ID. search_policies() finds policies by number, insured or address.

        Args:
            policy_id (str):
                The ID of the policy, e.g. "pc:Sn09Itxh7Btpc8izhUrtc" (not the policy number).
            fields (list[str] | None, optional):
                The fields to read, e.g. ["*all"]. Defaults to None (the default fields).

        Returns:
            GuidewirePolicyResponseModel | None:
                The policy, or None if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, policy_id or ""):
            self.logger.error("Invalid Guidewire policy ID -> '%s'!", policy_id)
            return None

        request_url = self.config()["policyUrl"] + "/policies/" + policy_id
        self.logger.debug("Get Guidewire policy with ID -> %s; calling -> %s", policy_id, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            params={"fields": ",".join(fields)} if fields else None,
            failure_message="Failed to get Guidewire policy with ID -> {}".format(policy_id),
        )
        if response is None:
            return None

        try:
            return GuidewirePolicyResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Guidewire policy -> %s; error -> %s", policy_id, validation_error)
            return None

    # end method definition

    def search_policies(self, search: GuidewirePolicySearchModel | dict) -> list[GuidewirePolicyResponseModel] | None:
        """Search Guidewire policies (policy search resource).

        Args:
            search (GuidewirePolicySearchModel | dict):
                The search criteria. A dictionary is validated against GuidewirePolicySearchModel and can use the
                snake case or the Guidewire names, e.g. {"policyNumber": "5050680845"} or
                {"company_name": "Armstrong and Company", "state": "GA"}.

        Returns:
            list[GuidewirePolicyResponseModel] | None:
                The found policies (an empty list if none match), or None if the criteria are invalid or the
                request fails.

        Example:
            >>> policies = gw.search_policies({"company_name": "Armstrong and Company"})
            >>> [p.policy_number for p in policies or [] if p.get_field("product.id") == "Manual"]

        """

        if isinstance(search, dict):
            try:
                search = GuidewirePolicySearchModel.model_validate(search)
            except ValidationError as validation_error:
                self.logger.error("Invalid Guidewire policy search; error -> %s", validation_error)
                return None

        return self._search_resources(
            url=self.config()["policySearchUrl"], search=search, model=GuidewirePolicyResponseModel, label="policies"
        )

    # end method definition

    # ------------------------------------------------------------------
    # Claims
    # ------------------------------------------------------------------

    def iter_claims(self, query: GuidewireClaimQueryModel) -> GuidewireResourceIterator[GuidewireClaimResponseModel]:
        """Iterate over Guidewire claims (the claim infos resource) - reading them page by page.

        Args:
            query (GuidewireClaimQueryModel):
                The criteria (all must match), fields, sort order, page size and limit.

        Returns:
            GuidewireResourceIterator[GuidewireClaimResponseModel]:
                The iterator over the claims (check its 'failed' attribute afterwards).

        """

        return self._iter_resources(
            url=self.config()["claimUrl"] + "/claim-infos",
            query=query,
            model=GuidewireClaimResponseModel,
            label="claims",
        )

    # end method definition

    def get_claims(self, query: GuidewireClaimQueryModel | None = None) -> list[GuidewireClaimResponseModel] | None:
        """Get Guidewire claims (claim infos) as a list.

        Args:
            query (GuidewireClaimQueryModel | None, optional):
                The criteria (all must match), fields, sort order, page size and limit. Defaults to all claims.

        Returns:
            list[GuidewireClaimResponseModel] | None:
                The claims (an empty list if none match), or None in case of an error.

        """

        claims = self.iter_claims(query=query or GuidewireClaimQueryModel())
        results = list(claims)
        if claims.failed:
            return None

        self.logger.info("Got %d Guidewire claims.", len(results))

        return results

    # end method definition

    def get_claim(self, claim_id: str, fields: list[str] | None = None) -> GuidewireClaimResponseModel | None:
        """Get a Guidewire claim by its ID. search_claims() finds claims by number, policy or insured.

        Args:
            claim_id (str):
                The ID of the claim (not the claim number).
            fields (list[str] | None, optional):
                The fields to read, e.g. ["*all"]. Defaults to None (the default fields).

        Returns:
            GuidewireClaimResponseModel | None:
                The claim, or None if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, claim_id or ""):
            self.logger.error("Invalid Guidewire claim ID -> '%s'!", claim_id)
            return None

        request_url = self.config()["claimUrl"] + "/claims/" + claim_id
        self.logger.debug("Get Guidewire claim with ID -> %s; calling -> %s", claim_id, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            params={"fields": ",".join(fields)} if fields else None,
            failure_message="Failed to get Guidewire claim with ID -> {}".format(claim_id),
        )
        if response is None:
            return None

        try:
            return GuidewireClaimResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Guidewire claim -> %s; error -> %s", claim_id, validation_error)
            return None

    # end method definition

    def search_claims(self, search: GuidewireClaimSearchModel | dict) -> list[GuidewireClaimResponseModel] | None:
        """Search Guidewire claims (claim search resource).

        Args:
            search (GuidewireClaimSearchModel | dict):
                The search criteria. A dictionary is validated against GuidewireClaimSearchModel and can use the
                snake case or the Guidewire names, e.g. {"claimNumber": "235-53-365870"}.

        Returns:
            list[GuidewireClaimResponseModel] | None:
                The found claims (an empty list if none match), or None if the criteria are invalid or the request
                fails.

        """

        if isinstance(search, dict):
            try:
                search = GuidewireClaimSearchModel.model_validate(search)
            except ValidationError as validation_error:
                self.logger.error("Invalid Guidewire claim search; error -> %s", validation_error)
                return None

        return self._search_resources(
            url=self.config()["claimSearchUrl"], search=search, model=GuidewireClaimResponseModel, label="claims"
        )

    # end method definition

    def create_claim(self, claim: GuidewireClaimModel | dict) -> GuidewireClaimResponseModel | None:
        """Create a Guidewire claim (first notice of loss).

        Args:
            claim (GuidewireClaimModel | dict):
                The data of the new claim. A dictionary is validated against GuidewireClaimModel and can use the
                snake case or the Guidewire names; attributes that are not modelled (e.g. extension fields) are
                set with their Guidewire name.

        Returns:
            GuidewireClaimResponseModel | None:
                The new claim, or None if the data is invalid or the request fails.

        Example:
            >>> gw.create_claim({"policy_number": "5050680845", "loss_date": "2026-11-30T10:00:00Z",
            ...                  "loss_cause": "vehcollision", "description": "Rear-end collision"})

        """

        if isinstance(claim, dict):
            try:
                claim = GuidewireClaimModel.model_validate(claim)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Guidewire claim; error -> %s", validation_error)
                return None

        request_url = self.config()["claimUrl"] + "/claims"
        self.logger.debug("Create Guidewire claim for policy -> '%s'; calling -> %s", claim.policy_number, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            json_data=claim.to_guidewire(),
            failure_message="Failed to create Guidewire claim for policy -> '{}'".format(claim.policy_number),
        )
        if response is None:
            return None

        try:
            return GuidewireClaimResponseModel.model_validate(_resource_data(response.get("data") or {}))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret the new Guidewire claim; error -> %s", validation_error)
            return None

    # end method definition

    def update_claim(self, claim_id: str, changes: dict, checksum: str | None = None) -> bool:
        """Update attributes of a Guidewire claim (PATCH).

        Args:
            claim_id (str):
                The ID of the claim.
            changes (dict):
                The attributes to change - snake case or Guidewire names, validated with the field definitions of
                GuidewireClaimModel, e.g. {"description": "Updated description"}.
            checksum (str | None, optional):
                The checksum of the read claim - Guidewire rejects the update if the claim changed since. Defaults
                to None (no check).

        Returns:
            bool:
                True if Guidewire updated the claim (or there is nothing to change), False if the ID or changes are
                invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, claim_id or ""):
            self.logger.error("Invalid Guidewire claim ID -> '%s'!", claim_id)
            return False

        try:
            attributes = GuidewireClaimModel.to_guidewire_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for Guidewire claim -> '%s'; error -> %s", claim_id, value_error)
            return False
        if not attributes:
            self.logger.warning("No changes given for Guidewire claim -> '%s' - nothing to update.", claim_id)
            return True

        body: dict = {"data": {"attributes": attributes}}
        if checksum is not None:
            body["data"]["checksum"] = checksum

        request_url = self.config()["claimUrl"] + "/claims/" + claim_id
        self.logger.debug("Update Guidewire claim with ID -> %s; calling -> %s", claim_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            json_data=body,
            failure_message="Failed to update Guidewire claim with ID -> {}".format(claim_id),
        )

        return response is not None

    # end method definition

    def delete_claim(self, claim_id: str) -> bool:
        """Delete a Guidewire claim.

        Args:
            claim_id (str):
                The ID of the claim.

        Returns:
            bool:
                True if Guidewire deleted the claim, False if the ID is invalid or the request fails.

        """

        if not re.fullmatch(GUIDEWIRE_ID_PATTERN, claim_id or ""):
            self.logger.error("Invalid Guidewire claim ID -> '%s'!", claim_id)
            return False

        request_url = self.config()["claimUrl"] + "/claims/" + claim_id
        self.logger.debug("Delete Guidewire claim with ID -> %s; calling -> %s", claim_id, request_url)

        response = self.do_request(
            method="DELETE",
            url=request_url,
            failure_message="Failed to delete Guidewire claim with ID -> {}".format(claim_id),
        )

        return response is not None

    # end method definition

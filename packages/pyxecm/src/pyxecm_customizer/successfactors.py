"""SuccessFactors module to read and update users and employees of SAP SuccessFactors (OData V2 API).

APIs used (all through do_request(), the one place that talks to SuccessFactors):
* OData V2 API (<as_url>/User, /UserAccount, /PerPerson, /PerPersonal, /PerEmail, /Country, /upsert, $metadata).
See https://help.sap.com/docs/SAP_SUCCESSFACTORS_PLATFORM/d599f15995d348a1b45ba5603e2aba9b.

Login (see SuccessFactors.authenticate()): OAuth2 with a SAML assertion from the SuccessFactors IdP
(see https://community.sap.com/t5/enterprise-resource-planning-blogs-by-members/how-to-initiate-an-oauth-connection-to-successfactors-employee-central/ba-p/13332388).

Entities and models (see successfactors_models.py):
* The list methods take a query model with the criteria (they become an OData $filter) and return typed
  entities:
      get_<objects>(query)    -> list[SuccessFactors<Object>ResponseModel] | None   (all matching entities)
      iter_<objects>(query)   -> SuccessFactorsRecordIterator[...]                  (page by page; see 'failed')
  for users and employees (Employee Central person entities).
* get_user(id), get_user_account(username) and get_country(code) read one entity; update_user() and
  update_user_email() change a user.
* The response models type the standard properties and keep all other properties - custom fields included -
  as they are (SuccessFactorsResponseModel.get_field()).

Errors: the methods don't raise for SuccessFactors or connection errors. Read methods return None (iterators set
'failed'), write methods False; the reason is logged. Invalid query criteria are rejected when the query model
is created (pydantic.ValidationError, a ValueError).

Example:
    >>> sf = SuccessFactors(base_url="https://apisalesdemo2.successfactors.eu", as_url=".../odata/v2/", ...)
    >>> account = sf.get_user_account("twalker")
    >>> sf.update_user(account.person_id_external, {"email": "twalker@example.com"})

"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import json
import logging
import re
import time
import urllib.parse
from collections.abc import Iterator

import requests
import xmltodict
from pydantic import BaseModel, ValidationError

from .successfactors_models import (
    SUCCESSFACTORS_NAME_PATTERN,
    SuccessFactorsCountryResponseModel,
    SuccessFactorsEmailResponseModel,
    SuccessFactorsEmployeeQueryModel,
    SuccessFactorsPersonalResponseModel,
    SuccessFactorsPersonResponseModel,
    SuccessFactorsRecordResponseModel,
    SuccessFactorsResponseModel,
    SuccessFactorsUserAccountResponseModel,
    SuccessFactorsUserModel,
    SuccessFactorsUserQueryModel,
    SuccessFactorsUserResponseModel,
    odata_string,
)

__all__ = ["SuccessFactors", "SuccessFactorsRecordIterator"]

default_logger = logging.getLogger("pyxecm_customizer.sucessfactors")

request_login_headers = {
    "Content-Type": "application/x-www-form-urlencoded",  # "application/json",
    "Accept": "application/json",
}

REQUEST_TIMEOUT = 60.0
REQUEST_MAX_RETRIES = 5
REQUEST_RETRY_DELAY = 60.0
REQUEST_RETRY_STATUS_CODES = (429, 500, 502, 503, 504)

# The response models of the Employee Central entities of SuccessFactors.get_employees() (others: a generic model).
EMPLOYEE_MODELS: dict[str, type[SuccessFactorsResponseModel]] = {
    "PerPerson": SuccessFactorsPersonResponseModel,
    "PerPersonal": SuccessFactorsPersonalResponseModel,
    "PerEmail": SuccessFactorsEmailResponseModel,
}


class _SuccessFactorsReadError(Exception):
    """Internal signal that reading entities failed (the error has been logged already)."""


def _failed_read() -> Iterator:
    """Return the entities of a read that already failed (a SuccessFactorsRecordIterator sets 'failed' on first use)."""

    raise _SuccessFactorsReadError
    yield  # pragma: no cover - makes this function a generator


class SuccessFactorsRecordIterator[T](Iterator[T]):
    """Iterator over SuccessFactors entities (e.g. users), read page by page while iterating.

    SuccessFactors returns lists in pages (server-side paging) - only one page is held in memory at a time.
    Errors are logged and end the iteration; afterwards the attribute 'failed' tells whether the iteration ended
    because of an error (True) or because all entities have been read (False).

    Example:
        >>> users = sf.iter_users(SuccessFactorsUserQueryModel(departments=["Sales"]))
        >>> for user in users:
        ...     print(user.username, user.email)
        >>> if users.failed:
        ...     print("Not all users could be read!")

    """

    def __init__(self, records: Iterator[T]) -> None:
        """Initialize the iterator.

        Args:
            records (Iterator[T]):
                The underlying generator that reads the entities page by page.

        """

        self._records = records
        self.failed = False

    # end method definition

    def __next__(self) -> T:
        """Return the next entity (reading the next page from SuccessFactors if required).

        Returns:
            T:
                The next entity.

        Raises:
            StopIteration:
                If all entities have been read or an error occurred (see 'failed').

        """

        try:
            return next(self._records)
        except _SuccessFactorsReadError:
            self.failed = True
            raise StopIteration from None

    # end method definition


class SuccessFactors:
    """Class SuccessFactors is used to retrieve and automate settings in SuccessFactors."""

    logger: logging.Logger = default_logger

    def __init__(
        self,
        base_url: str,
        as_url: str,
        client_id: str,
        client_secret: str,
        username: str = "",
        password: str = "",
        company_id: str = "",
        authorization_url: str = "",
        logger: logging.Logger = default_logger,
    ) -> None:
        """Initialize the SuccessFactors object.

        Args:
            base_url (str):
                The base URL of the SuccessFactors tenant.
            as_url (str):
                The Application Service URL of the SuccessFactors tenant.
            client_id (str):
                The SuccessFactors Client ID.
            client_secret (str):
                The SuccessFactors Client Secret.
            username (str, optional):
                The user name in SuccessFactors.
            password (str, optional):
                The password of the SuccessFactors user.
            company_id (str, optional):
                The SuccessFactors company ID.
            authorization_url (str, optional):
                URL for SuccessFactors login.
                If not given it will be constructed with default values using base_url.
            logger (logging.Logger, optional):
                The logging object to use for all log messages. Defaults to default_logger.

        """
        if logger != default_logger:
            self.logger = logger.getChild("successfactors")
            for logfilter in logger.filters:
                self.logger.addFilter(logfilter)

        successfactors_config = {}

        # this class assumes that the base URL is provided without
        # a trailing "/". Otherwise the trailing slash is removed.
        base_url = base_url.removesuffix("/")

        # Set the authentication endpoints and credentials
        successfactors_config["baseUrl"] = base_url
        successfactors_config["asUrl"] = as_url.rstrip("/") + "/"  # the entity set is appended
        successfactors_config["clientId"] = client_id
        successfactors_config["clientSecret"] = client_secret
        successfactors_config["username"] = username.split("@", maxsplit=1)[
            0
        ]  # we don't want the company ID in the user name
        successfactors_config["password"] = password
        if company_id:
            successfactors_config["companyId"] = company_id
        elif "@" in username:
            # if the company ID is not provided as a parameter
            # we check if it is included in the username:
            company_id = username.split("@")[1]
            successfactors_config["companyId"] = company_id
        if authorization_url:
            successfactors_config["authenticationUrl"] = authorization_url
        else:
            successfactors_config["authenticationUrl"] = successfactors_config["baseUrl"] + "/oauth/token"

        successfactors_config["idpUrl"] = successfactors_config["baseUrl"] + "/oauth/idp"

        if not username:
            # Set the data for the token request
            successfactors_config["authenticationData"] = {
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            }
        else:
            # Set the data for the token request
            successfactors_config["authenticationData"] = {
                "grant_type": "urn:ietf:params:oauth:grant-type:saml2-bearer",
                "company_id": successfactors_config["companyId"],
                "username": successfactors_config["username"],
                "password": password,
                "client_id": client_id,
                "client_secret": client_secret,
            }

        successfactors_config["idpData"] = {
            "client_id": client_id,
            "user_id": successfactors_config["username"],
            "token_url": successfactors_config["authenticationUrl"],
            "private_key": client_secret,
        }

        self._config = successfactors_config
        self._access_token = None
        self._assertion = None

    # end method definition

    def config(self) -> dict:
        """Return the configuration dictionary.

        Returns:
            dict:
                The configuration dictionary.

        """
        return self._config

    # end method definition

    def credentials(self) -> dict:
        """Return the login credentials.

        Returns:
            dict:
                A dictionary with login credentials for SuccessFactors.

        """
        return self.config()["authenticationData"]

    # end method definition

    def idp_data(self) -> dict:
        """Return the IDP data used to request the SAML assertion.

        Returns:
            dict:
                A dictionary with IDP data for SuccessFactors.

        """
        return self.config()["idpData"]

    # end method definition

    def request_header(self, content_type: str = "application/json") -> dict:
        """Return the request header used for Application calls.

        Consists of Bearer access token and Content Type

        Args:
            content_type (str, optional):
                The content type for the request. Defaults to "application/json".

        Returns:
            dict:
                The request header values.

        """

        request_header = {
            "Authorization": "Bearer {}".format(self._access_token),
            "Content-Type": content_type,
            "Accept": content_type,
        }
        return request_header

    # end method definition

    def do_request(
        self,
        url: str,
        method: str = "GET",
        headers: dict | None = None,
        data: dict | None = None,
        json_data: dict | None = None,
        params: dict | None = None,
        timeout: float = REQUEST_TIMEOUT,
        show_error: bool = True,
        show_warning: bool = False,
        warning_message: str = "",
        failure_message: str = "",
        success_message: str = "",
        max_retries: int = REQUEST_MAX_RETRIES,
        retry_delay: float = REQUEST_RETRY_DELAY,
        retry_status_codes: tuple[int, ...] = REQUEST_RETRY_STATUS_CODES,
        parse_request_response: bool = True,
    ) -> dict | requests.Response | None:
        """Execute an HTTP request with retries for transient failures.

        Returns parsed JSON by default. Returns the raw response only when
        `parse_request_response` is False.

        Args:
            url (str):
                The URL to send the request to.
            method (str, optional):
                The HTTP method (GET, POST, etc.). Defaults to "GET".
            headers (dict | None, optional):
                The request headers. Defaults to None.
            data (dict | None, optional):
                The request payload sent as form data. Defaults to None.
            json_data (dict | None, optional):
                The request payload sent as JSON. Defaults to None.
            params (dict | None, optional):
                The query parameters (e.g. the OData query options). Defaults to None.
            timeout (float, optional):
                The timeout for the request in seconds. Defaults to REQUEST_TIMEOUT.
            show_error (bool, optional):
                Whether to log an error if the request fails. If False, a warning is logged
                only if show_warning is True. Defaults to True.
            show_warning (bool, optional):
                Whether to log a warning if the request fails (used if show_error is False
                or for timeouts and connection errors). Defaults to False.
            warning_message (str, optional):
                Specific warning message. If not given the failure_message is used.
            failure_message (str, optional):
                Description of the failed action, used in log messages.
            success_message (str, optional):
                Message that is logged if the request succeeds.
            max_retries (int, optional):
                The maximum number of retries. Defaults to REQUEST_MAX_RETRIES.
            retry_delay (float, optional):
                The base delay in seconds between retries. The delay is multiplied
                by the number of the retry. Defaults to REQUEST_RETRY_DELAY.
            retry_status_codes (tuple[int, ...], optional):
                The HTTP status codes that trigger a retry. Defaults to REQUEST_RETRY_STATUS_CODES.
            parse_request_response (bool, optional):
                Whether the response should be parsed as JSON into a dictionary.
                If False, the raw response is returned. Defaults to True.

        Returns:
            dict | requests.Response | None:
                The parsed response, or the raw response if parse_request_response is False.
                None in case of an error.

        """

        retries = 0
        reauthenticated = False
        message = failure_message or "request"

        while True:
            try:
                response = requests.request(
                    method=method,
                    url=url,
                    headers=headers,
                    data=data,
                    json=json_data,
                    params=params,
                    timeout=timeout,
                )
            except requests.exceptions.Timeout:
                if show_warning:
                    self.logger.warning(
                        "%s. The request timed out.",
                        warning_message or message,
                    )
                elif show_error:
                    self.logger.error(
                        "Failed to %s. The request timed out.",
                        message,
                    )
                else:
                    self.logger.debug(
                        "Failed to %s. The request timed out.",
                        message,
                    )
            except requests.exceptions.ConnectionError:
                if show_warning:
                    self.logger.warning(
                        "Cannot connect to SuccessFactors while trying to %s.",
                        warning_message or message,
                    )
                elif show_error:
                    self.logger.error(
                        "Cannot connect to SuccessFactors while trying to %s.",
                        message,
                    )
                else:
                    self.logger.debug(
                        "Cannot connect to SuccessFactors while trying to %s.",
                        message,
                    )
            except requests.exceptions.RequestException as exception:
                if show_error:
                    self.logger.error(
                        "Failed to %s; error -> %s",
                        message,
                        exception,
                    )
                elif show_warning:
                    self.logger.warning(
                        "%s; warning -> %s",
                        warning_message or message,
                        exception,
                    )
                else:
                    self.logger.debug(
                        "Failed to %s; debug -> %s",
                        message,
                        exception,
                    )
                return None
            else:
                if response.ok:
                    if success_message:
                        self.logger.info(success_message)
                    if parse_request_response:
                        return self.parse_request_response(response_object=response)
                    return response

                # An expired access token - re-authenticate once and repeat the request:
                if response.status_code == 401 and headers and "Authorization" in headers and not reauthenticated:
                    self.logger.debug("SuccessFactors session has expired - try to re-authenticate...")
                    reauthenticated = True
                    if self.authenticate(revalidate=True):
                        headers = {**headers, "Authorization": "Bearer {}".format(self._access_token)}
                        continue

                if response.status_code not in retry_status_codes:
                    if show_error:
                        self.logger.error(
                            "%s; status -> %s; error -> %s",
                            message,
                            response.status_code,
                            response.text,
                        )
                    elif show_warning:
                        self.logger.warning(
                            "%s; status -> %s; warning -> %s",
                            warning_message or message,
                            response.status_code,
                            response.text,
                        )
                    else:
                        self.logger.debug(
                            "Status -> %s; debug -> %s",
                            response.status_code,
                            response.text,
                        )
                    if parse_request_response:
                        return None
                    return response

                self.logger.warning(
                    "Failed to %s due to transient status -> %s.",
                    message,
                    response.status_code,
                )

            retries += 1
            if retries <= max_retries:
                retry_interval = retries * retry_delay
                self.logger.info("Retrying in %s seconds...", str(retry_interval))
                time.sleep(retry_interval)
            else:
                break

        self.logger.error(
            "Failed to %s after %s retries.",
            message,
            str(max_retries),
        )
        return None

    # end method definition

    def parse_request_response(
        self,
        response_object: requests.Response,
        additional_error_message: str = "",
        show_error: bool = True,
    ) -> dict | None:
        """Convert the request response (JSON) to a Python dict in a safe way.

        It also handles exceptions. It first tries to load the response.text
        via json.loads() that produces a dict output. Only if response.text is
        not set or is empty it just converts the response_object to a dict using
        the vars() built-in method.

        Args:
            response_object (requests.Response):
                This is the response object delivered by the request call.
            additional_error_message (str, optional):
                Provide a more specific error message in case of an error.
            show_error (bool, optional):
                True: write an error to the log file.
                False: write a warning to the log file. Defaults to True.

        Returns:
            dict | None:
                The response information or None in case of an error.

        """

        if not response_object:
            return None

        try:
            dict_object = json.loads(response_object.text) if response_object.text else vars(response_object)
        except json.JSONDecodeError as exception:
            if additional_error_message:
                message = "Cannot decode response as JSON. {}; error -> {}".format(
                    additional_error_message,
                    exception,
                )
            else:
                message = "Cannot decode response as JSON; error -> {}".format(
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

    def get_saml_assertion(self) -> str | None:
        """Get SAML Assertion for SuccessFactors authentication.

        Returns:
            str | None:
                The SAML assertion. Also stores the assertion in self._assertion.
                Returns None in case of an error.

        """

        request_url = self.config()["idpUrl"]

        self.logger.debug(
            "Requesting SuccessFactors SAML Assertion from -> %s",
            request_url,
        )

        idp_post_body = self.config()["idpData"]

        self._assertion = None

        response = self.do_request(
            url=request_url,
            method="POST",
            data=idp_post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to request a SuccessFactors SAML Assertion",
            show_warning=False,
            parse_request_response=False,
        )
        if not response:
            return None

        assertion = response.text
        self._assertion = assertion
        self.logger.debug("Assertion -> %s", self._assertion)
        return assertion

    # end method definition

    def authenticate(self, revalidate: bool = False) -> str | None:
        """Authenticate at SuccessFactors with client ID and client secret.

        Args:
            revalidate (bool, optional):
                Determine if a re-authentication is enforced
                (e.g. if session has timed out with 401 error).

        Returns:
            str | None:
                Access token. Also stores access token in self._access_token. None in case of error

        """

        if not self._assertion:
            self._assertion = self.get_saml_assertion()
            if not self._assertion:
                self.logger.error(
                    "Cannot request SuccessFactors Access Token without SAML assertion.",
                )
                return None

        # Already authenticated and session still valid?
        if self._access_token and not revalidate:
            self.logger.debug(
                "Session still valid - return existing access token -> %s",
                str(self._access_token),
            )
            return self._access_token

        request_url = self.config()["authenticationUrl"]

        self.logger.debug(
            "Requesting SuccessFactors Access Token from -> %s",
            request_url,
        )

        authenticate_post_body = dict(self.credentials())  # don't store the assertion in the configuration
        authenticate_post_body["assertion"] = self._assertion

        self._access_token = None

        response = self.do_request(
            url=request_url,
            method="POST",
            data=authenticate_post_body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to request a SuccessFactors Access Token",
            show_warning=True,
            warning_message="Unable to connect to -> {}".format(request_url),
        )
        if not response:
            return None

        authenticate_dict = response
        if not authenticate_dict or "access_token" not in authenticate_dict:
            return None
        # Store authentication access_token:
        self._access_token = authenticate_dict["access_token"]
        self.logger.debug("Access Token -> %s", self._access_token)

        return self._access_token

    # end method definition

    def _iter_records[T: BaseModel](
        self,
        entity: str,
        params: dict[str, str],
        model: type[T],
        label: str,
        limit: int | None = None,
    ) -> SuccessFactorsRecordIterator[T]:
        """Return an iterator over the entities of an entity set, read page by page.

        The foundation of the list and iterator methods (get_users() / iter_users(), ...). The first page is
        requested with the OData query options, further pages through the "__next" link of the previous page
        (server-side paging). Reading stops at the limit.

        Args:
            entity (str):
                The entity set, e.g. "User" or "PerPerson".
            params (dict[str, str]):
                The OData query options ($filter, $select, $top, $format).
            model (type[T]):
                The response model the entities are validated into.
            label (str):
                The (plural) name of the entities for log messages, e.g. "users".
            limit (int | None, optional):
                The maximum number of entities. Defaults to None (all).

        Returns:
            SuccessFactorsRecordIterator[T]:
                The iterator over the entities (see SuccessFactorsRecordIterator.failed for errors).

        """

        if not re.fullmatch(SUCCESSFACTORS_NAME_PATTERN, entity or ""):
            self.logger.error("Invalid SuccessFactors entity -> '%s'!", entity)
            return SuccessFactorsRecordIterator(_failed_read())

        def read_records() -> Iterator[T]:
            if not self._access_token and not self.authenticate():
                raise _SuccessFactorsReadError
            count = 0
            request_url, request_params = self.config()["asUrl"] + entity, params
            while True:
                response = self.do_request(
                    url=request_url,
                    method="GET",
                    headers=self.request_header(),
                    params=request_params,
                    failure_message="Failed to get SuccessFactors {}".format(label),
                )
                if response is None:
                    raise _SuccessFactorsReadError
                data = response.get("d") or {}
                records = data.get("results", []) if isinstance(data, dict) else data
                for record in records:
                    if limit is not None and count >= limit:
                        return
                    try:
                        yield model.model_validate(record)
                    except ValidationError as validation_error:
                        self.logger.error("Cannot interpret SuccessFactors %s; error -> %s", label, validation_error)
                        raise _SuccessFactorsReadError from validation_error
                    count += 1
                next_url = data.get("__next") if isinstance(data, dict) else None
                if not next_url or (limit is not None and count >= limit):
                    return
                # The "__next" link carries all query options (and the skip token):
                request_url, request_params = next_url, None

        self.logger.info("Get SuccessFactors %s (limit -> %s)...", label, str(limit))

        return SuccessFactorsRecordIterator(read_records())

    # end method definition

    def get_country(self, code: str) -> SuccessFactorsCountryResponseModel | None:
        """Get a country of the SuccessFactors foundation data by its code.

        Args:
            code (str):
                The three-letter code of the country, e.g. "USA".

        Returns:
            SuccessFactorsCountryResponseModel | None:
                The country, or None if the code is missing or the request fails.

        """

        if not code:
            self.logger.error("Missing SuccessFactors country code!")
            return None

        if not self._access_token and not self.authenticate():
            return None

        request_url = self.config()["asUrl"] + "Country(code={})".format(
            urllib.parse.quote(odata_string(code), safe="'")
        )

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=self.request_header(),
            params={"$format": "json"},
            failure_message="Failed to get SuccessFactors country -> '{}'".format(code),
        )
        if response is None:
            return None

        try:
            return SuccessFactorsCountryResponseModel.model_validate(response.get("d") or {})
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret SuccessFactors country -> '%s'; error -> %s", code, validation_error)
            return None

    # end method definition

    def get_countries(self, limit: int | None = None) -> list[SuccessFactorsCountryResponseModel] | None:
        """Get the countries of the SuccessFactors foundation data.

        Args:
            limit (int | None, optional):
                The maximum number of countries. Defaults to None (all).

        Returns:
            list[SuccessFactorsCountryResponseModel] | None:
                The countries, or None in case of an error.

        """

        params = {"$format": "json"}
        if limit is not None:
            params["$top"] = str(limit)
        countries = self._iter_records(
            entity="Country", params=params, model=SuccessFactorsCountryResponseModel, label="countries", limit=limit
        )
        results = list(countries)
        if countries.failed:
            return None

        self.logger.info("Got %d SuccessFactors countries.", len(results))

        return results

    # end method definition

    def get_user(self, user_id: str) -> SuccessFactorsUserResponseModel | None:
        """Get a SuccessFactors user by its ID (key predicate - also inactive users).

        Args:
            user_id (str):
                The ID of the user, e.g. "106020". This is NOT the login name - see get_users() with
                `usernames` or get_user_account().

        Returns:
            SuccessFactorsUserResponseModel | None:
                The user, or None if the ID is missing or the request fails.

        """

        if not user_id:
            self.logger.error("Missing SuccessFactors user ID!")
            return None

        if not self._access_token and not self.authenticate():
            return None

        request_url = self.config()["asUrl"] + "User({})".format(urllib.parse.quote(odata_string(user_id), safe="'"))
        self.logger.debug("Get SuccessFactors user with ID -> %s; calling -> %s", user_id, request_url)

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=self.request_header(),
            params={"$format": "json"},
            failure_message="Failed to get SuccessFactors user with ID -> {}".format(user_id),
        )
        if response is None:
            return None

        try:
            return SuccessFactorsUserResponseModel.model_validate(response.get("d") or {})
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret SuccessFactors user -> %s; error -> %s", user_id, validation_error)
            return None

    # end method definition

    def iter_users(
        self, query: SuccessFactorsUserQueryModel
    ) -> SuccessFactorsRecordIterator[SuccessFactorsUserResponseModel]:
        """Iterate over SuccessFactors users - reading them page by page.

        Args:
            query (SuccessFactorsUserQueryModel):
                The criteria (all must match), fields and limit. Only active users unless `include_inactive`.

        Returns:
            SuccessFactorsRecordIterator[SuccessFactorsUserResponseModel]:
                The iterator over the users (check its 'failed' attribute afterwards).

        """

        return self._iter_records(
            entity=query.ENTITY,
            params=query.to_params(),
            model=SuccessFactorsUserResponseModel,
            label="users",
            limit=query.limit,
        )

    # end method definition

    def get_users(self, query: SuccessFactorsUserQueryModel) -> list[SuccessFactorsUserResponseModel] | None:
        """Get SuccessFactors users as a list.

        Args:
            query (SuccessFactorsUserQueryModel):
                The criteria (all must match), fields and limit. Only active users unless `include_inactive`.

        Returns:
            list[SuccessFactorsUserResponseModel] | None:
                The users (an empty list if none match), or None in case of an error.

        Example:
            >>> sf.get_users(SuccessFactorsUserQueryModel(usernames=["mburke"], include_inactive=True))

        """

        users = self.iter_users(query=query)
        results = list(users)
        if users.failed:
            return None

        self.logger.info("Got %d SuccessFactors users.", len(results))

        return results

    # end method definition

    def get_user_account(self, username: str) -> SuccessFactorsUserAccountResponseModel | None:
        """Get the SuccessFactors user account of a login name - e.g. for the external ID of the person.

        Args:
            username (str):
                The login name of the user, e.g. "twalker".

        Returns:
            SuccessFactorsUserAccountResponseModel | None:
                The user account (person_id_external is the ID that update_user() needs), or None if the username
                is missing or the request fails (e.g. there is no such account).

        """

        if not username:
            self.logger.error("Missing SuccessFactors username!")
            return None

        if not self._access_token and not self.authenticate():
            return None

        request_url = self.config()["asUrl"] + "UserAccount({})".format(
            urllib.parse.quote(odata_string(username), safe="'")
        )
        self.logger.debug("Get SuccessFactors user account -> '%s'; calling -> %s", username, request_url)

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=self.request_header(),
            params={"$format": "json"},
            failure_message="Failed to get SuccessFactors user account -> '{}'".format(username),
            show_error=False,
            show_warning=True,
        )
        if response is None:
            return None

        try:
            return SuccessFactorsUserAccountResponseModel.model_validate(response.get("d") or {})
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret SuccessFactors user account -> '%s'; error -> %s", username, validation_error
            )
            return None

    # end method definition

    def update_user(self, user_id: str, changes: dict) -> bool:
        """Update properties of a SuccessFactors user, e.g. the password or the email address (MERGE).

        See: https://help.sap.com/docs/SAP_SUCCESSFACTORS_PLATFORM/d599f15995d348a1b45ba5603e2aba9b/47c39724e7654b99a6be2f71fce1c50b.html

        Args:
            user_id (str):
                The ID of the user, e.g. "106020" (not the login name).
            changes (dict):
                The properties to change - snake case or SuccessFactors names, validated with the field
                definitions of SuccessFactorsUserModel, e.g. {"password": "...", "email": "a@b.com"}.

        Returns:
            bool:
                True if SuccessFactors updated the user (or there is nothing to change), False if the ID or changes
                are invalid or the request fails.

        """

        if not user_id:
            self.logger.error("Missing SuccessFactors user ID!")
            return False

        try:
            properties = SuccessFactorsUserModel.to_successfactors_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for SuccessFactors user -> '%s'; error -> %s", user_id, value_error)
            return False
        if not properties:
            self.logger.warning("No changes given for SuccessFactors user -> '%s' - nothing to update.", user_id)
            return True

        if not self._access_token and not self.authenticate():
            return False

        request_url = self.config()["asUrl"] + "User({})".format(urllib.parse.quote(odata_string(user_id), safe="'"))

        request_header = self.request_header()
        # The MERGE header tells SuccessFactors to change only the given properties:
        request_header["X-HTTP-METHOD"] = "MERGE"

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=request_header,
            json_data=properties,
            failure_message="Failed to update SuccessFactors user with ID -> {}".format(user_id),
        )
        if response is None:
            return False

        self.logger.debug("SuccessFactors user with ID -> %s updated successfully.", user_id)

        return True

    # end method definition

    def iter_employees(
        self, query: SuccessFactorsEmployeeQueryModel
    ) -> SuccessFactorsRecordIterator[SuccessFactorsResponseModel]:
        """Iterate over Employee Central person entities (PerPerson, PerPersonal, PerEmail, ...) page by page.

        Args:
            query (SuccessFactorsEmployeeQueryModel):
                The entity set, the criteria (all must match), fields and limit.

        Returns:
            SuccessFactorsRecordIterator[SuccessFactorsResponseModel]:
                The iterator over the entities - typed for the entities of EMPLOYEE_MODELS (e.g.
                SuccessFactorsPersonResponseModel for "PerPerson"), SuccessFactorsRecordResponseModel otherwise.

        """

        return self._iter_records(
            entity=query.entity,
            params=query.to_params(),
            model=EMPLOYEE_MODELS.get(query.entity, SuccessFactorsRecordResponseModel),
            label=query.entity + " entities",
            limit=query.limit,
        )

    # end method definition

    def get_employees(self, query: SuccessFactorsEmployeeQueryModel) -> list[SuccessFactorsResponseModel] | None:
        """Get Employee Central person entities (PerPerson, PerPersonal, PerEmail, ...) as a list.

        Args:
            query (SuccessFactorsEmployeeQueryModel):
                The entity set, the criteria (all must match), fields and limit.

        Returns:
            list[SuccessFactorsResponseModel] | None:
                The entities (an empty list if none match), or None in case of an error.

        Example:
            >>> sf.get_employees(SuccessFactorsEmployeeQueryModel(entity="PerPersonal", filters={"lastName": "Lawson"}))

        """

        employees = self.iter_employees(query=query)
        results = list(employees)
        if employees.failed:
            return None

        self.logger.info("Got %d SuccessFactors %s entities.", len(results), query.entity)

        return results

    # end method definition

    def get_entities_metadata(self, entities: list | None = None) -> dict | None:
        """Get the schema (metadata) for a list of entities (list can be empty to get it for all).

        IMPORTANT: A metadata request using $metadata returns an XML serialization of the service,
        including the entity data model (EDM) and the service operation descriptions.
        The metadata response supports only application/xml type.

        Args:
            entities (list | None, optional):
                A list of entities to deliver metadata for.

        Returns:
            dict | None:
                Dictionary with the SuccessFactors object data or None in case the request failed.

        """

        if not self._access_token and not self.authenticate():
            return None

        request_url = self.config()["asUrl"]
        if entities:
            request_url += "{}/".format(",".join(entities))
        request_url += "$metadata"

        request_header = self.request_header()
        request_header["Accept"] = "application/xml"

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to retrieve entity data",
            parse_request_response=False,
        )
        if response and response.status_code == 200:
            return xmltodict.parse(response.text)
        else:
            return None

    # end method definition

    def get_entity_metadata(self, entity: str) -> dict | None:
        """Get the schema (metadata) for an entity.

        Args:
            entity (str):
                The entity to deliver metadata for.

        Returns:
            dict | None:
                Dictionary with the SuccessFactors object data or None in case the request failed.

        """

        if not self._access_token and not self.authenticate():
            return None

        if not entity:
            return None

        request_url = self.config()["asUrl"] + "Entity({})?$format=JSON".format(
            urllib.parse.quote(odata_string(entity), safe="'"),
        )

        request_header = self.request_header()

        response = self.do_request(
            url=request_url,
            method="GET",
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to retrieve entity data",
        )
        return response

    # end method definition

    def update_user_email(self, user_id: str, email_address: str, email_type: int = 8448) -> bool:
        """Set an email address of a person of Employee Central (upsert of PerEmail).

        See: https://help.sap.com/docs/SAP_SUCCESSFACTORS_PLATFORM/d599f15995d348a1b45ba5603e2aba9b/7b3daeb3d77d491bb401345eede34bb5.html

        Args:
            user_id (str):
                The external ID of the person (personIdExternal, e.g. "106020").
            email_address (str):
                The new email address.
            email_type (int, optional):
                The type of the email address (picklist option ID). Defaults to 8448 (business).

        Returns:
            bool:
                True if SuccessFactors set the email address, False if the input is missing or the request fails.

        """

        if not user_id or not email_address:
            self.logger.error("Missing SuccessFactors user ID or email address!")
            return False

        if not self._access_token and not self.authenticate():
            return False

        request_url = self.config()["asUrl"] + "upsert"

        update_data = {
            "__metadata": {
                "uri": "PerEmail(emailType={},personIdExternal={})".format(
                    odata_string(email_type), odata_string(user_id)
                ),
                "type": "SFOData.PerEmail",
            },
            "emailAddress": email_address,
        }

        response = self.do_request(
            url=request_url,
            method="POST",
            headers=self.request_header(),
            json_data=update_data,
            params={"$format": "json"},
            failure_message="Failed to set email of SuccessFactors user with ID -> {}".format(user_id),
        )
        if response is None:
            return False

        # The upsert answers 200 also if it failed - the status of each entity tells:
        results = response.get("d")
        errors = (
            [r for r in results if isinstance(r, dict) and r.get("status") == "ERROR"]
            if isinstance(results, list)
            else []
        )
        if errors:
            self.logger.error(
                "Failed to set email of SuccessFactors user with ID -> %s; error -> %s",
                user_id,
                errors[0].get("message"),
            )
            return False

        self.logger.debug("Email of SuccessFactors user with ID -> %s set to -> %s.", user_id, email_address)

        return True

    # end method definition

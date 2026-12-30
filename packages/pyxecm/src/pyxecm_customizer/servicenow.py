"""ServiceNow module to read records of a ServiceNow instance and to load knowledge base articles in bulk.

APIs used (all through do_request(), the central place for the requests of this class):
* Table API (/api/now/table/<table>): records - knowledge base articles, customer service cases, customer
  accounts, product models and versions, categories, knowledge bases, attachments.
* Aggregate API (/api/now/stats/<table>): record counts.
* Attachment API (/api/now/attachment/<sys_id>/file): attachment downloads.
See https://developer.servicenow.com.

Login (see ServiceNow.__init__()):
* "basic" - a named ServiceNow user with a ServiceNow password (e.g. an integration user).
* "oauth" - OAuth client credentials.
* "ad" - the AD (domain) user through the single sign-on of the instance: the login form of its identity provider
  (e.g. OpenText IAM for support.opentext.com), the SAML response back to ServiceNow, then the session cookies with
  the session's CSRF token (see login_ad()). The password is submitted only once per login; a rejected password
  ends all further attempts of the object (no account lockout from retries).

Usage:
* Data loading (payload processing): load_articles() reads the knowledge base articles of a table in parallel
  threads, downloads their attachments, adds the names of related records and collects everything in a Data
  frame (get_data()).
* Typed getters (see servicenow_models.py) - query models with the criteria, typed records:
      get_<objects>(query)    -> list[ServiceNow<Object>ResponseModel] | None   (all matching records)
      iter_<objects>(query)   -> ServiceNowRecordIterator[...]                  (page by page; see 'failed')
  for cases, accounts, knowledge articles, products and product versions; get_<object>(number or sys_id) reads
  one record. Field-level access rules of the instance decide which fields a user gets.
* Attachments: get_attachments(article number or sys_id) lists the files of a record, download_attachment() saves
  one of them.

Errors: the getters don't raise for ServiceNow or connection errors. They return None (iterators set 'failed') and
log the reason. Invalid query criteria are rejected when the query model is created (pydantic.ValidationError).

Example:
    >>> sn = ServiceNow(base_url="https://support.opentext.com", auth_type="ad", client_id="", client_secret="",
    ...                 username="jdoe@opentext.com", password="...")
    >>> sn.authenticate()
    >>> for article in sn.iter_knowledge_articles(ServiceNowKnowledgeArticleQueryModel(short_description_contains="LearnFlex")):
    ...     print(article.number, article.short_description)

"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import hashlib
import html
import json
import logging
import os
import platform
import random
import re
import sys
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator
from importlib.metadata import version
from pathlib import Path
from typing import Any

import requests
from pydantic import BaseModel, ValidationError
from pyxecm.helper import Data
from requests.auth import HTTPBasicAuth
from requests.exceptions import RequestException

from .servicenow_models import (
    SERVICENOW_NAME_PATTERN,
    SERVICENOW_SYS_ID_PATTERN,
    ServiceNowAccountQueryModel,
    ServiceNowAccountResponseModel,
    ServiceNowAttachmentQueryModel,
    ServiceNowAttachmentResponseModel,
    ServiceNowCaseQueryModel,
    ServiceNowCaseResponseModel,
    ServiceNowDownloadModel,
    ServiceNowKnowledgeArticleQueryModel,
    ServiceNowKnowledgeArticleResponseModel,
    ServiceNowProductQueryModel,
    ServiceNowProductResponseModel,
    ServiceNowProductVersionQueryModel,
    ServiceNowProductVersionResponseModel,
    ServiceNowQueryModel,
    _check_value,
)

__all__ = ["ServiceNow", "ServiceNowRecordIterator"]

APP_NAME = "pyxecm"
APP_VERSION = version("pyxecm")
MODULE_NAME = APP_NAME + ".customizer.servicenow"

# The CSRF token of a ServiceNow session: "var g_ck = '...'" in the standard UI, "window.g_ck = '...'" in portals.
G_CK = re.compile(r"""(?:\bvar\s+|window\.)g_ck\s*=\s*['"]([^'"]+)['"]""")
# Pages that carry it after the AD login; users without the standard UI (support portal only) get it from /csm.
TOKEN_PAGES = ("/navpage.do", "/csm")

PYTHON_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
OS_INFO = f"{platform.system()} {platform.release()}"
ARCH_INFO = platform.machine()
REQUESTS_VERSION = requests.__version__

USER_AGENT = (
    f"{APP_NAME}/{APP_VERSION} ({MODULE_NAME}/{APP_VERSION}; "
    f"Python/{PYTHON_VERSION}; {OS_INFO}; {ARCH_INFO}; Requests/{REQUESTS_VERSION})"
)

REQUEST_HEADERS = {"User-Agent": USER_AGENT, "Accept": "application/json", "Content-Type": "application/json"}

REQUEST_TIMEOUT = 60.0
# Retries use an exponential backoff with jitter: 5, 10, 20, 40, 80, 160, 300, 300 seconds (at most
# REQUEST_MAX_RETRY_DELAY each; a Retry-After header of ServiceNow is honored) - about 15 minutes in total, so a
# bulk load running for hours survives throttling, restarts and short outages of the instance.
REQUEST_RETRY_DELAY = 5.0
REQUEST_MAX_RETRY_DELAY = 300.0
REQUEST_MAX_RETRIES = 8
# Throttling (202 Accepted is ServiceNow's way to say "busy", 429 Too Many Requests) and server errors:
REQUEST_RETRY_STATUS_CODES = (202, 429, 500, 502, 503, 504)
# Time limit of the count requests (counts of large tables are slow):
REQUEST_COUNT_TIMEOUT = 600.0

KNOWLEDGE_BASE_PATH = os.path.join(tempfile.gettempdir(), "attachments")

default_logger = logging.getLogger(MODULE_NAME)

# ServiceNow database tables. Table names starting with "u_" are custom OpenText tables:
SN_TABLE_CATEGORIES = "kb_category"
SN_TABLE_KNOWLEDGE_BASES = "kb_knowledge_base"
SN_TABLE_KNOWLEDGE_BASE_ARTICLES = "u_kb_template_technical_article_public"
SN_TABLE_KNOWLEDGE_BASE_ARTICLES_PRODUCT = "u_kb_template_product_documentation_standard"
SN_TABLE_RELATED_PRODUCTS = "cmdb_model"
SN_TABLE_PRODUCT_LINES = "u_ot_product_model"
SN_TABLE_PRODUCT_VERSIONS = "u_ot_product_model_version"


class _ServiceNowReadError(Exception):
    """Internal signal that reading records failed (the error has been logged already)."""


def _failed_read() -> Iterator:
    """Return the records of a read that already failed (a ServiceNowRecordIterator sets 'failed' on first use)."""

    raise _ServiceNowReadError
    yield  # pragma: no cover - makes this function a generator


def _html_form(body: str, form_id: str | None = None) -> tuple[str, dict]:
    """Return the action and the input fields (name -> value) of an HTML form - the first one or the one with an ID."""

    pattern = (
        r'<form\b([^>]*\bid="{}"[^>]*)>(.*?)</form>'.format(form_id) if form_id else r"<form\b([^>]*)>(.*?)</form>"
    )
    form = re.search(pattern, body, re.DOTALL | re.IGNORECASE)
    if not form:
        return "", {}
    action = re.search(r'\baction="([^"]*)"', form.group(1), re.IGNORECASE)
    fields = {}
    for tag in re.findall(r"""<input\b(?:[^>"']|"[^"]*"|'[^']*')*>""", form.group(2), re.IGNORECASE):
        name = re.search(r'\bname="([^"]*)"', tag, re.IGNORECASE)
        value = re.search(r'\bvalue="([^"]*)"', tag, re.IGNORECASE)
        if name:
            fields[html.unescape(name.group(1))] = html.unescape(value.group(1)) if value else ""

    return (html.unescape(action.group(1)) if action else ""), fields


class ServiceNowRecordIterator[T](Iterator[T]):
    """Iterator over ServiceNow records (e.g. knowledge articles), read page by page while iterating.

    Only one page is held in memory at a time. Errors are logged and end the iteration; afterwards the attribute
    'failed' tells whether the iteration ended because of an error (True) or because all records have been read
    (False).

    Example:
        >>> articles = sn.iter_knowledge_articles(ServiceNowKnowledgeArticleQueryModel(languages=["en"]))
        >>> for article in articles:
        ...     print(article.number)
        >>> if articles.failed:
        ...     print("Not all articles could be read!")

    """

    def __init__(self, records: Iterator[T]) -> None:
        """Initialize the iterator.

        Args:
            records (Iterator[T]):
                The underlying generator that reads the records page by page.

        """

        self._records = records
        self.failed = False

    # end method definition

    def __next__(self) -> T:
        """Return the next record (reading the next page from ServiceNow if required).

        Returns:
            T:
                The next record.

        Raises:
            StopIteration:
                If all records have been read or an error occurred (see 'failed').

        """

        try:
            return next(self._records)
        except _ServiceNowReadError:
            self.failed = True
            raise StopIteration from None

    # end method definition


class ServiceNow:
    """Class used to retrieve and automate settings in ServiceNow."""

    logger: logging.Logger = default_logger

    def __init__(
        self,
        base_url: str,
        auth_type: str,
        client_id: str,
        client_secret: str,
        username: str,
        password: str,
        token_url: str = "",
        thread_number: int = 3,
        download_dir: str = KNOWLEDGE_BASE_PATH,
        product_exclusions: list | None = None,
        logger: logging.Logger = default_logger,
        sso_id: str = "",
    ) -> None:
        """Initialize the Service Now object.

        Args:
            base_url (str):
                The base URL of the ServiceNow tenant.
            auth_type (str):
                The authorization type:
                * "basic" - a named ServiceNow user (username / password of ServiceNow)
                * "oauth" - OAuth client credentials (client_id / client_secret)
                * "ad" - the AD (domain) user through the single sign-on of the instance: username is the user's
                  login (e.g. the e-mail address), password the AD password (see login_ad()).
            client_id (str):
                ServiceNow Client ID.
            client_secret (str):
                The ServiceNow client secret.
            username (str):
                The user name in ServiceNow.
            password (str):
                The password of the ServiceNow user.
            token_url (str, optional):
                Token URL for ServiceNow login via OAuth.
            thread_number (int, optional):
                The number of threads for parallel processing. Default is 3.
            download_dir (str, optional):
                The path where the files downloaded from ServiceNow are stored.
            product_exclusions (list | None, optional):
                List of products that should NOT be loaded from ServiceNow.
            logger (logging.Logger, optional):
                The logging object used for all log messages. Default is default_logger.
            sso_id (str, optional):
                Only for auth_type "ad": the sys_id of the single sign-on provider (glide_sso_id). Defaults to ""
                (looked up for the user, see lookup_sso_id()).

        """

        if logger != default_logger:
            self.logger = logger.getChild("servicenow")
            for logfilter in logger.filters:
                self.logger.addFilter(logfilter)

        servicenow_config = {}

        # Store the credentials and parameters in a config dictionary:
        servicenow_config["baseUrl"] = base_url.rstrip("/")
        base_url = servicenow_config["baseUrl"]
        servicenow_config["authType"] = auth_type
        servicenow_config["clientId"] = client_id
        servicenow_config["clientSecret"] = client_secret
        servicenow_config["username"] = username
        servicenow_config["password"] = password
        servicenow_config["ssoId"] = sso_id
        if not token_url:
            token_url = base_url + "/oauth_token.do"
        servicenow_config["tokenUrl"] = token_url

        servicenow_config["restUrl"] = servicenow_config["baseUrl"] + "/api/now/"
        servicenow_config["tableUrl"] = servicenow_config["restUrl"] + "table"
        servicenow_config["knowledgeUrl"] = servicenow_config["restUrl"] + "table/kb_knowledge"
        servicenow_config["knowledgeBaseUrl"] = servicenow_config["restUrl"] + "table/" + SN_TABLE_KNOWLEDGE_BASES
        servicenow_config["attachmentDownloadUrl"] = servicenow_config["restUrl"] + "attachment"
        servicenow_config["statsUrl"] = servicenow_config["restUrl"] + "stats"

        self._config = servicenow_config

        self._access_token = None
        self._user_token = None  # CSRF token of the AD session (X-UserToken)
        self._ad_rejected = False  # the AD password was rejected - no further login attempts
        self._auth_lock = threading.Lock()
        self._object_cache: dict[tuple[str, str], dict] = {}  # get_object() - successful lookups only
        self._object_cache_lock = threading.Lock()
        # The reason of the last failed login ("invalid_credentials", "no_sso_provider", "connection_error", ...):
        self.last_error: str | None = None
        self._session = requests.Session()

        self._data = Data(logger=self.logger)

        self._thread_number = thread_number
        self._download_dir = download_dir
        self._product_exclusions = product_exclusions

    # end method definition

    def thread_wrapper(self, target: Callable, *args: tuple, **kwargs: dict[str, Any]) -> None:
        """Wrap around threads to catch exceptions during execution.

        Args:
            target (Callable):
                The method (callable) the Thread should run.
            args (tuple):
                The arguments for the method.
            kwargs (dict):
                Keyword arguments for the method.

        """

        try:
            target(*args, **kwargs)
        except Exception:
            thread_name = threading.current_thread().name
            self.logger.error(
                "Thread '%s': failed!",
                thread_name,
            )

    # end method definition

    def config(self) -> dict:
        """Return the configuration dictionary.

        Returns:
            dict:
                The configuration dictionary with all settings.

        """

        return self._config

    # end method definition

    def get_data(self) -> Data:
        """Get the Data object that holds all processed Knowledge base Articles.

        Returns:
            Data:
                Data object (with embedded data frame) holding all processed articles.

        """

        return self._data

    # end method definition

    def request_header(self, content_type: str = "") -> dict:
        """Return the request header used for Application calls.

        Consists of Bearer access token and Content Type.

        Args:
            content_type (str, optional):
                Custom content type for the request.
                Typical values:
                * application/json - Used for sending JSON-encoded data
                * application/x-www-form-urlencoded - The default for HTML forms.
                  Data is sent as key-value pairs in the body of the request, similar to query parameters.
                * multipart/form-data - Used for file uploads or when a form includes non-ASCII characters

        Returns:
            dict:
                The request header values.

        """

        request_header = dict(REQUEST_HEADERS)  # a copy - the module constant is shared by all objects and threads

        if self.config()["authType"] == "oauth" and self._access_token:
            request_header["Authorization"] = "Bearer {}".format(self._access_token)
        if self.config()["authType"] == "ad" and self._user_token:
            request_header["X-UserToken"] = self._user_token

        if content_type:
            request_header["Content-Type"] = content_type

        return request_header

    # end method definition

    def parse_request_response(
        self,
        response_object: requests.Response,
        additional_error_message: str = "",
        show_error: bool = True,
    ) -> dict | None:
        """Convert the request response (JSon) to a Python dict in a safe way.

        It handles exceptions and first tries to load the response.text
        via json.loads() that produces a dict output. Only if response.text is
        not set or is empty it just converts the response_object to a dict using
        the vars() built-in method.

        Args:
            response_object (requests.Response):
                This is the response object delivered by the request call.
            additional_error_message (str, optional):
                If provided, use a more specific error message
                in case of an error.
            show_error (bool, optional):
                True: write an error to the log file.
                False: write a warning to the log file.

        Returns:
            dict | None:
                Response information or None in case of an error.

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

    def exist_result_item(self, response: dict, key: str, value: str) -> bool:
        """Check existence of key / value pair in the response properties of a ServiceNow API call.

        Args:
            response (dict):
                REST response from a ServiceNow API call.
            key (str):
                The property name (key) to check the value of.
            value (str):
                Value to find in the item with the matching key.

        Returns:
            bool:
                True if the value was found, False otherwise.

        """

        if not response:
            return False

        if "result" in response:
            records = response["result"]
            if not records or not isinstance(records, list):
                return False

            for record in records:
                if value == record[key]:
                    return True
        else:
            if key not in response:
                return False
            if value == response[key]:
                return True

        return False

    # end method definition

    def get_result_value(
        self,
        response: dict,
        key: str,
        index: int = 0,
    ) -> str | None:
        """Get value of a result property with a given key of a ServiceNow API call.

        Args:
            response (dict):
                REST response from a ServiceNow REST call.
            key (str):
                The property name (key) to get the value of.
            index (int, optional):
                Index to use (1st element has index 0).
                Defaults to 0.

        Returns:
            str | None:
                The value for the key, None otherwise.

        """

        # ServiceNow responses should always have a "result":
        if not response or "result" not in response:
            return None

        values = response["result"]
        if not values:
            return None

        # Service now can either have a dict or a list structure
        # in "results":
        if isinstance(values, list) and len(values) > index:
            value = values[index][key]
        elif isinstance(values, dict) and key in values:
            value = values[key]
        else:
            self.logger.error("Illegal data type in ServiceNow response!")
            return None

        return value

    # end method definition

    def authenticate(self, auth_type: str | None = None) -> HTTPBasicAuth | str | None:
        """Authenticate at ServiceNow - basic authentication, OAuth client credentials or the AD (SSO) login.

        Args:
            auth_type (str | None, optional):
                The authorization type: "basic" (a named ServiceNow user), "oauth" (client credentials) or "ad"
                (the AD user through the single sign-on of the instance, see login_ad()). Defaults to the
                auth_type of the constructor.

        Returns:
            HTTPBasicAuth | str | None:
                The basic authentication object, the OAuth access token or the CSRF token of the AD session -
                None in case of an error.

        """

        if auth_type is None:
            auth_type = self.config()["authType"]

        if auth_type == "ad":
            # The SSO login posts browser forms - the JSON headers of the REST calls must not be session defaults
            # (do_request() sends them with every request):
            return self.login_ad()

        self._session.headers.update(self.request_header())

        if auth_type == "basic":
            username = self.config()["username"]
            password = self.config()["password"]
            if not self._session:
                self._session = requests.Session()
            self._session.auth = HTTPBasicAuth(username, password)
            return self._session.auth
        elif auth_type == "oauth":
            token = self.get_oauth_token()
            if token:
                self._session.headers.update({"Authorization": "Bearer {}".format(token)})

            return token
        else:
            self.logger.error("Unsupported authentication type -> %s!", auth_type)
            return None

    # end method definition

    def lookup_sso_id(self, username: str) -> str | None:
        """Look up the single sign-on provider (glide_sso_id) of a user - as the login page "Use external login" does.

        Args:
            username (str):
                The user name, e.g. the e-mail address of the AD user.

        Returns:
            str | None:
                The sys_id of the SSO provider, or None if ServiceNow names none (or the request fails).

        """

        try:
            page = self._session.get(self.config()["baseUrl"] + "/login_locate_sso.do", timeout=REQUEST_TIMEOUT)
            token = G_CK.search(page.text)
            response = self._session.post(
                self.config()["baseUrl"] + "/xmlhttp.do",
                data={
                    "sysparm_processor": "MultiSSO_ClientHelper",
                    "sysparm_name": "ssoByUser",
                    "sysparm_user_id": username,
                },
                headers={"X-UserToken": token.group(1)} if token else {},
                timeout=REQUEST_TIMEOUT,
            )
        except RequestException as error:
            self.logger.error("Cannot look up the ServiceNow SSO provider of -> '%s'; error -> %s", username, error)
            return None

        sso_id = re.search(r'glide_sso_id="([0-9a-f]{32})"', response.text)
        if not sso_id:
            self.logger.error("ServiceNow names no SSO provider for user -> '%s'!", username)
            return None

        return sso_id.group(1)

    # end method definition

    def login_ad(self) -> str | None:
        """Log in as the AD user through the single sign-on of the instance (SAML) and keep the session.

        The way a browser takes it: the SSO start page of ServiceNow (login_with_sso.do with the provider of the
        user, see lookup_sso_id()) -> the login form of the identity provider (e.g. OpenText IAM) with user and
        password -> the SAML response posted back to ServiceNow. The REST calls then use the session cookies with the
        CSRF token of the session (X-UserToken).

        The password is submitted exactly once: if the identity provider rejects it, no further login is attempted
        by this object (last_error = "invalid_credentials") - retries could lock the AD account.

        Returns:
            str | None:
                The CSRF token of the session, or None if the login failed (see last_error).

        """

        with self._auth_lock:
            if self._ad_rejected:
                self.logger.error("The AD password was rejected before - no further login attempt (account lockout)!")
                return None

            username, password = self.config()["username"], self.config()["password"]
            if not username or not password:
                self.logger.error("The AD login of ServiceNow needs username and password!")
                self.last_error = "missing_credentials"
                return None

            base_url = self.config()["baseUrl"]
            base_host = urllib.parse.urlsplit(base_url).hostname
            sso_id = self.config().get("ssoId") or self.lookup_sso_id(username)
            if not sso_id:
                self.last_error = "no_sso_provider"
                return None
            self._config["ssoId"] = sso_id

            try:
                # 1. SSO start: ServiceNow answers with a page that redirects (JavaScript) to the identity provider:
                response = self._session.get(
                    base_url + "/login_with_sso.do", params={"glide_sso_id": sso_id}, timeout=REQUEST_TIMEOUT
                )
                if response.status_code >= 500:  # an outage - do_request() retries the login with backoff
                    self.logger.error("%s answered status %s during the AD login!", "ServiceNow", response.status_code)
                    self.last_error = "connection_error"
                    return None
                idp_url = urllib.parse.parse_qs(urllib.parse.urlsplit(response.url).query).get("sysparm_url", [""])[0]
                if urllib.parse.urlsplit(idp_url).scheme != "https":
                    self.logger.error("ServiceNow didn't redirect to an identity provider (SSO ID -> %s)!", sso_id)
                    self.last_error = "no_sso_provider"
                    return None

                # 2. The login form of the identity provider:
                response = self._session.get(idp_url, timeout=REQUEST_TIMEOUT)
                if response.status_code >= 500:  # an outage - do_request() retries the login with backoff
                    self.logger.error(
                        "%s answered status %s during the AD login!", "The identity provider", response.status_code
                    )
                    self.last_error = "connection_error"
                    return None
                action, fields = _html_form(response.text, form_id="form1")
                target = urllib.parse.urljoin(response.url, action)
                form_host = urllib.parse.urlsplit(response.url).hostname
                if (
                    "password" not in fields
                    or urllib.parse.urlsplit(target).scheme != "https"
                    or urllib.parse.urlsplit(target).hostname != form_host
                ):
                    # A changed or foreign form must not receive the password:
                    self.logger.error("The login form of the identity provider was not found - nothing was sent!")
                    self.last_error = "login_form_changed"
                    return None
                fields.update(
                    user=username,
                    password=password,
                    deviceID=hashlib.sha256(username.encode()).hexdigest()[:32],  # a stable device of this user
                )

                # 3. Exactly one password submission:
                response = self._session.post(target, data=fields, timeout=REQUEST_TIMEOUT)
                if urllib.parse.urlsplit(response.url).hostname == form_host and 'name="password"' in response.text:
                    self._ad_rejected = True
                    self.last_error = "invalid_credentials"
                    self.logger.error(
                        "The identity provider rejected the AD login of -> '%s'! No further attempt.", username
                    )
                    return None

                # 4. SAML (and other auto-post) forms back to ServiceNow:
                for _ in range(8):
                    if (
                        urllib.parse.urlsplit(response.url).hostname == base_host
                        and "SAMLResponse" not in response.text
                    ):
                        break
                    action, fields = _html_form(response.text)
                    if not {"SAMLResponse", "RelayState"} & set(fields):
                        break
                    response = self._session.post(
                        urllib.parse.urljoin(response.url, action), data=fields, timeout=REQUEST_TIMEOUT
                    )
                if urllib.parse.urlsplit(response.url).hostname != base_host:
                    self.logger.error(
                        "The AD login didn't return to ServiceNow (stopped at -> %s)!",
                        urllib.parse.urlsplit(response.url).hostname,
                    )
                    self.last_error = "login_incomplete"
                    return None

                # 5. The CSRF token of the session - REST calls with session cookies need it (X-UserToken).
                #    The standard UI has it; users without it (support portal only) find it on the portal page:
                token = None
                for path in TOKEN_PAGES:
                    page = self._session.get(base_url + path, timeout=REQUEST_TIMEOUT)
                    token = G_CK.search(page.text)
                    if token:
                        break
            except RequestException as error:
                # Network errors and outages (5xx) - do_request() retries the login with backoff:
                self.logger.error("The AD login of ServiceNow failed; error -> %s", error)
                self.last_error = "connection_error"
                return None

            if not token:
                self.logger.error(
                    "The AD login of ServiceNow returned no session token (looked at -> %s)!", ", ".join(TOKEN_PAGES)
                )
                self.last_error = "login_incomplete"
                return None

            self._user_token = token.group(1)
            self.last_error = None
            self.logger.info("Logged in to ServiceNow as AD user -> '%s'.", username)

            return self._user_token

    # end method definition

    def do_request(
        self,
        url: str,
        method: str = "GET",
        params: dict | None = None,
        json_data: dict | None = None,
        timeout: float = REQUEST_TIMEOUT,
        failure_message: str = "",
        show_error: bool = True,
        max_retries: int = REQUEST_MAX_RETRIES,
        stream: bool = False,
        parse_request_response: bool = True,
    ) -> dict | requests.Response | None:
        """Call the ServiceNow REST API in a safe way - the central place for the requests of this class.

        Throttling (202 Accepted, 429) and server errors (5xx) as well as timeouts and connection errors are retried
        a limited number of times. An expired session (401) is renewed once: a new OAuth token or a new AD login
        (basic authentication has nothing to renew).

        Args:
            url (str):
                The URL of the resource.
            method (str, optional):
                The HTTP method. Defaults to "GET".
            params (dict | None, optional):
                The query parameters. Defaults to None.
            json_data (dict | None, optional):
                The request body (JSON). Defaults to None.
            timeout (float, optional):
                Timeout in seconds. Defaults to REQUEST_TIMEOUT.
            failure_message (str, optional):
                The message logged if the request fails. Defaults to "".
            show_error (bool, optional):
                Log a failure as an error (True) or as a warning (False). Defaults to True.
            max_retries (int, optional):
                Retries for throttling, server and connection errors. Defaults to REQUEST_MAX_RETRIES.
            stream (bool, optional):
                Stream the response (downloads). Defaults to False.
            parse_request_response (bool, optional):
                Return the parsed JSON (True) or the response object (False). Defaults to True.

        Returns:
            dict | requests.Response | None:
                The parsed response (or the response object), None in case of an error.

        """

        renewed = False
        retries = 0
        log = self.logger.error if show_error else self.logger.warning

        while True:
            credentials = (self._access_token, self._user_token)  # to see if another thread renewed the session
            retry_after = None  # set below if the request may be repeated
            try:
                response = self._session.request(
                    method=method,
                    url=url,
                    params=params,
                    json=json_data,
                    headers=self.request_header(),
                    timeout=timeout,
                    stream=stream,
                )
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as error:
                reason = "{} ({})".format(type(error).__name__, error)
            except RequestException as error:
                log("%s; error -> %s", failure_message, error)
                return None
            else:
                if response.status_code == 200 or (response.ok and response.status_code != 202):
                    if not parse_request_response:
                        return response
                    return self.parse_request_response(response) if response.content else {}

                reason = "status {}".format(response.status_code)
                if response.status_code == 401 and not renewed and self.config()["authType"] in ("oauth", "ad"):
                    if (self._access_token, self._user_token) != credentials:
                        renewed = True
                        continue  # another thread has renewed the session in the meantime
                    self.logger.info("ServiceNow session has expired - re-authenticating...")
                    if self.authenticate():
                        renewed = True
                        continue
                    if self.last_error != "connection_error":
                        log("%s; re-authentication failed (%s)!", failure_message, self.last_error)
                        return None
                    reason = "re-authentication failed (connection error)"  # retried like a connection error
                elif response.status_code not in REQUEST_RETRY_STATUS_CODES:
                    log(
                        "%s; status -> %s; error -> %s",
                        failure_message,
                        response.status_code,
                        response.text[:500] if not stream else "",
                    )
                    return None
                header = response.headers.get("Retry-After", "")
                retry_after = float(header) if header.isdigit() else None

            if retries >= max_retries:
                log("%s; giving up after %s retries; last error -> %s", failure_message, retries, reason)
                return None
            # Exponential backoff with jitter (threads that failed together don't retry together):
            delay = min(REQUEST_MAX_RETRY_DELAY, retry_after or REQUEST_RETRY_DELAY * 2**retries)
            delay *= random.uniform(0.8, 1.2)
            retries += 1
            self.logger.warning(
                "%s; %s - retry %s of %s in %.0f seconds...", failure_message, reason, retries, max_retries, delay
            )
            time.sleep(delay)

    # end method definition

    def get_oauth_token(self) -> str | None:
        """Return the OAuth access token.

        Returns:
            str | None:
                The access token or None in case of an error.

        """

        token_post_body = {
            "grant_type": "client_credentials",
            "client_id": self.config()["clientId"],
            "client_secret": self.config()["clientSecret"],
        }

        try:
            response = requests.post(
                url=self.config()["tokenUrl"],
                data=token_post_body,
                timeout=REQUEST_TIMEOUT,
            )
        except RequestException as error:
            self.logger.error("Failed to request a ServiceNow access token; error -> %s", error)
            self.last_error = "connection_error"
            return None

        if response.ok:
            authenticate_dict = self.parse_request_response(response)
            if not authenticate_dict:
                return None
            else:
                # Store authentication access_token:
                self._access_token = authenticate_dict["access_token"]
                self.logger.debug("Access Token -> %s", self._access_token)
        else:
            self.logger.error(
                "Failed to request an Service Now Access Token; error -> %s",
                response.text,
            )
            self.last_error = "connection_error" if response.status_code >= 500 else "invalid_client"
            return None

        self.last_error = None

        return self._access_token

    # end method definition

    def get_object(self, table_name: str, sys_id: str) -> dict | None:
        """Get a ServiceNow object based on table name and ID.

        Successful lookups are cached (the data loader resolves the same products and categories many times);
        failed lookups are not, so a temporary error doesn't hide a record for the rest of the run.

        Args:
            table_name (str):
                The name of the ServiceNow table.
            sys_id (str):
                The ID of the data set to resolve.

        Returns:
            dict | None:
                The response with the fields of the table row in "result" or None
                in case an error occurred.

        """

        if not table_name:
            self.logger.error("Table name is missing!")
            return None

        if not sys_id:
            self.logger.error("System ID of item to lookup is missing!")
            return None

        key = (table_name, sys_id)
        with self._object_cache_lock:
            if key in self._object_cache:
                return self._object_cache[key]

        request_url = self.config()["restUrl"] + "table/{}/{}".format(
            table_name,
            urllib.parse.quote(sys_id, safe=""),
        )

        data = self.do_request(
            url=request_url,
            failure_message="Failed to resolve -> '{}' in table -> '{}'".format(sys_id, table_name),
        )
        if data:
            with self._object_cache_lock:
                self._object_cache[key] = data

        return data

    # end method definition

    def get_summary(self, summary_sys_id: str) -> dict | None:
        """Get summary object for an article.

        Args:
            summary_sys_id (str):
                The system ID of the article.

        Returns:
            dict | None:
                The dictionary with the summary.

        """

        return self.get_object(table_name="kb_knowledge_summary", sys_id=summary_sys_id)

    # end method definition

    def get_table(
        self,
        table_name: str,
        query: str = "",
        fields: list | None = None,
        limit: int | None = 10,
        offset: int = 0,
        error_string: str = "",
    ) -> list | None:
        """Retrieve a specified ServiceNow table data (row or values).

        Args:
            table_name (str):
                The name of the ServiceNow table to retrieve.
            query (str, optional):
                Query to filter the table rows (e.g. articles).
            fields (list | None, optional):
                Just return the fields in this list.
                Defaults to None which means to deliver all fields.
            limit (int | None, optional):
                Number of results to return. None = unlimited. Defaults to 10.
            offset (int, optional):
                First item to return (for chunking). Defaults to 0.
            error_string (str, optional):
                A custom error string can be provided by this parameter.

        Returns:
            list | None:
                List of articles or None if the request fails.

        """

        params = {}

        if query:
            params["sysparm_query"] = query
        if fields:
            params["sysparm_fields"] = ",".join(fields)
        if limit:
            params["sysparm_limit"] = limit
        if offset:
            params["sysparm_offset"] = offset

        data = self.do_request(
            url=self.config()["tableUrl"] + "/{}".format(table_name),
            params=params,
            failure_message="{}Cannot get table -> '{}'".format(error_string, table_name),
        )
        if data is None:
            return None

        return data.get("result", [])

    # end method definition

    def get_table_count(
        self,
        table_name: str,
        query: str | None = None,
    ) -> int | None:
        """Get number of table rows (e.g. Knowledge Base Articles) matching the query.

        (or if query = "" it should be the total number).

        Args:
            table_name (str):
                The name of the ServiceNow table.
            query (str, optional):
                A query string to filter the results. Defaults to None.

        Returns:
            int | None:
                Number of table rows or None in case of an error.

        """

        params = {"sysparm_count": "true"}

        if query:
            params["sysparm_query"] = query

        data = self.do_request(
            url=self.config()["statsUrl"] + "/{}".format(table_name),
            params=params,
            timeout=REQUEST_COUNT_TIMEOUT,
            failure_message="Cannot get the table count for table -> '{}'".format(table_name),
        )
        try:
            return int(data["result"]["stats"]["count"])
        except (TypeError, KeyError, ValueError):
            self.logger.error("Cannot get the table count for table -> '%s'!", table_name)
            return None

    # end method definition

    def get_categories(self) -> list | None:
        """Get the configured knowledge base categories in ServiceNow.

        Returns:
            list | None:
                A list of configured knowledge base categories
                or None in case of an error.

        Example:
            [
                {
                    'sys_mod_count': '2',
                    'active': 'true',
                    'full_category': 'Patch / Rollup/Set',
                    'label': 'Rollup/Set',
                    'sys_updated_on': '2022-04-04 16:33:57',
                    'sys_domain_path': '/',
                    'sys_tags': '',
                    'parent_table': 'kb_category',
                    'sys_id': '05915bc91b1ac9109b6987b7624bcbed',
                    'sys_updated_by': 'vbalachandra@opentext.com',
                    'parent_id': {
                        'link': 'https://support-qa.opentext.com/api/now/table/kb_category/395093891b1ac9109b6987b7624bcb1b',
                        'value': '395093891b1ac9109b6987b7624bcb1b'
                    },
                    'sys_created_on': '2022-03-16 09:53:56',
                    'sys_domain': {
                        'link': 'https://support-qa.opentext.com/api/now/table/sys_user_group/global',
                        'value': 'global'
                    },
                    'value': 'rollup_set',
                    'sys_created_by': 'tiychowdhury@opentext.com'
                }
            ]

        """

        return self.get_table(
            table_name=SN_TABLE_CATEGORIES,
            error_string="Cannot get Categories; ",
            limit=50,
        )

    # end method definition

    def get_knowledge_bases(self) -> list | None:
        """Get the configured knowledge bases in ServiceNow.

        Returns:
            list | None:
                The list of configured knowledge bases or None in case of an error.

        Example:
            [
                {
                    'mandatory_fields': '',
                    'template': '',
                    'enable_socialqa': 'false',
                    'icon': '', 'description': '',
                    'question_annotation': '',
                    'sys_updated_on': '2022-10-05 18:55:55',
                    'title': 'Support articles, alerts & useful tools',
                    'disable_suggesting': 'false',
                    'related_products': '',
                    'sys_id': '58819851db61b41068cfd6c4e29619bf',
                    'disable_category_editing': 'true',
                    'enable_blocks': 'true',
                    'sys_updated_by': 'nmohamme@opentext.com',
                    'article_validity': '',
                    'disable_commenting': 'true',
                    'sys_created_on': '2021-07-23 11:37:50',
                    'sys_domain': {...},
                    'kb_version': '3',
                    'sys_created_by': 'marquezj',
                    'table': 'kb_knowledge',
                    'order': '',
                    'owner': {
                        'link': 'https://support.opentext.com/api/now/table/sys_user/053429e31b5f0114fea2ec20604bcb95',
                        'value': '053429e31b5f0114fea2ec20604bcb95'
                    },
                    'retire_workflow': {
                        'link': 'https://support.opentext.com/api/now/table/wf_workflow/6b3e7ce6dbedb81068cfd6c4e2961936',
                        'value': '6b3e7ce6dbedb81068cfd6c4e2961936'
                    },
                    'languages': 'en,fq,de,ja,es,pb',
                    'workflow': {
                        'link': 'https://support.opentext.com/api/now/table/wf_workflow/184cb8e2dbedb81068cfd6c4e296199c',
                        'value': '184cb8e2dbedb81068cfd6c4e296199c'
                    },
                    'approval_description': '',
                    'disable_mark_as_helpful': 'false',
                    'sys_mod_count': '76',
                    'active': 'true',
                    'sys_domain_path': '/',
                    'sys_tags': '',
                    'application': {
                        'link': 'https://support.opentext.com/api/now/table/sys_scope/global',
                        'value': 'global'
                    },
                    'card_color': '',
                    'disable_rating': 'false',
                    'create_translation_task': 'false',
                    'kb_managers': 'acab67001b6b811461a7a8e22a4bcbbe,7ab0b6801ba205d061a7a8e22a4bcbec'
                },
                ...
            ]

        """

        return self.get_table(
            table_name=SN_TABLE_KNOWLEDGE_BASES,
            error_string="Cannot get Knowledge Bases; ",
        )

    # end method definition

    def get_knowledge_base_articles(
        self,
        table_name: str = SN_TABLE_KNOWLEDGE_BASE_ARTICLES,
        query: str = "",
        fields: list | None = None,
        limit: int | None = 10,
        offset: int = 0,
    ) -> list | None:
        """Get selected / filtered Knowledge Base articles.

        Args:
            table_name (str, optional):
                The name of the ServiceNow table.
            query (str, optional):
                Query to filter the articles.
            fields (list | None, optional):
                Just return the fields in this list.
                Defaults to None which means to deliver all fields.
            limit (int | None, optional):
                Number of results to return. None = unlimited. Defaults to 10.
            offset (int, optional):
                The first item to return (for chunking). Defaults to 0.

        Returns:
            list | None:
                List of articles or None if the request fails.

        Example:
            [
                {
                    'parent': '',
                    'wiki': None,
                    'rating': '',
                    'language': 'en',
                    'source': '',
                    'sys_updated_on': '2024-02-28 21:37:47',
                    'number': 'KB0530086',
                    'u_sub_product_line': 'cc1c280387655d506d9a2f8f8bbb35e0',
                    'sys_updated_by': 'scotts@opentext.com',
                    'sys_created_on': '2024-02-28 21:37:16',
                    'sys_domain': {
                        'link': 'https://support.opentext.com/api/now/table/sys_user_group/global',
                        'value': 'global'
                    },
                    'workflow_state': 'published',
                    'text': '',
                    'sys_created_by': 'scotts@opentext.com',
                    'scheduled_publish_date': '',
                    'image': '',
                    'author': {
                        'link': 'https://support.opentext.com/api/now/table/sys_user/ffd35065875499109fdd2f8f8bbb353f',
                        'value': 'ffd35065875499109fdd2f8f8bbb353f'
                    },
                    'u_related_products_text_search': '<br /><li>LearnFlex APP0578<br /></li>',
                    'can_read_user_criteria': 'de3a815b1b0601109b6987b7624bcba6',
                    'active': 'true',
                    'cannot_read_user_criteria': '',
                    'published': '2024-02-28',
                    'helpful_count': '0',
                    'sys_domain_path': '/',
                    'version': {
                        'link': 'https://support.opentext.com/api/now/table/kb_version/7cd172cf1b6cca10d7604223cd4bcb99',
                        'value': '7cd172cf1b6cca10d7604223cd4bcb99'
                    },
                    'meta_description': 'In LearnFlex, what types of messages are in message management?',
                    'kb_knowledge_base': {
                        'link': 'https://support.opentext.com/api/now/table/kb_knowledge_base/58819851db61b41068cfd6c4e29619bf',
                        'value': '58819851db61b41068cfd6c4e29619bf'
                    },
                    'meta': 'LearnFlex, 384, Message_Management, Message',
                    'u_platform_choice': '',
                    'topic': 'General',
                    'display_number': 'KB0530086 v3.0',
                    'u_product_line': '1f401ecc1bf6891061a7a8e22a4bcb7d',
                    'base_version': {
                        'link': 'https://support.opentext.com/api/now/table/kb_knowledge/740fbd4547651910ab0a9ed7536d4350',
                        'value': '740fbd4547651910ab0a9ed7536d4350'
                    },
                    'short_description': 'LearnFlex - What Types of Messages are in Message Management?',
                    'u_available_translations': 'English',
                    'u_limited_release': 'No',
                    'u_internal_review': '',
                    'roles': '',
                    'direct': 'false',
                    'description': '',
                    'disable_suggesting': 'false',
                    'related_products': '52609e001b3a891061a7a8e22a4bcb96',
                    'sys_class_name': 'u_kb_template_technical_article_public',
                    'article_id': '740fbd4547651910ab0a9ed7536d4350',
                    'sys_id': '91b13e8f1b6cca10d7604223cd4bcbc1',
                    'use_count': '0',
                    'flagged': 'false',
                    'disable_commenting': 'true',
                    'valid_to': '',
                    'retired': '',
                    'u_kc_object_id': '',
                    'u_download_url': '',
                    'display_attachments': 'false',
                    'latest': 'true',
                    'summary': {
                        'link': 'https://support.opentext.com/api/now/table/kb_knowledge_summary/410fbd4547651910ab0a9ed7536d4356',
                        'value': '410fbd4547651910ab0a9ed7536d4356'
                    },
                    'sys_view_count': '2',
                    'revised_by': {
                        'link': 'https://support.opentext.com/api/now/table/sys_user/6fea35401ba3811461a7a8e22a4bcb59',
                        'value': '6fea35401ba3811461a7a8e22a4bcb59'
                    },
                    'article_type': 'text',
                    'u_internal_class': '',
                    'u_kc_parent_id': '',
                    'confidence': 'validated',
                    'sys_mod_count': '4',
                    'sys_tags': '',
                    'replacement_article': '',
                    'taxonomy_topic': '',
                    'u_application': '52609e001b3a891061a7a8e22a4bcb96',
                    'view_as_allowed': 'true',
                    'ownership_group': {
                        'link': 'https://support.opentext.com/api/now/table/sys_user_group/9a1f66a0473d6d10b6a6778bd36d4375',
                        'value': '9a1f66a0473d6d10b6a6778bd36d4375'
                    },
                    'category': '',
                    'kb_category': {
                        'link': 'https://support.opentext.com/api/now/table/kb_category/d0144f5edb21781068cfd6c4e2961992',
                        'value': 'd0144f5edb21781068cfd6c4e2961992'
                    },
                    'governance': 'experience'
                },
                ...
            ]

        """

        return self.get_table(
            table_name=table_name,  # derived from table kb_knowledge
            query=query,
            fields=fields,
            limit=limit,
            offset=offset,
            error_string="Cannot get knowledge base articles; ",
        )

    # end method definition

    def make_file_names_unique(self, file_list: list) -> None:
        """Make file names unique if required.

        The mutable list is changed "in-place".

        Args:
            file_list (list):
                List of attachments as dictionaries
                with "sys_id" and "file_name" keys.

        """

        # Dictionary to keep track of how many times each file name has been encountered
        name_count = {}

        # Iterate through the list of dictionaries
        for file_info in file_list:
            original_name = file_info["file_name"]
            name, ext = os.path.splitext(original_name)

            # Initialize count if this is the first time the name is encountered
            if original_name not in name_count:
                name_count[original_name] = 0

            # Generate a unique file name if the original name has been seen before
            if name_count[original_name] > 0:
                new_name = f"{name} ({name_count[original_name]:02}){ext}"
                # Check if this new name already exists in the list to avoid collisions.
                # If it does, increment the suffix number until a unique name is found.
                while any(f["file_name"] == new_name for f in file_list):
                    name_count[original_name] += 1
                    new_name = f"{name} ({name_count[original_name]:02}){ext}"
                file_info["file_name"] = new_name

            # Increment the count for this file name
            name_count[original_name] += 1

    # end method definition

    def get_article_attachments(self, article: dict) -> list | None:
        """Get a list of attachments for an article of the data loader (see get_attachments() for typed results).

        Args:
            article (dict):
                Article information.

        Returns:
            list | None:
                The attachments as dictionaries with "sys_id", "file_name" and "size_bytes" (an empty list if the
                article has none), None in case of an error.

        """

        attachments = self.get_attachments(article["sys_id"])
        if attachments is None:
            self.logger.error(
                "Cannot get the attachments for article -> '%s' (%s)", article["number"], article["sys_id"]
            )
            return None

        self.logger.debug("Knowledge base article -> %s has %s attachments.", article["number"], len(attachments))

        return [attachment.model_dump(include={"sys_id", "file_name", "size_bytes"}) for attachment in attachments]

    # end method definition

    def _save_attachment(
        self, attachment_id: str, file_name: str, file_path: str, size: int | None = None, part_path: str = ""
    ) -> bool:
        """Transfer the content of an attachment into a file - the foundation of all downloads.

        The file is written under a temporary name and renamed when complete - an interrupted download never leaves
        a truncated file. A connection that breaks during the transfer is retried with backoff (do_request() retries
        the start of the download). A file of the wrong size is discarded.

        Args:
            attachment_id (str):
                The sys_id of the attachment.
            file_name (str):
                The name of the attachment for log messages.
            file_path (str):
                The file to write; an existing file is replaced.
            size (int | None, optional):
                The size ServiceNow reports for the attachment. Defaults to None (not checked).
            part_path (str, optional):
                The temporary file, in the same folder. Defaults to the file name with the suffix ".part".

        Returns:
            bool:
                True if the file is complete, False in case of an error (logged; the temporary file is removed).

        """

        url = self.config()["attachmentDownloadUrl"] + "/" + attachment_id + "/file"
        part_path = part_path or file_path + ".part"
        try:
            for attempt in range(REQUEST_MAX_RETRIES + 1):
                response = self.do_request(
                    url=url,
                    stream=True,
                    parse_request_response=False,
                    failure_message="Failed to download -> '{}' using url -> {}".format(file_name, url),
                )
                if response is None:
                    return False
                try:
                    with open(part_path, "wb") as attachment_file:
                        attachment_file.writelines(response.iter_content(chunk_size=8192))
                    written = os.path.getsize(part_path)
                    if size is not None and written != size:
                        self.logger.error("Attachment -> '%s' is incomplete: %d of %d bytes!", file_name, written, size)
                        return False
                    os.replace(part_path, file_path)
                except RequestException as error:
                    if attempt >= REQUEST_MAX_RETRIES:
                        self.logger.error(
                            "Failed to download -> '%s' using url -> %s; error -> %s", file_name, url, error
                        )
                        return False
                    delay = min(REQUEST_MAX_RETRY_DELAY, REQUEST_RETRY_DELAY * 2**attempt)
                    self.logger.warning(
                        "Download of -> '%s' broke off (%s) - retrying in %.0f seconds...", file_name, error, delay
                    )
                    time.sleep(delay)
                except OSError as error:
                    self.logger.error("Cannot write attachment file -> '%s'; error -> %s", file_path, error)
                    return False
                else:
                    return True
        finally:
            Path(part_path).unlink(missing_ok=True)

        return False

    # end method definition

    def download_attachments(
        self,
        article: dict,
        skip_existing: bool = True,
    ) -> bool:
        """Download the attachments of a Knowledge Base Article (KBA) in ServiceNow.

        Args:
            article (dict):
                The dictionary holding the ServiceNow article data.
            skip_existing (bool, optional):
                If True, skip download if file has been downloaded before. Defaults to True.

        Returns:
            bool:
                True if the article has attachments and they have been processed. False if the article
                has no attachments or if the download directory could not be created.

        """

        article_number = article["number"]

        attachments = self.get_article_attachments(article=article)

        if not attachments:
            self.logger.debug(
                "Knowledge base article -> %s does not have attachments to download!",
                article_number,
            )
            article["has_attachments"] = False
            return False
        else:
            self.logger.info(
                "Knowledge base article -> %s has %s attachments to download...",
                article_number,
                len(attachments),
            )
            article["has_attachments"] = True

        # Service Now can have multiple files with the same name - we need to
        # resolve this for Extended ECM:
        self.make_file_names_unique(attachments)

        base_dir = os.path.join(self._download_dir, article_number)

        # save download dir for later use in bulkDocument processing...
        article["download_dir"] = base_dir

        article["download_files"] = []
        article["download_files_ids"] = []

        if not os.path.exists(base_dir):
            try:
                os.makedirs(base_dir)
            except FileExistsError:
                self.logger.error(
                    "Directory -> '%s' already exists. Race condition occurred.",
                    base_dir,
                )
            except PermissionError:
                self.logger.error("Permission error with directory -> %s", base_dir)
                return False
            except OSError:
                self.logger.error("OS error with directory -> %s", base_dir)
                return False
            except TypeError:
                self.logger.error("Invalid path type -> %s", base_dir)
                return False

        for attachment in attachments:
            file_path = os.path.join(base_dir, attachment["file_name"])

            if os.path.exists(file_path) and skip_existing:
                self.logger.info(
                    "File -> '%s' has been downloaded before. Skipping download...",
                    file_path,
                )

                # We need to add file_name and sys_id in the list of files and and file IDs
                # for later use in bulkDocument processing...
                # This creates two new columns "download_files" and "download_files_ids"
                # in the data frame:
                article["download_files"].append(attachment["file_name"])
                article["download_files_ids"].append(attachment["sys_id"])
                continue
            self.logger.info(
                "Downloading attachment file -> '%s' for article -> '%s' from ServiceNow...",
                file_path,
                article_number,
            )
            if self._save_attachment(
                attachment_id=attachment["sys_id"],
                file_name=attachment["file_name"],
                file_path=file_path,
                size=attachment.get("size_bytes"),
            ):
                # We build a list of filenames and IDs.
                # The IDs we want to use as nicknames later on.
                article["download_files"].append(attachment["file_name"])
                article["download_files_ids"].append(attachment["sys_id"])

        return True

    # end method definition

    def load_articles(
        self,
        table_name: str,
        query: str | None,
        skip_existing_downloads: bool = True,
    ) -> bool:
        """Load ServiceNow articles in a data frame and download the attachments.

        Args:
            table_name (str):
                The name of the ServiceNow table.
            query (str | None):
                Filter criteria for the articles.
            skip_existing_downloads (bool, optional):
                If True, it tries to optimize the processing by reusing
                existing downloads of attachments in the file system.

        Returns:
            bool:
                True = Success, False = Failure.

        """

        total_count = self.get_table_count(table_name=table_name, query=query)

        self.logger.info(
            "Total number of Knowledge Base Articles (KBA) -> %s",
            str(total_count),
        )

        if total_count == 0:
            self.logger.info(
                "Query does not return any value from ServiceNow table -> '%s'. Finishing.",
                table_name,
            )
            return True

        number = self._thread_number

        if total_count >= number:
            partition_size = total_count // number
            remainder = total_count % number
        else:
            partition_size = total_count
            remainder = 0
            number = 1

        self.logger.info(
            "Processing -> %s Knowledge Base Articles (KBA), table name -> '%s', thread number -> %s, partition size -> %s",
            str(total_count),
            table_name,
            number,
            partition_size,
        )

        threads = []

        current_offset = 0
        for i in range(number):
            current_partition_size = partition_size + (1 if i < remainder else 0)
            thread = threading.Thread(
                name=f"load_articles_{i + 1:02}",
                target=self.thread_wrapper,
                args=(
                    self.load_articles_worker,
                    table_name,
                    query,
                    current_partition_size,
                    current_offset,
                    skip_existing_downloads,
                ),
            )
            thread.start()
            threads.append(thread)
            current_offset += current_partition_size

        for thread in threads:
            thread.join()

        return True

    # end method definition

    def load_articles_worker(
        self,
        table_name: str,
        query: str,
        partition_size: int,
        partition_offset: int,
        skip_existing_downloads: bool = True,
    ) -> None:
        """Worker method for multi-threading.

        Args:
            table_name (str):
                Name of the ServiceNow table.
            query (str):
                Query to select the relevant KBA.
            partition_size (int):
                Total size of the partition assigned to this thread.
            partition_offset (int):
                Starting offset for the KBAs this thread is processing.
            skip_existing_downloads (bool, optional):
                If True, it tries to optimize the processing by reusing
                existing downloads of attachments in the file system.

        """

        self.logger.info(
            "Start processing KBAs in range from -> %s to -> %s from table -> '%s'...",
            partition_offset,
            partition_offset + partition_size,
            table_name,
        )

        # We cannot retrieve all KBAs in one go if the partition size is too big (> 100)
        # So we define "limit" as the maximum number of KBAs we want to retrieve for one REST call.
        # This should be a reasonable number to avoid timeouts. We also need to make sure
        # the limit is not bigger than the partition size:
        limit = min(partition_size, 100)

        # Paging by offset needs a stable order - otherwise ServiceNow may return an article in two pages (or none):
        if "ORDERBY" not in (query or ""):
            query = "{}^ORDERBYsys_id".format(query) if query else "ORDERBYsys_id"

        for offset in range(partition_offset, partition_offset + partition_size, limit):
            articles = self.get_table(
                table_name=table_name,
                query=query,
                limit=limit,
                offset=offset,
            )
            if articles is None:
                self.logger.error(
                    "Cannot retrieve the KBAs starting at offset -> %s from table -> '%s'!", offset, table_name
                )
                continue
            self.logger.info(
                "Retrieved a list of %s KBAs starting at offset -> %s to process.",
                str(len(articles)),
                offset,
            )
            for article in articles:
                self.logger.info("Processing KBA -> %s...", article.get("number"))
                article["source_table"] = table_name
                # One faulty article must not end the thread - the rest of its partition would be lost:
                try:
                    self.load_article(
                        article=article,
                        skip_existing_downloads=skip_existing_downloads,
                    )
                except Exception:
                    self.logger.exception(
                        "Failed to process KBA -> %s! Continuing with the next one...", article.get("number")
                    )

        self.logger.info(
            "Finished processing KBAs in range from -> %s to -> %s from table -> '%s'.",
            partition_offset,
            partition_offset + partition_size,
            table_name,
        )

    # end method definition

    def load_article(self, article: dict, skip_existing_downloads: bool = True) -> None:
        """Process a single KBA.

        Download attachments (if any), add additional keys / values to the article from
        other ServiceNow tables, and finally add the KBA to the data frame.

        Args:
            article (dict):
                Dictionary including all fields of a single KBA.
                This is a mutable variable that gets modified by this method!
            skip_existing_downloads (bool, optional):
                If True it tries to optimize the processing by reusing
                existing downloads of attachments.

        Note:
            The article dict is modified by adding additional key / value
            pairs (these can be used in the payload files!):

            * kb_category_name - the readable name of the ServiceNow category
            * kb_knowledge_base_name - the readable name of the ServiceNow KnowledgeBase
            * related_product_names - this list includes the related product names for the article
            * u_product_line_names - this list includes the related product line names for the article
            * u_sub_product_line_names - this list includes the related sub product line names for the article
            * u_application_names - this list includes the related application names for the article
            * u_application_versions - this list includes the related application versions for the article
            * u_application_version_sets - this table includes lines for each application + version. Sub items:
              - u_product_model - name of the application
              - u_version_name - name of the version - e.g. 24.4

        """

        #
        # Download the attachments of the KBA:
        #

        _ = self.download_attachments(
            article=article,
            skip_existing=skip_existing_downloads,
        )

        #
        # Add additional columns from related ServiceNow tables:
        #

        if article.get("kb_category"):
            category_key = article.get("kb_category")["value"]
            category_table_name = SN_TABLE_CATEGORIES
            category = self.get_object(
                table_name=category_table_name,
                sys_id=category_key,
            )
            if category:
                article["kb_category_name"] = self.get_result_value(
                    response=category,
                    key="full_category",
                )
            else:
                self.logger.warning(
                    "Article -> %s has no category value!",
                    article["number"],
                )
                article["kb_category_name"] = ""
        else:
            self.logger.warning(
                "Article -> %s has no value for category!",
                article["number"],
            )
            article["kb_category_name"] = ""

        knowledge_base_key = article.get("kb_knowledge_base")["value"]
        knowledge_base_table_name = SN_TABLE_KNOWLEDGE_BASES
        knowledge_base = self.get_object(
            table_name=knowledge_base_table_name,
            sys_id=knowledge_base_key,
        )
        if knowledge_base:
            article["kb_knowledge_base_name"] = self.get_result_value(
                response=knowledge_base,
                key="title",
            )
        else:
            self.logger.warning(
                "Article -> %s has no value for knowledge base!",
                article["number"],
            )
            article["kb_knowledge_base_name"] = ""

        # We use a set to make sure the resulting related items are unique:
        related_product_names: set = set()
        if article.get("related_products"):
            related_product_keys = article.get("related_products").split(",")
            for related_product_key in related_product_keys:
                related_product = self.get_object(
                    table_name=SN_TABLE_RELATED_PRODUCTS,
                    sys_id=related_product_key,
                )
                if related_product:
                    related_product_name = self.get_result_value(
                        response=related_product,
                        key="name",
                    )
                    # Remove leading or trailing spaces (simple cleansing effort):
                    related_product_name = related_product_name.strip() if related_product_name else ""
                    if self._product_exclusions and related_product_name in self._product_exclusions:
                        self.logger.info(
                            "Found related product -> '%s' (%s) but it is on the product exclusion list. Skipping...",
                            related_product_name,
                            related_product_key,
                        )
                        continue
                    self.logger.debug(
                        "Found related product -> '%s' (%s)",
                        related_product_name,
                        related_product_key,
                    )
                    # Add the related item to the resulting set
                    # (duplicates will not be added as it is a set):
                    related_product_names.add(related_product_name)
                    # Extended ECM can only handle a maximum of 50 line items:
                    if len(related_product_names) == 49:
                        self.logger.info(
                            "Reached maximum of 50 multi-value items for related products of article -> %s",
                            article["number"],
                        )
                        break
                else:
                    self.logger.warning(
                        "Article -> %s: Cannot lookup related product name in table -> '%s' with key -> '%s'",
                        article["number"],
                        SN_TABLE_RELATED_PRODUCTS,
                        related_product_key,
                    )
        else:
            self.logger.debug(
                "Article -> %s has no related products!",
                article["number"],
            )
        # This adds a column to the data frame with the name "related_product_names"
        # (we convert the set to a list):
        article["related_product_names"] = list(related_product_names)

        # We use a set to make sure the resulting related items are unique:
        product_line_names: set = set()
        if article.get("u_product_line"):
            product_line_keys = article.get("u_product_line").split(",")
            product_line_table = SN_TABLE_PRODUCT_LINES
            for product_line_key in product_line_keys:
                product_line = self.get_object(
                    table_name=product_line_table,
                    sys_id=product_line_key,
                )
                if product_line:
                    product_line_name = self.get_result_value(
                        response=product_line,
                        key="name",
                    )
                    # Remove leading or trailing spaces (simple cleansing effort):
                    product_line_name = product_line_name.strip() if product_line_name else ""
                    self.logger.debug(
                        "Found related product line -> '%s' (%s)",
                        product_line_name,
                        product_line_key,
                    )
                    # Add the related item to the resulting set
                    # (duplicates will not be added as it is a set):
                    product_line_names.add(product_line_name)
                    # Extended ECM can only handle a maximum of 50 line items:
                    if len(product_line_names) == 49:
                        self.logger.info(
                            "Reached maximum of 50 multi-value items for related product lines of article -> %s",
                            article["number"],
                        )
                        break
                # end if product_line:
                else:
                    self.logger.warning(
                        "Article -> %s: Cannot lookup related product line name in table -> '%s' with key -> '%s'",
                        article["number"],
                        product_line_table,
                        product_line_key,
                    )
        else:
            self.logger.debug(
                "Article -> %s has no related product lines!",
                article["number"],
            )
        # This adds a column to the data frame with the name "u_product_line_names"
        # (we convert the set to a list):
        article["u_product_line_names"] = list(product_line_names)

        # We use a set to make sure the resulting related items are unique:
        sub_product_line_names: set = set()
        if article.get("u_sub_product_line"):
            sub_product_line_keys = article.get("u_sub_product_line").split(",")
            sub_product_line_table = SN_TABLE_PRODUCT_LINES
            for sub_product_line_key in sub_product_line_keys:
                sub_product_line = self.get_object(
                    table_name=sub_product_line_table,
                    sys_id=sub_product_line_key,
                )
                if sub_product_line:
                    sub_product_line_name = self.get_result_value(
                        response=sub_product_line,
                        key="name",
                    )
                    # Remove leading or trailing spaces (simple cleansing effort):
                    sub_product_line_name = sub_product_line_name.strip() if sub_product_line_name else ""
                    self.logger.debug(
                        "Found related sub product line -> '%s' (%s)",
                        sub_product_line_name,
                        sub_product_line_key,
                    )
                    # Add the related item to the resulting set
                    # (duplicates will not be added as it is a set):
                    sub_product_line_names.add(sub_product_line_name)
                    # Extended ECM can only handle a maximum of 50 line items:
                    if len(sub_product_line_names) == 49:
                        self.logger.info(
                            "Reached maximum of 50 multi-value items for related sub product lines of article -> %s",
                            article["number"],
                        )
                        break
                else:
                    self.logger.warning(
                        "Article -> %s: Cannot lookup related sub product line name in table -> '%s' with key -> '%s'",
                        article["number"],
                        sub_product_line_table,
                        sub_product_line_key,
                    )
        else:
            self.logger.debug(
                "Article -> %s has no related sub product lines!",
                article["number"],
            )
        # This adds a column to the data frame with the name "u_sub_product_line_names"
        # (we convert the set to a list):
        article["u_sub_product_line_names"] = list(sub_product_line_names)

        # We use a set to make sure the resulting related items are unique:
        application_names: set = set()
        if article.get("u_application"):
            application_keys = article.get("u_application").split(",")
            application_table_name = SN_TABLE_PRODUCT_LINES
            for application_key in application_keys:
                application = self.get_object(
                    table_name=application_table_name,
                    sys_id=application_key,
                )
                if application:
                    application_name = self.get_result_value(
                        response=application,
                        key="name",
                    )
                    # Remove leading or trailing spaces (simple cleansing effort):
                    application_name = application_name.strip() if application_name else ""
                    if self._product_exclusions and application_name in self._product_exclusions:
                        self.logger.info(
                            "Found related application -> '%s' (%s) but it is on the product exclusion list. Skipping...",
                            application_name,
                            application_key,
                        )
                        continue
                    self.logger.debug(
                        "Found related application -> '%s' (%s)",
                        application_name,
                        application_key,
                    )
                    # Add the related item to the resulting set
                    # (duplicates will not be added as it is a set):
                    application_names.add(application_name)
                    # Extended ECM can only handle a maximum of 50 line items:
                    if len(application_names) == 49:
                        self.logger.info(
                            "Reached maximum of 50 multi-value items for related applications of article -> %s",
                            article["number"],
                        )
                        break
                # end if application
                else:
                    self.logger.warning(
                        "Article -> %s: Cannot lookup related application name in table -> '%s' with key -> %s",
                        article["number"],
                        application_table_name,
                        application_key,
                    )
        else:
            self.logger.debug(
                "Article -> %s has no related applications!",
                article["number"],
            )
        # This adds a column to the data frame with the name "u_application_names"
        # (we convert the set to a list):
        article["u_application_names"] = list(application_names)

        application_versions: set = set()
        application_version_sets = []
        if article.get("u_application_version"):
            application_version_keys = article.get("u_application_version").split(",")
            for application_version_key in application_version_keys:
                # Get the version object from ServiceNow. It includes both,
                # the application version number and the application name:
                application_version = self.get_object(
                    table_name=SN_TABLE_PRODUCT_VERSIONS,
                    sys_id=application_version_key,
                )
                if application_version:
                    application_version_name = self.get_result_value(
                        response=application_version,
                        key="u_version_name",
                    )
                    self.logger.debug(
                        "Found related application version -> '%s' in table -> '%s' with key -> '%s'",
                        application_version_name,
                        SN_TABLE_PRODUCT_LINES,
                        application_version_key,
                    )

                    # Add the related version to the resulting set
                    # (duplicates will not be added as it is a set):
                    application_versions.add(application_version_name)

                    # Use the application key to lookup application name
                    # for the version and fill a set
                    application_key = self.get_result_value(
                        response=application_version,
                        key="u_product_model",
                    )

                    if application_key:
                        """
                        u_application_model has a substructure like this:
                        {
                          'link': 'https://support.opentext.com/api/now/table/u_ot_product_model/9b2dcea747f6d910ab0a9ed7536d4364',
                          'value': '9b2dcea747f6d910ab0a9ed7536d4364'
                        }
                        """
                        # We want the value which represents the key to lookup the application name:
                        application_key = application_key.get("value")

                    if application_key:
                        # Retrieve the application with the application key from ServiceNow:
                        application = self.get_object(
                            table_name=SN_TABLE_PRODUCT_LINES,
                            sys_id=application_key,
                        )
                        application_name = self.get_result_value(
                            response=application,
                            key="name",
                        )
                        # Remove leading or trailing spaces (simple cleansing effort):
                        application_name = application_name.strip() if application_name else ""

                        # We check if the application name is in the product exclusions list.
                        # If this is the case we skip it from being added to the Application Version Set
                        # as we don't want to create a workspace relationship.
                        if (
                            self._product_exclusions
                            and application_name
                            and application_name in self._product_exclusions
                        ):
                            self.logger.info(
                                "Found related application -> '%s' (%s) but it is on the product exclusion list. Skipping...",
                                application_name,
                                application_key,
                            )
                            continue
                        self.logger.debug(
                            "Found related application -> '%s' for version -> '%s' in table -> '%s' with key -> '%s'",
                            application_name,
                            application_version_name,
                            SN_TABLE_PRODUCT_LINES,
                            application_key,
                        )

                        if application_name:
                            application_version_sets.append(
                                {
                                    "u_product_model": application_name,
                                    "u_version_name": application_version_name,
                                },
                            )
                    # end if application_key

                    # Extended ECM can only handle a maximum of 50 line items:
                    if len(application_version_sets) == 49:
                        self.logger.info(
                            "Reached maximum of 50 multi-value items for related application versions of article -> %s",
                            article["number"],
                        )
                        break
                # end if application_version
                else:
                    self.logger.warning(
                        "Article -> %s: Cannot lookup related application version in table -> '%s' with key -> '%s'",
                        article["number"],
                        SN_TABLE_PRODUCT_VERSIONS,
                        application_version_key,
                    )
        else:
            self.logger.debug(
                "Article -> %s has no related application version!",
                article["number"],
            )
        # This adds a column to the data frame with the name "u_application_versions"
        # (we convert the set to a list):
        article["u_application_versions"] = list(application_versions)

        # This list of dictionaries maps the applications and the versions (table-like structure)
        article["u_application_version_sets"] = application_version_sets

        # Now we add the article to the Pandas Data Frame in the Data class:
        with self._data.lock():
            self._data.append(article)

    # end method definition

    # ------------------------------------------------------------------
    # Typed getters (see servicenow_models.py)
    # ------------------------------------------------------------------

    def _iter_records[T: BaseModel](
        self,
        query: ServiceNowQueryModel,
        model: type[T],
        label: str,
    ) -> ServiceNowRecordIterator[T]:
        """Return an iterator over the records of a table that match a query model, read page by page.

        The foundation of the list and iterator methods (get_knowledge_articles() / iter_knowledge_articles(), ...).
        The query model builds the encoded query with a stable order (paging by offset needs one) and the fields.

        Args:
            query (ServiceNowQueryModel):
                The criteria, fields, page size and limit.
            model (type[T]):
                The response model the records are validated into.
            label (str):
                The (plural) name of the records for log messages, e.g. "articles".

        Returns:
            ServiceNowRecordIterator[T]:
                The iterator over the records (see ServiceNowRecordIterator.failed for errors).

        """

        table = query.table()
        if not re.fullmatch(SERVICENOW_NAME_PATTERN, table or ""):
            self.logger.error("Invalid ServiceNow table -> '%s'!", table)
            return ServiceNowRecordIterator(_failed_read())

        params = query.to_params()
        page_size, limit = int(params["sysparm_limit"]), query.limit

        def read_records() -> Iterator[T]:
            count = 0
            while True:
                response = self.do_request(
                    url=self.config()["tableUrl"] + "/" + table,
                    params={**params, "sysparm_offset": str(count)},
                    failure_message="Failed to get ServiceNow {} from table -> '{}'".format(label, table),
                )
                if response is None:
                    raise _ServiceNowReadError
                records = response.get("result") or []
                for record in records:
                    if limit is not None and count >= limit:
                        return
                    try:
                        yield model.model_validate(record)
                    except ValidationError as validation_error:
                        self.logger.error("Cannot interpret ServiceNow %s; error -> %s", label, validation_error)
                        raise _ServiceNowReadError from validation_error
                    count += 1
                if len(records) < page_size or (limit is not None and count >= limit):
                    return

        self.logger.info("Get ServiceNow %s from table -> '%s' (limit -> %s)...", label, table, str(limit))

        return ServiceNowRecordIterator(read_records())

    # end method definition

    def _get_record[T: BaseModel](
        self,
        query: ServiceNowQueryModel,
        identifier: str,
        model: type[T],
        label: str,
    ) -> T | None:
        """Get one record by its sys_id or its number (with the default fields of the query model).

        Args:
            query (ServiceNowQueryModel):
                A query model of the object type (its table and fields are used).
            identifier (str):
                The sys_id (32 hex characters) or the number of the record.
            model (type[T]):
                The response model.
            label (str):
                The name of the record for log messages, e.g. "article".

        Returns:
            T | None:
                The record, or None if there is none, the identifier is invalid or the request fails.

        """

        field = "sys_id" if re.fullmatch(SERVICENOW_SYS_ID_PATTERN, identifier or "") else "number"
        try:
            value = _check_value(identifier) if identifier else ""
        except ValueError:
            value = ""
        if not value:
            self.logger.error("Invalid ServiceNow %s identifier -> '%s'!", label, identifier)
            return None

        params = {**query.to_params(), "sysparm_limit": "1"}
        params["sysparm_query"] = "{}={}".format(field, value)
        response = self.do_request(
            url=self.config()["tableUrl"] + "/" + query.table(),
            params=params,
            failure_message="Failed to get ServiceNow {} -> '{}'".format(label, identifier),
        )
        if response is None:
            return None
        records = response.get("result") or []
        if not records:
            self.logger.warning("ServiceNow %s -> '%s' not found (or not readable).", label, identifier)
            return None

        try:
            return model.model_validate(records[0])
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret ServiceNow %s -> '%s'; error -> %s", label, identifier, validation_error
            )
            return None

    # end method definition

    def iter_cases(self, query: ServiceNowCaseQueryModel) -> ServiceNowRecordIterator[ServiceNowCaseResponseModel]:
        """Iterate over customer service cases (support tickets) - newest first, read page by page.

        Field-level access rules decide which fields a user gets: fields the user may not read are None.

        Args:
            query (ServiceNowCaseQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            ServiceNowRecordIterator[ServiceNowCaseResponseModel]:
                The iterator over the cases (check its 'failed' attribute afterwards).

        """

        return self._iter_records(query=query, model=ServiceNowCaseResponseModel, label="cases")

    # end method definition

    def get_cases(self, query: ServiceNowCaseQueryModel) -> list[ServiceNowCaseResponseModel] | None:
        """Get customer service cases (support tickets) as a list - newest first.

        Args:
            query (ServiceNowCaseQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            list[ServiceNowCaseResponseModel] | None:
                The cases (an empty list if none match), or None in case of an error.

        Example:
            >>> sn.get_cases(ServiceNowCaseQueryModel(account_names=["SNCF RESEAU"], open_only=True, limit=20))

        """

        cases = self.iter_cases(query=query)
        results = list(cases)
        if cases.failed:
            return None

        self.logger.info("Got %d ServiceNow cases.", len(results))

        return results

    # end method definition

    def get_case(self, case: str) -> ServiceNowCaseResponseModel | None:
        """Get a customer service case by its number (e.g. "CS0665512") or sys_id.

        Args:
            case (str):
                The case number or sys_id.

        Returns:
            ServiceNowCaseResponseModel | None:
                The case, or None if there is none or the request fails.

        """

        return self._get_record(
            query=ServiceNowCaseQueryModel(), identifier=case, model=ServiceNowCaseResponseModel, label="case"
        )

    # end method definition

    def iter_accounts(
        self, query: ServiceNowAccountQueryModel
    ) -> ServiceNowRecordIterator[ServiceNowAccountResponseModel]:
        """Iterate over customer accounts - ordered by name, read page by page.

        Args:
            query (ServiceNowAccountQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            ServiceNowRecordIterator[ServiceNowAccountResponseModel]:
                The iterator over the accounts (check its 'failed' attribute afterwards).

        """

        return self._iter_records(query=query, model=ServiceNowAccountResponseModel, label="accounts")

    # end method definition

    def get_accounts(self, query: ServiceNowAccountQueryModel) -> list[ServiceNowAccountResponseModel] | None:
        """Get customer accounts as a list - ordered by name.

        Args:
            query (ServiceNowAccountQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            list[ServiceNowAccountResponseModel] | None:
                The accounts (an empty list if none match), or None in case of an error.

        Example:
            >>> sn.get_accounts(ServiceNowAccountQueryModel(name_contains="SNCF", customers_only=True))

        """

        accounts = self.iter_accounts(query=query)
        results = list(accounts)
        if accounts.failed:
            return None

        self.logger.info("Got %d ServiceNow accounts.", len(results))

        return results

    # end method definition

    def get_account(self, account: str) -> ServiceNowAccountResponseModel | None:
        """Get a customer account by its number or sys_id.

        Args:
            account (str):
                The account number or sys_id.

        Returns:
            ServiceNowAccountResponseModel | None:
                The account, or None if there is none or the request fails.

        """

        return self._get_record(
            query=ServiceNowAccountQueryModel(),
            identifier=account,
            model=ServiceNowAccountResponseModel,
            label="account",
        )

    # end method definition

    def iter_knowledge_articles(
        self, query: ServiceNowKnowledgeArticleQueryModel
    ) -> ServiceNowRecordIterator[ServiceNowKnowledgeArticleResponseModel]:
        """Iterate over knowledge base articles - newest change first, read page by page.

        Args:
            query (ServiceNowKnowledgeArticleQueryModel):
                The table, criteria (all must match), fields, page size and limit. By default only the latest
                published versions.

        Returns:
            ServiceNowRecordIterator[ServiceNowKnowledgeArticleResponseModel]:
                The iterator over the articles (check its 'failed' attribute afterwards).

        """

        return self._iter_records(query=query, model=ServiceNowKnowledgeArticleResponseModel, label="articles")

    # end method definition

    def get_knowledge_articles(
        self, query: ServiceNowKnowledgeArticleQueryModel
    ) -> list[ServiceNowKnowledgeArticleResponseModel] | None:
        """Get knowledge base articles as a list - newest change first.

        Args:
            query (ServiceNowKnowledgeArticleQueryModel):
                The table, criteria (all must match), fields, page size and limit. By default only the latest
                published versions.

        Returns:
            list[ServiceNowKnowledgeArticleResponseModel] | None:
                The articles (an empty list if none match), or None in case of an error.

        Example:
            >>> sn.get_knowledge_articles(ServiceNowKnowledgeArticleQueryModel(short_description_contains="LearnFlex"))

        """

        articles = self.iter_knowledge_articles(query=query)
        results = list(articles)
        if articles.failed:
            return None

        self.logger.info("Got %d ServiceNow knowledge articles.", len(results))

        return results

    # end method definition

    def get_knowledge_article(
        self, article: str, with_text: bool = False
    ) -> ServiceNowKnowledgeArticleResponseModel | None:
        """Get a knowledge base article by its number (e.g. "KB0530086" - the latest published version) or sys_id.

        Args:
            article (str):
                The article number or sys_id.
            with_text (bool, optional):
                Also read the body (HTML). Defaults to False.

        Returns:
            ServiceNowKnowledgeArticleResponseModel | None:
                The article, or None if there is none or the request fails.

        """

        extra_fields = ["text"] if with_text else None
        if re.fullmatch(SERVICENOW_SYS_ID_PATTERN, article or ""):
            return self._get_record(
                query=ServiceNowKnowledgeArticleQueryModel(extra_fields=extra_fields),
                identifier=article,
                model=ServiceNowKnowledgeArticleResponseModel,
                label="article",
            )

        # The number of an article is shared by its versions - the query returns the latest published one:
        try:
            query = ServiceNowKnowledgeArticleQueryModel(numbers=[article], extra_fields=extra_fields, limit=1)
        except ValidationError as validation_error:
            self.logger.error("Invalid ServiceNow article number -> '%s'; error -> %s", article, validation_error)
            return None
        articles = self.get_knowledge_articles(query=query)

        return articles[0] if articles else None

    # end method definition

    def get_attachments(self, record: str) -> list[ServiceNowAttachmentResponseModel] | None:
        """Get the files attached to a record, e.g. the PDF of release notes - ordered by file name.

        Args:
            record (str):
                The number of a knowledge base article (e.g. "KB0530086" - its latest published version) or the
                sys_id of a record of any table.

        Returns:
            list[ServiceNowAttachmentResponseModel] | None:
                The attachments (an empty list if the record has none), or None if there is no such article or the
                request fails.

        Example:
            >>> for attachment in sn.get_attachments("KB0530086") or []:
            ...     sn.download_attachment(attachment.sys_id, "/tmp/kba/" + attachment.sys_id)

        """

        record_id = record
        if not re.fullmatch(SERVICENOW_SYS_ID_PATTERN, record or ""):
            article = self.get_knowledge_article(record)
            if article is None:
                self.logger.error("Cannot get attachments - no ServiceNow article -> '%s'!", record)
                return None
            record_id = article.sys_id

        attachments = self._iter_records(
            query=ServiceNowAttachmentQueryModel(record_ids=[record_id]),
            model=ServiceNowAttachmentResponseModel,
            label="attachments",
        )
        results = list(attachments)
        if attachments.failed:
            return None

        self.logger.info("Got %d attachments of ServiceNow record -> '%s'.", len(results), record)

        return results

    # end method definition

    def download_attachment(self, attachment_id: str, path: str) -> ServiceNowDownloadModel | None:
        """Save an attachment as a new file that only the user can read.

        Args:
            attachment_id (str):
                The sys_id of the attachment (see get_attachments()).
            path (str):
                The file to write; its folder must exist, and an existing file is not replaced.

        Returns:
            ServiceNowDownloadModel | None:
                The file, or None if there is no such attachment, the transfer fails or the file is incomplete.

        Raises:
            ValueError:
                If the attachment ID is not a sys_id, the file exists already, or its folder does not exist.

        """

        if not re.fullmatch(SERVICENOW_SYS_ID_PATTERN, attachment_id or ""):
            message = "'{}' is not the sys_id of an attachment (see get_attachments())".format(attachment_id)
            raise ValueError(message)
        target = Path(path).expanduser()
        if target.exists():
            message = "{} exists already; choose another file name".format(target)
            raise ValueError(message)
        if not target.parent.is_dir():
            message = "there is no folder {}".format(target.parent)
            raise ValueError(message)

        attachment = self._get_record(
            query=ServiceNowAttachmentQueryModel(),
            identifier=attachment_id,
            model=ServiceNowAttachmentResponseModel,
            label="attachment",
        )
        if attachment is None:
            return None

        try:  # a new file with owner-only permissions, which the rename keeps
            handle, part_path = tempfile.mkstemp(dir=target.parent, prefix=".", suffix=".part")
            os.close(handle)
        except OSError as error:
            self.logger.error("Cannot write to folder -> '%s'; error -> %s", target.parent, error)
            return None
        if not self._save_attachment(
            attachment_id=attachment_id,
            file_name=attachment.file_name or attachment_id,
            file_path=str(target),
            size=attachment.size_bytes,
            part_path=part_path,
        ):
            return None

        self.logger.info("Saved ServiceNow attachment -> '%s' to -> '%s'.", attachment.file_name, target)

        return ServiceNowDownloadModel(
            path=str(target),
            file_name=attachment.file_name,
            content_type=attachment.content_type,
            size=target.stat().st_size,
        )

    # end method definition

    def iter_products(
        self, query: ServiceNowProductQueryModel
    ) -> ServiceNowRecordIterator[ServiceNowProductResponseModel]:
        """Iterate over product models (OpenText's product taxonomy) - ordered by name, read page by page.

        Args:
            query (ServiceNowProductQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            ServiceNowRecordIterator[ServiceNowProductResponseModel]:
                The iterator over the product models (check its 'failed' attribute afterwards).

        """

        return self._iter_records(query=query, model=ServiceNowProductResponseModel, label="products")

    # end method definition

    def get_products(self, query: ServiceNowProductQueryModel) -> list[ServiceNowProductResponseModel] | None:
        """Get product models (OpenText's product taxonomy) as a list - ordered by name.

        Args:
            query (ServiceNowProductQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            list[ServiceNowProductResponseModel] | None:
                The product models (an empty list if none match), or None in case of an error.

        Example:
            >>> sn.get_products(ServiceNowProductQueryModel(name_contains="Content Server", active_only=True))

        """

        products = self.iter_products(query=query)
        results = list(products)
        if products.failed:
            return None

        self.logger.info("Got %d ServiceNow product models.", len(results))

        return results

    # end method definition

    def get_product(self, product_id: str) -> ServiceNowProductResponseModel | None:
        """Get a product model by its sys_id.

        Args:
            product_id (str):
                The sys_id of the product model.

        Returns:
            ServiceNowProductResponseModel | None:
                The product model, or None if there is none, the ID is invalid or the request fails.

        """

        if not re.fullmatch(SERVICENOW_SYS_ID_PATTERN, product_id or ""):
            self.logger.error("Invalid ServiceNow product ID -> '%s'!", product_id)
            return None

        return self._get_record(
            query=ServiceNowProductQueryModel(),
            identifier=product_id,
            model=ServiceNowProductResponseModel,
            label="product",
        )

    # end method definition

    def iter_product_versions(
        self, query: ServiceNowProductVersionQueryModel
    ) -> ServiceNowRecordIterator[ServiceNowProductVersionResponseModel]:
        """Iterate over versions of product models - newest release first, read page by page.

        Args:
            query (ServiceNowProductVersionQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            ServiceNowRecordIterator[ServiceNowProductVersionResponseModel]:
                The iterator over the versions (check its 'failed' attribute afterwards).

        """

        return self._iter_records(query=query, model=ServiceNowProductVersionResponseModel, label="product versions")

    # end method definition

    def get_product_versions(
        self, query: ServiceNowProductVersionQueryModel
    ) -> list[ServiceNowProductVersionResponseModel] | None:
        """Get versions of product models as a list - newest release first.

        Args:
            query (ServiceNowProductVersionQueryModel):
                The criteria (all must match), fields, page size and limit.

        Returns:
            list[ServiceNowProductVersionResponseModel] | None:
                The versions (an empty list if none match), or None in case of an error.

        Example:
            >>> sn.get_product_versions(ServiceNowProductVersionQueryModel(product_names=["Content Server"]))

        """

        versions = self.iter_product_versions(query=query)
        results = list(versions)
        if versions.failed:
            return None

        self.logger.info("Got %d ServiceNow product versions.", len(results))

        return results

    # end method definition

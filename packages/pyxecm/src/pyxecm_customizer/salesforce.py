"""Salesforce module to read and automate records of a Salesforce org through the Salesforce REST APIs.

APIs used (all through do_request(), the one place that talks to Salesforce):
* REST API, sObject resources (/sobjects/<Object>/<Id>): read, create, update, upsert (by external ID) and
  delete single records. Preferred wherever a record is known by its ID.
* REST API, query resource (/query?q=<SOQL>): searches - the REST API has no other filter resource. The
  search getters build the SOQL from query models, so callers never write SOQL; query_all() runs SOQL as is.
* Reports and Dashboards REST API (/analytics/reports): describe and run saved reports.
* Connect REST API (/connect/user-profiles): profile photos.
See https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/intro_rest.htm.

Login (see Salesforce.__init__()): the OAuth password flow for demo and integration users, or the refresh-token
flow for single sign-on users (the refresh token comes once from Salesforce.oauth_pkce_login() in the browser).

Records and models (see salesforce_models.py):
* The search methods take a query model with the criteria and return typed records:
      get_<objects>(query)    -> list[Salesforce<Object>ResponseModel] | None   (all matching records)
      iter_<objects>(query)   -> SalesforceRecordIterator[...]                  (page by page; see 'failed')
  for accounts, opportunities, opportunity lines, products, price book entries, contacts, cases, contracts,
  assets, quotes and quote lines. The query's `extra_fields` add fields (e.g. custom fields) to the default fields.
* get_<object>(id) reads one record through its sObject resource.
* create_<object>(data) creates a record from a create model (or a dict validated against it);
  update_record(), upsert_record() and delete_record() change records of any object type - with the field
  definitions of the create models where there is one (CREATE_MODELS). Users and groups: add_user(),
  add_group(), update_user(), update_group().
* The response models type the standard fields and keep all other fields - the org's custom fields
  included - as they are (SalesforceResponseModel.get_field()).
* Org-specific fields (e.g. the SAP customer number of an account) come from the `field_map` of the
  constructor (keys in FIELD_MAP_KEYS): they are added to the default fields, and the query criteria that
  filter on them need their key.

Errors: the methods don't raise for Salesforce or connection errors. Read methods return None (iterators
set 'failed'), write methods None or False; the reason is logged. Invalid query criteria are rejected when
the query model is created (pydantic.ValidationError, a ValueError), e.g. a malformed Salesforce ID.

Example:
    >>> sf = Salesforce(base_url="https://<my-domain>.my.salesforce.com", client_id="...", refresh_token="...")
    >>> query = SalesforceOpportunityQueryModel(account_names=["Acme AG"], open_only=True)
    >>> for opportunity in sf.iter_opportunities(query):
    ...     print(opportunity.name, opportunity.stage_name, opportunity.close_date, opportunity.amount)

"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import base64
import copy
import datetime as dt
import hashlib
import itertools
import json
import logging
import os
import re
import secrets
import time
import urllib.parse
import webbrowser
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests
from pydantic import BaseModel, ValidationError

from .salesforce_models import (
    FIELD_MAP_KEYS,
    SALESFORCE_ID_PATTERN,
    SOQL_NAME_PATTERN,
    SalesforceAccountModel,
    SalesforceAccountQueryModel,
    SalesforceAccountResponseModel,
    SalesforceAssetModel,
    SalesforceAssetQueryModel,
    SalesforceAssetResponseModel,
    SalesforceCaseModel,
    SalesforceCaseQueryModel,
    SalesforceCaseResponseModel,
    SalesforceContactModel,
    SalesforceContactQueryModel,
    SalesforceContactResponseModel,
    SalesforceContractModel,
    SalesforceContractQueryModel,
    SalesforceContractResponseModel,
    SalesforceCreateModel,
    SalesforceFieldResponseModel,
    SalesforceGroupMemberResponseModel,
    SalesforceGroupModel,
    SalesforceGroupResponseModel,
    SalesforceOpportunityLineQueryModel,
    SalesforceOpportunityLineResponseModel,
    SalesforceOpportunityModel,
    SalesforceOpportunityQueryModel,
    SalesforceOpportunityResponseModel,
    SalesforcePricebookEntryQueryModel,
    SalesforcePricebookEntryResponseModel,
    SalesforceProductModel,
    SalesforceProductQueryModel,
    SalesforceProductResponseModel,
    SalesforceProfileResponseModel,
    SalesforceQueryModel,
    SalesforceQuoteLineQueryModel,
    SalesforceQuoteLineResponseModel,
    SalesforceQuoteQueryModel,
    SalesforceQuoteResponseModel,
    SalesforceRecordResponseModel,
    SalesforceSaveResultModel,
    SalesforceUserModel,
    SalesforceUserResponseModel,
)

__all__ = ["FIELD_MAP_KEYS", "Salesforce", "SalesforceRecordIterator"]

default_logger = logging.getLogger("pyxecm_customizer.salesforce")


def _soql_string(value: str) -> str:
    """Make a SOQL string literal from a plain value: quoted, with backslash and quote escaped.

    Args:
        value (str):
            The value; converted to a string.

    Returns:
        str:
            The quoted literal, e.g. "'Acme AG'".

    """

    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _soql_like(text: str) -> str:
    """Make a SOQL "contains" pattern literal from a plain text; the LIKE wildcards in the text are escaped.

    Args:
        text (str):
            The text to search for.

    Returns:
        str:
            The quoted pattern, e.g. "'%SNCF%'".

    """

    escaped = str(text).replace("\\", "\\\\").replace("'", "\\'").replace("%", "\\%").replace("_", "\\_")
    return "'%" + escaped + "%'"


def _sort_records(records: list[dict], order_by: str) -> list[dict]:
    """Sort records like a SOQL ORDER BY clause does (used to merge the chunks of a split query).

    Args:
        records (list[dict]):
            Records as `query_all()` returns them (related records nested).
        order_by (str):
            A validated ORDER BY clause without the keywords, e.g. "CloseDate DESC, Name".

    Returns:
        list[dict]:
            The sorted records. Like in SOQL, empty values come first when ascending and last when descending
            unless "NULLS FIRST" or "NULLS LAST" says otherwise; text is compared without regard to case.

    """

    def value(record: dict, path: str) -> object:
        for part in path.split("."):
            record = record.get(part) if isinstance(record, dict) else None
        return record

    for key in reversed([part.strip() for part in order_by.split(",")]):
        words = key.split()
        path, descending = words[0], "DESC" in words
        nulls_first = ("NULLS FIRST" in key) if "NULLS" in key else not descending
        present = sorted(
            (r for r in records if value(r, path) is not None),
            key=lambda r: str(value(r, path)).lower() if isinstance(value(r, path), str) else value(r, path),
            reverse=descending,
        )
        empty = [r for r in records if value(r, path) is None]
        records = [*empty, *present] if nulls_first else [*present, *empty]

    return records


def _drop_path(record: dict, path: str) -> None:
    """Remove a field from a record, also a relationship field ("Opportunity.CreatedDate" in a nested record).

    A related record that is left empty is removed as well, so a field read only for sorting leaves no trace.

    Args:
        record (dict):
            The record as `query_all()` returns it (related records nested).
        path (str):
            The field, e.g. "Id" or "Opportunity.CreatedDate".

    """

    parent, *rest = path.split(".", 1)
    if not rest:
        record.pop(parent, None)
        return
    child = record.get(parent)
    if isinstance(child, dict):
        _drop_path(child, rest[0])
        if not child:
            record.pop(parent, None)


def _strip_attributes(value: object) -> object:
    """Remove the "attributes" entries (type and URL) from a SOQL record, also in related records.

    Args:
        value (object):
            A record, a list of records or a field value.

    Returns:
        object:
            The value without "attributes"; a related list ({"records": [...]}) becomes its list of records.

    """

    if isinstance(value, dict):
        if "records" in value and "totalSize" in value:  # sub-query result, e.g. (SELECT Name FROM Contacts)
            return [_strip_attributes(record) for record in value["records"]]
        return {key: _strip_attributes(item) for key, item in value.items() if key != "attributes"}
    if isinstance(value, list):
        return [_strip_attributes(item) for item in value]
    return value


def _b64url(data: bytes) -> str:
    """Base64url without padding, as PKCE (RFC 7636) needs it."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class _SOQLReadError(Exception):
    """Internal signal that reading records failed (the error has been logged already)."""


def _failed_read() -> Iterator:
    """Return the records of a read that already failed (a SalesforceRecordIterator sets 'failed' on first use)."""

    raise _SOQLReadError
    yield  # pragma: no cover - makes this function a generator


class SalesforceRecordIterator[T](Iterator[T]):
    """Iterator over Salesforce records (e.g. opportunities), read page by page while iterating.

    Salesforce returns query results in pages (up to 2,000 records) - only one page is held in memory at a time,
    so even very large results can be processed. Errors are logged and end the iteration; afterwards the
    attribute 'failed' tells whether the iteration ended because of an error (True) or because all records have
    been read (False).

    Example:
        >>> opportunities = sf.iter_opportunities(SalesforceOpportunityQueryModel(account_ids=["001..."]))
        >>> for opportunity in opportunities:
        ...     print(opportunity.name, opportunity.close_date)
        >>> if opportunities.failed:
        ...     print("Not all opportunities could be read!")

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
        """Return the next record (reading the next page from Salesforce if required).

        Returns:
            T:
                The next record.

        Raises:
            StopIteration:
                If all records have been read or an error occurred (see 'failed').

        """

        try:
            return next(self._records)
        except _SOQLReadError:
            self.failed = True
            raise StopIteration from None

    # end method definition


REQUEST_LOGIN_HEADERS = {
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept": "application/json",
}

REQUEST_TIMEOUT = 60.0
REQUEST_RETRY_DELAY = 20.0
REQUEST_MAX_RETRIES = 3

SALESFORCE_API_VERSION = "v60.0"

# Report cell types whose value (not the display label) report_rows() returns:
REPORT_VALUE_TYPES = {"int", "double", "percent", "boolean", "date", "datetime", "time"}
# Reports API: detail rows per run (run_report_all_rows() splits a run by date range to stay below it)
REPORT_MAX_ROWS = 2000
# The query resource takes SOQL in the URL (GET): Salesforce rejects URIs over about 16 KB - this leaves room for the
# host and path. (SOQL statements themselves may have 100,000 characters.)
SOQL_MAX_URL_LENGTH = 15000
SOQL_CHUNK_SIZE = 500  # values per IN (...) list once a query has to be split
SOQL_MAX_QUERIES = 100  # most requests one split query may need

# Default fields of the list getters: standard fields that every Salesforce org has. Fields of a particular org
# (custom fields, multi-currency) come from the `field_map` of the constructor, see FIELD_MAP_KEYS (defined in
# salesforce_models.py); the `fields` of a query model replace the defaults.
ACCOUNT_FIELDS = ["Id", "Name", "BillingCountry", "Industry", "ParentId", "Parent.Name", "Owner.Name"]
OPPORTUNITY_FIELDS = [
    "Id", "Name", "AccountId", "Account.Name", "Owner.Name", "StageName", "ForecastCategoryName", "CloseDate",
    "IsClosed", "IsWon", "Type", "Amount",
]  # fmt: skip
OPPORTUNITY_LINE_FIELDS = [
    "OpportunityId", "Product2.Name", "Product2.ProductCode", "Quantity", "TotalPrice",
]  # fmt: skip
PRODUCT_FIELDS = ["Id", "ProductCode", "Name", "IsActive"]
CONTACT_FIELDS = ["Id", "Name", "Title", "Email", "AccountId", "Account.Name"]
CASE_FIELDS = [
    "Id", "CaseNumber", "Subject", "Status", "Priority", "IsClosed", "CreatedDate", "AccountId", "Account.Name",
]  # fmt: skip
CONTRACT_FIELDS = [
    "Id", "ContractNumber", "AccountId", "Account.Name", "Status", "StartDate", "EndDate", "ContractTerm",
    "Owner.Name",
]  # fmt: skip
ASSET_FIELDS = [
    "Id", "Name", "AccountId", "Account.Name", "Product2.ProductCode", "Product2.Name", "SerialNumber", "Status",
    "PurchaseDate", "InstallDate", "UsageEndDate", "Quantity",
]  # fmt: skip
QUOTE_FIELDS = [
    "Id", "QuoteNumber", "Name", "Status", "OpportunityId", "Opportunity.Name", "AccountId", "Account.Name",
    "ExpirationDate", "GrandTotal", "CreatedDate",
]  # fmt: skip
QUOTE_LINE_FIELDS = [
    "QuoteId", "Quote.Name", "LineNumber", "Product2.Name", "Product2.ProductCode", "Quantity", "UnitPrice",
    "Discount", "TotalPrice",
]  # fmt: skip
PRICEBOOK_ENTRY_FIELDS = [
    "Id", "Pricebook2Id", "Pricebook2.Name", "Product2Id", "ProductCode", "UnitPrice", "IsActive", "UseStandardPrice",
]  # fmt: skip

# Payload names of fields that create_object() translates into Salesforce API names (per object type). All other
# names are Salesforce API names or attribute names of the create models.
PAYLOAD_FIELD_NAMES = {
    "Account": {"AccountName": "Name"},
    "Product": {"Price": "Price__c"},  # the price field of the demo org
    "Asset": {"Product": "Product2Id", "AssetDescription": "Description"},
    "Contract": {"ContractStartDate": "StartDate"},
}

# The create models whose field definitions validate update_record() and upsert_record() changes, per object type.
# Other object types accept Salesforce API names without further validation.
CREATE_MODELS: dict[str, type[SalesforceCreateModel]] = {
    "Account": SalesforceAccountModel,
    "Product2": SalesforceProductModel,
    "Opportunity": SalesforceOpportunityModel,
    "Case": SalesforceCaseModel,
    "Contract": SalesforceContractModel,
    "Contact": SalesforceContactModel,
    "Asset": SalesforceAssetModel,
    "User": SalesforceUserModel,
    "Group": SalesforceGroupModel,
}

# Per getter: field map key -> prefix of the field in the query (a related object or none).
ACCOUNT_EXTRAS = [("sap_customer_number", ""), ("master_parent", ""), ("currency", "")]
OPPORTUNITY_EXTRAS = [("sap_customer_number", "Account."), ("incremental_ncv", ""), ("partner", ""), ("currency", "")]
OPPORTUNITY_LINE_EXTRAS = [
    ("product_suite", "Product2."), ("master_product", "Product2."), ("ncv", ""), ("acv", ""), ("currency", ""),
]  # fmt: skip
# All org-specific fields of the product model (they are typed there), plus the currency of the list price:
PRODUCT_EXTRAS = [(key, "") for key in SalesforceProductResponseModel.MAPPED_FIELDS] + [("currency", "")]
PRICEBOOK_ENTRY_EXTRAS = [("currency", "")]


class Salesforce:
    """Class Salesforce is used to retrieve and automate settings and objects in Salesforce."""

    logger: logging.Logger = default_logger

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str = "",
        username: str = "",
        password: str = "",
        authorization_url: str = "",
        security_token: str = "",
        logger: logging.Logger = default_logger,
        refresh_token: str = "",
        field_map: dict[str, str] | None = None,
    ) -> None:
        """Initialize the Salesforce object.

        Two ways to log in:

        * **Password flow** (demo and integration users): `client_id`, `client_secret`, `username`, `password`.
        * **Refresh-token flow** (users who sign in through single sign-on and have no Salesforce password):
          `client_id` and a `refresh_token`, obtained once with `Salesforce.oauth_pkce_login()` in the browser.
          `client_secret` is only needed if the connected app requires one.

        Args:
            base_url (str):
                Base URL of the Salesforce tenant, e.g. "https://<my-domain>.my.salesforce.com".
            client_id (str):
                The Salesforce Client ID (consumer key) of the connected app.
            client_secret (str, optional):
                The Salesforce Client Secret. Not needed for a PKCE / refresh-token login without secret.
            username (str, optional):
                User name in Salesforce used by the REST API (password flow).
            password (str, optional):
                Password of the user used by the REST API (password flow).
            authorization_url (str, optional):
                URL for Salesforce login, typically ending with "/services/oauth2/token".
                If not given it will be constructed with default values using base_url.
            security_token (str, optional):
                Security token for Salesforce login.
            logger (logging.Logger, optional):
                The logging object to use for all log messages. Defaults to default_logger.
            refresh_token (str, optional):
                OAuth refresh token. If given, authenticate() uses the refresh-token flow instead of the
                password flow. A token rotated by Salesforce is available as `self.refresh_token` afterwards.
            field_map (dict[str, str] | None, optional):
                The names of the fields of YOUR org that the getters (`get_accounts()`, `get_opportunities()`, ...)
                read or filter on and that are not standard Salesforce fields; the keys are in FIELD_MAP_KEYS,
                e.g. {"sap_customer_number": "SAPCustomerNumber__c", "ncv": "MCV__c", "currency": "CurrencyIsoCode"}.
                Without it the getters work with standard fields only, so they also run against a demo org; a getter
                parameter that needs a mapped field (e.g. `sap_numbers`) logs an error and returns None.

        """

        if logger != default_logger:
            self.logger = logger.getChild("salesforce")
            for logfilter in logger.filters:
                self.logger.addFilter(logfilter)

        # The instance URL is also returned by the authenticate call
        # but typically it is identical to the base_url.
        self._instance_url = base_url

        self._access_token = None
        self.refresh_token = refresh_token
        self.last_error = ""  # error code of the last failed login, e.g. "invalid_grant" (never a secret)
        self._field_map = dict(field_map or {})
        # Default fields per object: the standard fields plus the mapped ones of this org (see FIELD_MAP_KEYS).
        self._default_fields = {
            object_type: [
                *standard,
                *(prefix + self._field_map[key] for key, prefix in extras if key in self._field_map),
            ]
            for object_type, standard, extras in (
                ("Account", ACCOUNT_FIELDS, ACCOUNT_EXTRAS),
                ("Opportunity", OPPORTUNITY_FIELDS, OPPORTUNITY_EXTRAS),
                ("OpportunityLineItem", OPPORTUNITY_LINE_FIELDS, OPPORTUNITY_LINE_EXTRAS),
                ("Product2", PRODUCT_FIELDS, PRODUCT_EXTRAS),
                ("Contact", CONTACT_FIELDS, []),
                ("Case", CASE_FIELDS, []),
                ("Contract", CONTRACT_FIELDS, []),
                ("Asset", ASSET_FIELDS, []),
                ("Quote", QUOTE_FIELDS, []),
                ("QuoteLineItem", QUOTE_LINE_FIELDS, []),
                ("PricebookEntry", PRICEBOOK_ENTRY_FIELDS, PRICEBOOK_ENTRY_EXTRAS),
            )
        }

        salesforce_config = {}

        # Store the credentials and parameters in a config dictionary:
        salesforce_config["clientId"] = client_id
        salesforce_config["clientSecret"] = client_secret
        salesforce_config["username"] = username
        salesforce_config["password"] = password
        salesforce_config["securityToken"] = security_token

        # Set the Salesforce URLs and REST API endpoints:
        salesforce_config["baseUrl"] = base_url
        salesforce_config["objectUrl"] = salesforce_config["baseUrl"] + "/services/data/{}/sobjects/".format(
            SALESFORCE_API_VERSION,
        )
        salesforce_config["queryUrl"] = salesforce_config["baseUrl"] + "/services/data/{}/query/".format(
            SALESFORCE_API_VERSION,
        )
        salesforce_config["compositeUrl"] = salesforce_config["baseUrl"] + "/services/data/{}/composite/".format(
            SALESFORCE_API_VERSION,
        )
        salesforce_config["connectUrl"] = salesforce_config["baseUrl"] + "/services/data/{}/connect/".format(
            SALESFORCE_API_VERSION,
        )
        salesforce_config["toolingUrl"] = salesforce_config["baseUrl"] + "/services/data/{}/tooling/".format(
            SALESFORCE_API_VERSION,
        )
        salesforce_config["reportsUrl"] = salesforce_config["baseUrl"] + "/services/data/{}/analytics/reports/".format(
            SALESFORCE_API_VERSION,
        )
        salesforce_config["revokeUrl"] = salesforce_config["baseUrl"] + "/services/oauth2/revoke"
        if authorization_url:
            salesforce_config["authenticationUrl"] = authorization_url
        else:
            salesforce_config["authenticationUrl"] = salesforce_config["baseUrl"] + "/services/oauth2/token"
        # URLs that are based on the objectURL (sobjects/):
        salesforce_config["userUrl"] = salesforce_config["objectUrl"] + "User/"
        salesforce_config["groupUrl"] = salesforce_config["objectUrl"] + "Group/"
        salesforce_config["groupMemberUrl"] = salesforce_config["objectUrl"] + "GroupMember/"
        salesforce_config["accountUrl"] = salesforce_config["objectUrl"] + "Account/"
        salesforce_config["productUrl"] = salesforce_config["objectUrl"] + "Product2/"
        salesforce_config["opportunityUrl"] = salesforce_config["objectUrl"] + "Opportunity/"
        salesforce_config["caseUrl"] = salesforce_config["objectUrl"] + "Case/"
        salesforce_config["contactUrl"] = salesforce_config["objectUrl"] + "Contact/"
        salesforce_config["assetUrl"] = salesforce_config["objectUrl"] + "Asset/"
        salesforce_config["contractUrl"] = salesforce_config["objectUrl"] + "Contract/"
        salesforce_config["quoteUrl"] = salesforce_config["objectUrl"] + "Quote/"

        # Set the data for the token request
        if refresh_token:
            salesforce_config["authenticationData"] = {
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_token,
            }
            if client_secret:
                salesforce_config["authenticationData"]["client_secret"] = client_secret
        else:
            salesforce_config["authenticationData"] = {
                "grant_type": "password",
                "client_id": client_id,
                "client_secret": client_secret,
                "username": username,
                "password": password,
            }

        self._config = salesforce_config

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
                The dictionary with login credentials for Salesforce.

        """

        return self.config()["authenticationData"]

    # end method definition

    def request_header(self, content_type: str = "application/json") -> dict:
        """Return the request header used for Application calls.

        Consists of Bearer access token and Content Type

        Args:
            content_type (str, optional):
                Content type for the request. Default is "application/json".

        Returns:
            dict:
                The request header values.

        """

        request_header = {
            "Authorization": "Bearer {}".format(self._access_token),
        }
        if content_type:
            request_header["Content-Type"] = content_type

        return request_header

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
        verify: bool = True,
    ) -> dict | None:
        """Call a Salesforce REST API in a safe way.

        Args:
            url (str):
                The URL to send the request to.
            method (str, optional):
                HTTP method (GET, POST, etc.). Defaults to "GET".
            headers (dict | None, optional):
                Request Headers. Defaults to None.
            data (dict | None, optional):
                Request payload. Defaults to None
            json_data (dict | None, optional):
                Request payload. Defaults to None.
            files (dict | None, optional):
                Dictionary of {"name": file-tuple} for multipart encoding upload.
                The file-tuple can be a 2-tuple ("filename", fileobj) or a 3-tuple ("filename", fileobj, "content_type")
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
                Whether or not a warning should be logged in case of a failed REST call
                (only used if show_error is False). Defaults to False.
            warning_message (str, optional):
                Specific warning message. Defaults to "".
                If not given the failure_message will be used.
            failure_message (str, optional):
                Specific error message. Defaults to "".
            success_message (str, optional):
                Specific success message. Defaults to "".
            max_retries (int, optional):
                How many retries on Connection errors? Default is REQUEST_MAX_RETRIES.
            retry_forever (bool, optional):
                Eventually wait forever - without timeout. Defaults to False.
            parse_request_response (bool, optional):
                Should the response.text be interpreted as json and loaded into a dictionary.
                True is the default.
            stream (bool, optional):
                Control whether the response content should be immediately downloaded or streamed incrementally.
            verify (bool, optional):
                Specify whether or not SSL certificates should be verified when making an HTTPS request.
                Default = True

        Returns:
            dict | None:
                Response of Salesforce REST API or None in case of an error.

        """

        if headers is None:
            self.logger.error(
                "Missing request header. Cannot send request to Salesforce!",
            )
            return None

        # In case of an expired session we reauthenticate and
        # try 1 more time. Session expiration should not happen
        # twice in a row:
        retries = 0

        while True:
            try:
                response = requests.request(
                    method=method,
                    url=url,
                    data=data,
                    json=json_data,
                    files=files,
                    params=params,
                    headers=headers,
                    timeout=timeout,
                    stream=stream,
                    verify=verify,
                )

                if response.ok:
                    if success_message:
                        self.logger.info(success_message)
                    if parse_request_response:
                        return self.parse_request_response(response)
                    else:
                        return response
                # Check if Session has expired - then re-authenticate and try once more
                elif response.status_code == 401 and retries == 0:
                    self.logger.debug("Session has expired - try to re-authenticate...")
                    self.authenticate(revalidate=True)
                    # Make sure to not change an existing content type
                    # the do_request() method is called with:
                    headers = self.request_header(
                        content_type=headers.get("Content-Type", None),
                    )
                    retries += 1
                else:
                    # Handle plain HTML responses to not pollute the logs
                    content_type = response.headers.get("content-type", None)
                    if content_type == "text/html":
                        response_text = "HTML content (only printed in debug log)"
                    else:
                        response_text = response.text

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
                            "%s; status -> %s/%s; warning -> %s",
                            failure_message,
                            response.status_code,
                            HTTPStatus(response.status_code).phrase,
                            response.text,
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
                        "%s; timeout error.",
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

        This includes handling exceptions.

        It first tries to load the response.text via json.loads() that produces
        a dict output. Only if response.text is not set or is empty it just converts
        the response_object to a dict using the vars() built-in method.

        Args:
            response_object (requests.Response):
                This is the response object delivered by the request call.
            additional_error_message (str, optional):
                Provide a more specific error message that is logged in case of an error.
            show_error (bool, optional):
                If True, write an error to the log file.
                If False, write a warning to the log file. Defaults to True.

        Returns:
            dict | None: Parsed response information or None in case of an error.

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

    def exist_result_item(self, response: dict, key: str, value: str) -> bool:
        """Check existence of key / value pair in the response properties of a Salesforce API call.

        Args:
            response (dict):
                REST response from a Salesforce API call.
            key (str):
                The property name (key) of the item to lookup.
            value (str):
                The value to find in the item with the matching key.

        Returns:
            bool:
                True if the value was found, False otherwise.

        """

        if not response:
            return False

        if "records" in response:
            records = response["records"]
            if not records or not isinstance(records, list):
                return False

            for record in records:
                if key in record and value == record[key]:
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
        """Get the value of a result property with a given key of a Salesforce API call.

        Args:
            response (dict):
                REST response from a Salesforce REST Call.
            key (str):
                The property name (key) of the item to lookup.
            index (int, optional):
                Index to use (1st element has index 0).
                Defaults to 0.

        Returns:
            str | None:
                The value for the key or None in case of an error or if the
                key is not found.

        """

        if not response:
            return None

        # do we have a complex response - e.g. from an SOQL query?
        # these have list of "records":
        if "records" in response:
            values = response["records"]
            if not values or not isinstance(values, list) or len(values) - 1 < index:
                return None
            value = values[index][key]
        else:  # simple response - try to find key in response directly:
            if key not in response:
                return None
            value = response[key]

        return value

    # end method definition

    def authenticate(self, revalidate: bool = False) -> str | None:
        """Authenticate at Salesforce - with the refresh token if one was given, else with the password flow.

        Tokens are never written to the log. On failure `self.last_error` holds Salesforce's error code
        (e.g. "invalid_grant" = the refresh token was revoked or expired: log in again in the browser).

        Args:
            revalidate (bool, optional):
                Determines if a re-authentication is enforced
                (e.g. if session has timed out with 401 error).

        Returns:
            str | None:
                The Access token. Also stores access token in self._access_token.
                None in case of error.

        """

        # Already authenticated and session still valid?
        if self._access_token and not revalidate:
            self.logger.debug("Session still valid - reuse the existing access token.")
            return self._access_token

        request_url = self.config()["authenticationUrl"]
        request_header = REQUEST_LOGIN_HEADERS

        self.logger.debug("Requesting Salesforce Access Token from -> %s", request_url)

        authenticate_post_body = self.credentials()

        response = None
        self._access_token = None
        self._instance_url = None
        self.last_error = ""

        try:
            response = requests.post(
                request_url,
                data=authenticate_post_body,
                headers=request_header,
                timeout=REQUEST_TIMEOUT,
            )
        except requests.exceptions.ConnectionError as exception:
            self.last_error = "connection_error"
            self.logger.warning(
                "Unable to connect to -> %s : %s",
                self.config()["authenticationUrl"],
                exception,
            )
            return None

        if response.ok:
            authenticate_dict = self.parse_request_response(response)
            if not authenticate_dict or "access_token" not in authenticate_dict:
                self.last_error = "invalid_response"
                return None
            # Store authentication access_token (never logged):
            self._access_token = authenticate_dict["access_token"]
            self._instance_url = authenticate_dict.get("instance_url", self.config()["baseUrl"])
            self.logger.debug("Authenticated; instance URL -> %s", self._instance_url)
            if authenticate_dict.get("refresh_token"):  # rotation: the caller must keep the new token
                self.refresh_token = authenticate_dict["refresh_token"]
                self._config["authenticationData"]["refresh_token"] = self.refresh_token
        else:
            try:
                error = response.json()
            except ValueError:
                error = {}
            self.last_error = error.get("error") or f"http_{response.status_code}"
            self.logger.error(
                "Failed to request a Salesforce access token; error -> %s (%s)",
                self.last_error,
                error.get("error_description", ""),
            )
            return None

        return self._access_token

    # end method definition

    @staticmethod
    def oauth_pkce_login(
        base_url: str,
        client_id: str,
        port: int = 1717,
        redirect_path: str = "/OauthRedirect",
        scope: str = "api refresh_token",
        timeout: float = 300.0,
        open_browser: bool = True,
        logger: logging.Logger = default_logger,
    ) -> dict:
        """Log in interactively in the browser (single sign-on) with the OAuth web-server flow and PKCE.

        Opens the Salesforce login page, receives the authorization code on a local callback server
        (http://localhost:<port><redirect_path> - it must be a callback URL of the connected app) and exchanges
        it for tokens. No client secret is used. Meant for a user's own terminal: store the returned refresh
        token in a secret store (e.g. the macOS Keychain) and pass it to `Salesforce(..., refresh_token=...)`
        from then on. Tokens are never logged.

        The public connected app of the Salesforce CLI (client ID "PlatformCLI", callback
        http://localhost:1717/OauthRedirect) works with these defaults as long as the org allows it.

        Args:
            base_url (str):
                Base URL of the Salesforce tenant (My Domain), e.g. "https://<my-domain>.my.salesforce.com".
            client_id (str):
                Client ID of a connected app that allows PKCE without secret and this callback URL.
            port (int, optional):
                Local port of the callback. Defaults to 1717 (the port of the Salesforce CLI app).
            redirect_path (str, optional):
                Path of the callback URL. Defaults to "/OauthRedirect".
            scope (str, optional):
                OAuth scopes. Defaults to "api refresh_token".
            timeout (float, optional):
                Seconds to wait for the login in the browser. Defaults to 300.
            open_browser (bool, optional):
                Open the login page in the default browser. If False, the URL is only logged.
            logger (logging.Logger, optional):
                Logger for progress messages (never tokens). Defaults to default_logger.

        Returns:
            dict:
                The token response of Salesforce - or {"error": ..., "error_description": ...} if the login
                was denied, timed out or the code exchange failed ("port_in_use", "timeout",
                "invalid_callback", "connection_error" or Salesforce's own error code).

        Example:
            {
                'access_token': '00Dxx0000001gEF!AQ0AQ...',
                'refresh_token': '5Aep861...',
                'signature': 'xUeNXX...',
                'scope': 'refresh_token api',
                'instance_url': 'https://<my-domain>.my.salesforce.com',
                'id': 'https://login.salesforce.com/id/00Dxx0000001gEFEAY/005xx000001Sv6CAAS',
                'token_type': 'Bearer',
                'issued_at': '1764219600000'
            }

        """

        verifier = _b64url(secrets.token_bytes(48))
        state = secrets.token_urlsafe(16)
        redirect_uri = "http://localhost:{}{}".format(port, redirect_path)
        received: dict = {}

        class _CallbackHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # name required by BaseHTTPRequestHandler
                parts = urllib.parse.urlsplit(self.path)
                if parts.path != redirect_path:  # e.g. the browser asking for /favicon.ico
                    self.send_response(404)
                    self.end_headers()
                    return
                received.update({k: v[0] for k, v in urllib.parse.parse_qs(parts.query).items()})
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Salesforce login received - you can close this tab and return to the terminal.")

            def log_message(self, *args: object) -> None:  # keep the authorization code out of the terminal
                pass

        authorize_url = "{}/services/oauth2/authorize?{}".format(
            base_url,
            urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "scope": scope,
                    "state": state,
                    "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()),
                    "code_challenge_method": "S256",
                },
            ),
        )
        try:
            server = HTTPServer(("127.0.0.1", port), _CallbackHandler)
        except OSError as exception:
            return {"error": "port_in_use", "error_description": "local port {}: {}".format(port, exception)}
        server.timeout = 1.0
        logger.info("Open this URL to log in to Salesforce -> %s", authorize_url)
        if open_browser:
            webbrowser.open(authorize_url)
        deadline = time.time() + timeout
        try:
            while not received and time.time() < deadline:
                server.handle_request()
        finally:
            server.server_close()

        if "error" in received:
            return {"error": received["error"], "error_description": received.get("error_description", "")}
        if not received:
            return {"error": "timeout", "error_description": "no login within {:.0f} seconds".format(timeout)}
        if received.get("state") != state or "code" not in received:
            return {"error": "invalid_callback", "error_description": "state mismatch or no authorization code"}

        request_url = "{}/services/oauth2/token".format(base_url)
        logger.debug("Exchanging the authorization code for tokens; calling -> %s", request_url)
        try:
            response = requests.post(
                request_url,
                data={
                    "grant_type": "authorization_code",
                    "code": received["code"],
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
                headers=REQUEST_LOGIN_HEADERS,
                timeout=REQUEST_TIMEOUT,
            )
        except requests.exceptions.RequestException as exception:
            return {"error": "connection_error", "error_description": str(exception)}
        try:
            tokens = response.json()
        except ValueError:
            tokens = {}
        if not response.ok or "access_token" not in tokens:
            return {
                "error": tokens.get("error", "http_{}".format(response.status_code)),
                "error_description": tokens.get("error_description", ""),
            }

        return tokens

    # end method definition

    def revoke(self, token: str | None = None) -> bool:
        """Revoke a refresh token or access token (logout).

        Revoking a refresh token also invalidates the access tokens issued with it.

        Args:
            token (str | None, optional):
                The token to revoke. Defaults to the refresh token of this object, else its access token.

        Returns:
            bool:
                True if Salesforce confirmed the revocation, False otherwise.

        """

        token = token or self.refresh_token or self._access_token
        if not token:
            return False

        request_url = self.config()["revokeUrl"]

        self.logger.debug("Revoke a Salesforce token; calling -> %s", request_url)

        try:
            response = requests.post(
                request_url,
                data={"token": token},
                headers=REQUEST_LOGIN_HEADERS,
                timeout=REQUEST_TIMEOUT,
            )
        except requests.exceptions.RequestException as exception:
            self.logger.warning("Unable to connect to -> %s : %s", request_url, exception)
            return False

        return response.ok

    # end method definition

    def iter_query(self, soql: str, max_records: int | None = None) -> SalesforceRecordIterator[dict]:
        """Iterate over the records of a SOQL query - reading the result page by page from Salesforce.

        Salesforce returns up to 2,000 records per page and a `nextRecordsUrl` for the next one; the iterator
        follows it while it is consumed, so only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            soql (str):
                The SOQL query, e.g. "SELECT Id, Name FROM Account WHERE Industry = 'Energy'".
            max_records (int | None, optional):
                Stop after this many records. Defaults to None (all records).

        Returns:
            SalesforceRecordIterator[dict]:
                The iterator over the records - without their "attributes" entries (also in related records; a
                sub-query result becomes a plain list). A "SELECT COUNT() FROM ..." query has no records, only a
                count: it gives one record {"totalSize": <count>} (none if the count is 0).

        """

        def read_records() -> Iterator[dict]:
            if not self._access_token or not self._instance_url:
                self.authenticate()

            if max_records is not None and max_records <= 0:
                return

            request_url = self.config()["queryUrl"]
            params: dict | None = {"q": soql}
            count = 0

            self.logger.debug("Run SOQL query -> '%s'; calling -> %s", soql, request_url)

            while True:
                response = self.do_request(
                    method="GET",
                    url=request_url,
                    headers=self.request_header(),  # the token may have been renewed meanwhile
                    params=params,
                    timeout=REQUEST_TIMEOUT,
                    failure_message="Failed to run SOQL query -> '{}'".format(soql),
                )
                if response is None:
                    raise _SOQLReadError

                if count == 0 and not response.get("records") and response.get("totalSize"):
                    # "SELECT COUNT() FROM ..." gives only "totalSize" and no records - not "nothing found":
                    yield {"totalSize": response["totalSize"]}
                    return

                for record in response.get("records", []):
                    yield _strip_attributes(record)
                    count += 1
                    if max_records is not None and count >= max_records:
                        return

                next_url = response.get("nextRecordsUrl")
                if response.get("done", True) or not next_url:
                    return
                request_url, params = self.config()["baseUrl"] + next_url, None
                self.logger.debug("Read next page of SOQL query results; calling -> %s", request_url)

        return SalesforceRecordIterator(read_records())

    # end method definition

    def query_all(self, soql: str, max_records: int | None = None) -> list[dict] | None:
        """Run a SOQL query and read all result pages (see iter_query()).

        SOQL results have the shape the query gives them (selected fields, related records, aggregates), so they
        are returned as dictionaries. The typed getters (get_accounts(), get_opportunities(), ...) are the better
        choice where one exists.

        Args:
            soql (str):
                The SOQL query, e.g. "SELECT Id, Name FROM Account WHERE Industry = 'Energy'".
            max_records (int | None, optional):
                Stop after this many records. Defaults to None (all records).

        Returns:
            list[dict] | None:
                The records without their "attributes" entries (also in related records; a sub-query result
                becomes a plain list), or None in case of an error.
                A "SELECT COUNT() FROM ..." query has no records, only a count: it gives [{"totalSize": <count>}]
                (an empty list if the count is 0).

        Example:
            [
                {
                    'Id': '001xx000003DGb1AAG',
                    'Name': 'Acme Corporation'
                },
                {
                    'Id': '001xx000003DGb2AAG',
                    'Name': 'Globex Inc.'
                }
            ]

        """

        records = self.iter_query(soql=soql, max_records=max_records)
        results = list(records)
        if records.failed:
            return None

        return results

    # end method definition

    def describe_object(self, object_type: str) -> list[SalesforceFieldResponseModel] | None:
        """Get the fields of an object type (sObject describe), slimmed down to what a SOQL query needs.

        Use it to find field and relationship names, e.g. after a query failed with INVALID_FIELD.

        Args:
            object_type (str):
                The API name of the object type, e.g. "Opportunity", "OpportunityLineItem" or "My_Object__c".

        Returns:
            list[SalesforceFieldResponseModel] | None:
                One entry per field the user can see: name, label, type, groupable, filterable, plus custom (only for custom fields),
                relationship_name and reference_to (lookups), picklist_values (active values of a picklist).
                None in case of an error or an invalid object name.

        Example:
            [
                {"name": "StageName", "label": "Stage", "type": "picklist", "picklistValues": ["Qualify", ...]},
                {"name": "AccountId", "label": "Account ID", "type": "reference",
                 "relationshipName": "Account", "referenceTo": ["Account"]},
                ...
            ]

        """

        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", object_type or ""):
            self.logger.error("Invalid Salesforce object type -> '%s'!", object_type)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()

        request_url = self.config()["objectUrl"] + object_type + "/describe"

        self.logger.debug("Describe Salesforce object type -> %s; calling -> %s", object_type, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to describe Salesforce object type -> {}".format(object_type),
        )
        if response is None:
            return None

        try:
            return [SalesforceFieldResponseModel.model_validate(field) for field in response.get("fields", [])]
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the describe of Salesforce object type -> %s; error -> %s",
                object_type,
                str(validation_error),
            )
            return None

    # end method definition

    def _iter_records[T: BaseModel](
        self,
        query: SalesforceQueryModel,
        model: type[T],
        label: str,
    ) -> SalesforceRecordIterator[T]:
        """Return an iterator over the records that match the search criteria of a query model.

        The foundation of the list and iterator methods (get_accounts() / iter_accounts(), ...). The REST API
        has no filter resource, so the records are read with a SOQL query (query resource, see iter_query()). It is
        built here from the query model: names (object, fields, the org's mapped fields) are checked against
        SOQL_NAME_PATTERN, values are quoted and escaped, and the fixed conditions come from the query model
        (SOQLFixedCondition), never from the caller.

        The record must match **at least one** of the "any" conditions **and every** "all" condition **and** every
        fixed condition (see SOQLFilters).

        A query that gets too long for a URL (`SOQL_MAX_URL_LENGTH`, URL-encoded) or has a value list over
        `SOQL_CHUNK_SIZE` is split: the value lists are cut into chunks that keep each query below both limits, one query runs per chunk, and the results are merged without duplicates (by
        "Id"), sorted again and cut at the limit. A split query is read completely before the first record is
        returned (the records can only be sorted once all chunks are read); a single query is read page by page.

        Args:
            query (SalesforceQueryModel):
                The search criteria, the fields to read (default: the default fields of the object, see
                FIELD_MAP_KEYS) and the limit.
            model (type[T]):
                The response model the records are validated into.
            label (str):
                The (plural) name of the records for log messages, e.g. "opportunities".

        Returns:
            SalesforceRecordIterator[T]:
                The iterator over the records (see SalesforceRecordIterator.failed for errors). It fails without
                a request if a criterion needs a field the field map lacks, a name is invalid or the query would
                need more than SOQL_MAX_QUERIES requests.

        """

        object_type = query.OBJECT_TYPE
        # Salesforce rejects a field that is selected twice - also in another case ("Name" and "name"):
        fields: list[str] = []
        for field in [*(query.fields or self._default_fields[object_type]), *(query.extra_fields or [])]:
            if field.lower() not in {selected.lower() for selected in fields}:
                fields.append(field)
        order_by, max_records = query.order_by(), query.limit

        try:
            filters = query.to_soql_filters(field_map=self._field_map)
        except ValueError as error:
            self.logger.error("Cannot get Salesforce %s: %s!", label, error)
            return SalesforceRecordIterator(_failed_read())

        names = [
            object_type,
            *fields,
            *filters.any_of,
            *filters.any_contains,
            *filters.all_of,
            *filters.all_contains,
            *(name for name, _, _ in filters.product_subqueries),
        ]
        if not fields or not all(re.fullmatch(SOQL_NAME_PATTERN, name or "") for name in names):
            self.logger.error("Invalid Salesforce object or field name in -> %s!", names)
            return SalesforceRecordIterator(_failed_read())
        order_key = SOQL_NAME_PATTERN + r"( (ASC|DESC))?( NULLS (FIRST|LAST))?"
        if order_by and not re.fullmatch(order_key + "(, " + order_key + ")*", order_by):
            self.logger.error("Invalid ORDER BY clause -> '%s'!", order_by)
            return SalesforceRecordIterator(_failed_read())

        any_conditions = [("in", name, values) for name, values in filters.any_of.items()] + [
            ("like", name, text) for name, text in filters.any_contains.items()
        ]
        all_conditions = [("in", name, values) for name, values in filters.all_of.items()] + [
            ("like", name, text) for name, text in filters.all_contains.items()
        ]
        fixed = ["({})".format(condition) for condition in filters.where]
        fixed += [
            "Id {} (SELECT OpportunityId FROM OpportunityLineItem WHERE {} IN ({}))".format(
                "NOT IN" if exclude else "IN", name, ", ".join(_soql_string(value) for value in values)
            )
            for name, values, exclude in filters.product_subqueries
        ]

        # A split query also reads "Id" (to merge the chunks) and the ORDER BY fields (to sort the merged records);
        # they are removed again from the records if the caller didn't ask for them:
        order_fields = [part.split()[0] for part in order_by.split(", ")] if order_by else []
        added = list(
            dict.fromkeys(name for name in ["Id", *order_fields] if name.lower() not in map(str.lower, fields))
        )
        select = [*fields, *added]

        def condition_soql(condition: tuple) -> str:
            kind, name, value = condition
            return (
                "{} IN ({})".format(name, ", ".join(_soql_string(v) for v in value))
                if kind == "in"
                else "{} LIKE {}".format(name, _soql_like(value))
            )

        def soql_of(any_group: list[tuple], and_group: list[tuple], select_fields: list[str], ordered: bool) -> str:
            conditions = []
            if any_group:
                conditions.append("({})".format(" OR ".join(condition_soql(c) for c in any_group)))
            conditions += [condition_soql(c) for c in and_group] + fixed
            soql = "SELECT {} FROM {}".format(", ".join(select_fields), object_type)
            if conditions:
                soql += " WHERE " + " AND ".join(conditions)
            if order_by and ordered:
                soql += " ORDER BY " + order_by
            return soql

        def url_length(text: str) -> int:
            return len(urllib.parse.quote_plus(text))

        single = soql_of(any_conditions, all_conditions, list(fields), ordered=True)
        longest = max([len(c[2]) for c in [*any_conditions, *all_conditions] if c[0] == "in"], default=0)
        is_split = url_length(single) > SOQL_MAX_URL_LENGTH or longest > SOQL_CHUNK_SIZE

        # In a split query, the URL budget left after the query without the IN values is shared by the value lists of
        # one query: one alternative of the "any" group plus every "all" list.
        def without_values(conditions: list[tuple]) -> list[tuple]:
            return [(kind, name, [] if kind == "in" else value) for kind, name, value in conditions]

        base = soql_of(without_values(any_conditions), without_values(all_conditions), select, ordered=False)
        base_length = url_length(base)
        if is_split and base_length >= SOQL_MAX_URL_LENGTH:
            self.logger.error("Salesforce query on %s is too long even without splittable filters!", object_type)
            return SalesforceRecordIterator(_failed_read())
        value_lists = int(any(c[0] == "in" for c in any_conditions)) + sum(c[0] == "in" for c in all_conditions)
        budget = (SOQL_MAX_URL_LENGTH - base_length) // max(value_lists, 1)

        def chunked(condition: tuple) -> list[tuple]:
            kind, name, value = condition
            if kind == "like":
                return [condition]
            value_length = max((url_length(_soql_string(v) + ", ") for v in value), default=1)
            size = max(1, min(SOQL_CHUNK_SIZE, budget // value_length))
            return [(kind, name, value[i : i + size]) for i in range(0, len(value), size)]

        # (any alternative) AND (all lists) = a union over the chunks: each query takes one alternative of the "any"
        # group and one chunk of every "all" list.
        any_alternatives = [[piece] for c in any_conditions for piece in chunked(c)] or [[]]
        combinations = list(itertools.product(*(chunked(c) for c in all_conditions)))
        if is_split and len(any_alternatives) * len(combinations) > SOQL_MAX_QUERIES:
            self.logger.error(
                "Salesforce query on %s would need %d requests - narrow the filters!",
                object_type, len(any_alternatives) * len(combinations),
            )  # fmt: skip
            return SalesforceRecordIterator(_failed_read())

        def validated(records: Iterator[dict]) -> Iterator[T]:
            for record in records:
                try:
                    # The field map fills the typed org-specific fields (e.g. of products, also as related records):
                    yield model.model_validate(record, context={"field_map": self._field_map})
                except ValidationError as validation_error:
                    self.logger.error("Cannot interpret Salesforce %s; error -> %s", label, str(validation_error))
                    raise _SOQLReadError from validation_error

        def read_records() -> Iterator[T]:
            if not is_split:
                # LIMIT lets Salesforce stop early (e.g. sorting millions of quotes for the newest five):
                limited = single + (" LIMIT {}".format(max_records) if max_records is not None else "")
                records = self.iter_query(soql=limited, max_records=max_records)
                yield from validated(records)
                if records.failed:
                    raise _SOQLReadError
                return

            merged: dict[str, dict] = {}
            for any_group in any_alternatives:
                for combination in combinations:
                    chunk = self.iter_query(soql=soql_of(any_group, list(combination), select, ordered=False))
                    merged.update({record["Id"]: record for record in chunk})
                    if chunk.failed:
                        raise _SOQLReadError

            records = list(merged.values())
            if order_by:
                records = _sort_records(records, order_by)
            for record in records:
                for name in added:
                    _drop_path(record, name)
            yield from validated(iter(records[:max_records] if max_records is not None else records))

        self.logger.info("Get Salesforce %s (limit -> %s)...", label, str(max_records))

        return SalesforceRecordIterator(read_records())

    # end method definition

    def iter_accounts(
        self, query: SalesforceAccountQueryModel
    ) -> SalesforceRecordIterator[SalesforceAccountResponseModel]:
        """Iterate over Salesforce accounts - reading them page by page from Salesforce, ordered by name.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceAccountQueryModel):
                The search criteria (the identifiers are alternatives, countries and owner_names narrow), the fields to read
                and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceAccountResponseModel]:
                The iterator over the accounts.

        """

        return self._iter_records(query=query, model=SalesforceAccountResponseModel, label="accounts")

    # end method definition

    def get_accounts(self, query: SalesforceAccountQueryModel) -> list[SalesforceAccountResponseModel] | None:
        """Get Salesforce accounts as a list. A customer usually has many (one per legal entity, plus duplicates).

        All matching accounts are read (see iter_accounts()) and returned at once.

        Args:
            query (SalesforceAccountQueryModel):
                The search criteria (the identifiers are alternatives, countries and owner_names narrow), the fields to read
                and the limit.

        Returns:
            list[SalesforceAccountResponseModel] | None:
                The accounts, ordered by name (an empty list if none match); None if a criterion needs a field the
                field map lacks, or in case of an error.

        Example:
            >>> sf.get_accounts(SalesforceAccountQueryModel(name_contains="SNCF", limit=10))

        """

        records = self.iter_accounts(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce accounts.", len(results))

        return results

    # end method definition

    def iter_opportunities(
        self, query: SalesforceOpportunityQueryModel
    ) -> SalesforceRecordIterator[SalesforceOpportunityResponseModel]:
        """Iterate over Salesforce opportunities - reading them page by page, sorted on the server (sort_by).

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceOpportunityQueryModel):
                The search criteria (the account identifiers are alternatives), the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceOpportunityResponseModel]:
                The iterator over the opportunities.

        """

        return self._iter_records(query=query, model=SalesforceOpportunityResponseModel, label="opportunities")

    # end method definition

    def get_opportunities(
        self, query: SalesforceOpportunityQueryModel
    ) -> list[SalesforceOpportunityResponseModel] | None:
        """Get Salesforce opportunities as a list - by default newest close date first (sort_by / sort_direction).

        The account identifiers are alternatives (any match counts): a customer's opportunities often sit on
        duplicate accounts that carry neither the Salesforce ID nor the SAP number, so the account name catches
        them. All matching opportunities are read (see iter_opportunities()) and returned at once.

        Args:
            query (SalesforceOpportunityQueryModel):
                The search criteria, the fields to read (default: account, owner, stage, forecast category, close
                date, amount plus the mapped opportunity fields of the org) and the limit.

        Returns:
            list[SalesforceOpportunityResponseModel] | None:
                The opportunities (an empty list if none match); None if a criterion needs a field the field map
                lacks, or in case of an error.

        Example:
            >>> sf.get_opportunities(SalesforceOpportunityQueryModel(account_names=["SNCF RESEAU"], open_only=True))

        """

        records = self.iter_opportunities(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce opportunities.", len(results))

        return results

    # end method definition

    def iter_opportunity_lines(
        self, query: SalesforceOpportunityLineQueryModel
    ) -> SalesforceRecordIterator[SalesforceOpportunityLineResponseModel]:
        """Iterate over the product lines of opportunities - reading them page by page from Salesforce.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceOpportunityLineQueryModel):
                The search criteria (all given criteria must match), the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceOpportunityLineResponseModel]:
                The iterator over the opportunity lines.

        """

        return self._iter_records(query=query, model=SalesforceOpportunityLineResponseModel, label="opportunity lines")

    # end method definition

    def get_opportunity_lines(
        self, query: SalesforceOpportunityLineQueryModel
    ) -> list[SalesforceOpportunityLineResponseModel] | None:
        """Get the product lines of opportunities as a list - the right level for product questions.

        All matching lines are read (see iter_opportunity_lines()) and returned at once.

        Args:
            query (SalesforceOpportunityLineQueryModel):
                The search criteria (all given criteria must match), the fields to read and the limit. The default
                fields are product, quantity and total price plus the mapped line fields of the org (product
                suite and master product, NCV, ACV, currency). Add "Opportunity.<field>" to read the opportunity
                with each line; pass fields without the amount fields if no amount may be read.

        Returns:
            list[SalesforceOpportunityLineResponseModel] | None:
                The lines (an empty list if none match); None if a criterion needs a field the field map lacks, or
                in case of an error.

        """

        records = self.iter_opportunity_lines(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce opportunity lines.", len(results))

        return results

    # end method definition

    def iter_products(
        self, query: SalesforceProductQueryModel
    ) -> SalesforceRecordIterator[SalesforceProductResponseModel]:
        """Iterate over Salesforce products (SKUs) - reading them page by page from Salesforce, ordered by code.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards). The default fields
        include all org-specific product fields of the field map, typed on the response model (see
        SalesforceProductResponseModel.MAPPED_FIELDS). The query's `with_pricebook_entries` is applied by
        get_products() only.

        Args:
            query (SalesforceProductQueryModel):
                The search criteria (all given criteria must match), the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceProductResponseModel]:
                The iterator over the products.

        """

        return self._iter_records(query=query, model=SalesforceProductResponseModel, label="products")

    # end method definition

    def get_products(self, query: SalesforceProductQueryModel) -> list[SalesforceProductResponseModel] | None:
        """Get Salesforce products (SKUs) as a list, ordered by product code.

        All matching products are read (see iter_products()) and returned at once. With the query's
        `with_pricebook_entries`, the active price book entries of the products (list price per price book and
        currency) are read as well, with one more search (see get_pricebook_entries()), into `pricebook_entries`.

        Args:
            query (SalesforceProductQueryModel):
                The search criteria (all given criteria must match; only active products by default), the fields
                to read, the limit and whether to read the price book entries.

        Returns:
            list[SalesforceProductResponseModel] | None:
                The products (an empty list if none match); None if a criterion needs a field the field map lacks,
                or in case of an error (also of the price book entries).

        """

        records = self.iter_products(query=query)
        results = list(records)
        if records.failed:
            return None

        if query.with_pricebook_entries and results and not self._add_pricebook_entries(results):
            return None

        self.logger.info("Got %d Salesforce products.", len(results))

        return results

    # end method definition

    def _add_pricebook_entries(self, products: list[SalesforceProductResponseModel]) -> bool:
        """Read the active price book entries of products into their `pricebook_entries` (one search for all).

        Args:
            products (list[SalesforceProductResponseModel]):
                The products; they need their "Id" (products read without it get no entries).

        Returns:
            bool:
                True if the entries were read (products without any get an empty list), False in case of an error.

        """

        product_ids = list(dict.fromkeys(product.id for product in products if product.id))
        if not product_ids:
            self.logger.warning("Cannot read price book entries - the products were read without their 'Id'.")
            return True

        entries = self.get_pricebook_entries(query=SalesforcePricebookEntryQueryModel(product_ids=product_ids))
        if entries is None:
            return False

        by_product: dict[str, list[SalesforcePricebookEntryResponseModel]] = {}
        for entry in entries:
            by_product.setdefault(entry.product2_id or "", []).append(entry)
        for product in products:
            if product.id:
                product.pricebook_entries = by_product.get(product.id, [])

        return True

    # end method definition

    def iter_pricebook_entries(
        self, query: SalesforcePricebookEntryQueryModel
    ) -> SalesforceRecordIterator[SalesforcePricebookEntryResponseModel]:
        """Iterate over price book entries (the prices of products per price book and currency), page by page.

        Ordered by product code and price book name. Errors are logged and end the iteration (check the 'failed'
        attribute of the returned iterator afterwards).

        Args:
            query (SalesforcePricebookEntryQueryModel):
                The search criteria (all given criteria must match; only active entries by default), the fields to
                read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforcePricebookEntryResponseModel]:
                The iterator over the price book entries.

        """

        return self._iter_records(query=query, model=SalesforcePricebookEntryResponseModel, label="price book entries")

    # end method definition

    def get_pricebook_entries(
        self, query: SalesforcePricebookEntryQueryModel
    ) -> list[SalesforcePricebookEntryResponseModel] | None:
        """Get price book entries (the prices of products per price book and currency) as a list.

        All matching entries are read (see iter_pricebook_entries()) and returned at once.

        Args:
            query (SalesforcePricebookEntryQueryModel):
                The search criteria (all given criteria must match; only active entries by default), the fields to
                read and the limit.

        Returns:
            list[SalesforcePricebookEntryResponseModel] | None:
                The entries (an empty list if none match); None if a criterion needs a field the field map lacks,
                or in case of an error.

        Example:
            >>> sf.get_pricebook_entries(SalesforcePricebookEntryQueryModel(product_codes=["1000099538"]))
            [{"Id": "01u...", "Pricebook2": {"Name": "Standard Price Book"}, "UnitPrice": 5000.0, ...}]

        """

        records = self.iter_pricebook_entries(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce price book entries.", len(results))

        return results

    # end method definition

    def get_currency_rates(self, active_only: bool = True) -> dict[str, float] | None:
        """Get the conversion rates of the org's currencies (CurrencyType of a multi-currency org).

        A rate is the number of units of the currency per unit of the corporate currency, so an amount in a
        record's CurrencyIsoCode divided by its rate is the amount in the corporate currency (the corporate
        currency itself has the rate 1.0). These are the org's current rates, not dated exchange rates.

        Args:
            active_only (bool, optional):
                Only the currencies that are active in the org. Defaults to True.

        Returns:
            dict[str, float] | None:
                ISO currency code to conversion rate; None in case of an error (for example an org without
                multi-currency, which has no CurrencyType object).

        Example:
            >>> sf.get_currency_rates()
            {"USD": 1.0, "EUR": 0.86, "GBP": 0.75, ...}

        """

        soql = "SELECT IsoCode, ConversionRate FROM CurrencyType"
        if active_only:
            soql += " WHERE IsActive = true"
        records = self.iter_query(soql=soql)
        rates = {
            record["IsoCode"]: float(record["ConversionRate"])
            for record in records
            if record.get("IsoCode") and record.get("ConversionRate")
        }
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce currency rates.", len(rates))

        return rates

    # end method definition

    def iter_contacts(
        self, query: SalesforceContactQueryModel
    ) -> SalesforceRecordIterator[SalesforceContactResponseModel]:
        """Iterate over Salesforce contacts of accounts - reading them page by page from Salesforce, ordered by name.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceContactQueryModel):
                The search criteria (the accounts are alternatives, name_contains narrows the result), the fields
                to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceContactResponseModel]:
                The iterator over the contacts.

        """

        return self._iter_records(query=query, model=SalesforceContactResponseModel, label="contacts")

    # end method definition

    def get_contacts(self, query: SalesforceContactQueryModel) -> list[SalesforceContactResponseModel] | None:
        """Get Salesforce contacts of accounts as a list, ordered by name.

        All matching contacts are read (see iter_contacts()) and returned at once.

        Args:
            query (SalesforceContactQueryModel):
                The search criteria (the accounts are alternatives, name_contains narrows the result), the fields
                to read and the limit.

        Returns:
            list[SalesforceContactResponseModel] | None:
                The contacts (an empty list if none match), or None in case of an error.
                Contacts are personal data: keep only what is needed.

        """

        records = self.iter_contacts(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce contacts.", len(results))

        return results

    # end method definition

    def iter_cases(self, query: SalesforceCaseQueryModel) -> SalesforceRecordIterator[SalesforceCaseResponseModel]:
        """Iterate over Salesforce cases - reading them page by page from Salesforce, newest first.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceCaseQueryModel):
                The search criteria (alternatives: a case matches if ANY of them matches), the fields to read
                and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceCaseResponseModel]:
                The iterator over the cases.

        """

        return self._iter_records(query=query, model=SalesforceCaseResponseModel, label="cases")

    # end method definition

    def get_cases(self, query: SalesforceCaseQueryModel) -> list[SalesforceCaseResponseModel] | None:
        """Get Salesforce cases (standard Case object) as a list, newest first.

        All matching cases are read (see iter_cases()) and returned at once.

        Args:
            query (SalesforceCaseQueryModel):
                The search criteria (alternatives: a case matches if ANY of them matches), the fields to read
                and the limit.

        Returns:
            list[SalesforceCaseResponseModel] | None:
                The cases (an empty list if none match), or None in case of an error.

        """

        records = self.iter_cases(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce cases.", len(results))

        return results

    # end method definition

    def iter_contracts(
        self, query: SalesforceContractQueryModel
    ) -> SalesforceRecordIterator[SalesforceContractResponseModel]:
        """Iterate over Salesforce contracts - reading them page by page from Salesforce, newest start date first.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceContractQueryModel):
                The search criteria (the identifiers are alternatives, the other criteria narrow the result),
                the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceContractResponseModel]:
                The iterator over the contracts.

        """

        return self._iter_records(query=query, model=SalesforceContractResponseModel, label="contracts")

    # end method definition

    def get_contracts(self, query: SalesforceContractQueryModel) -> list[SalesforceContractResponseModel] | None:
        """Get Salesforce contracts (standard Contract object) as a list, newest start date first.

        All matching contracts are read (see iter_contracts()) and returned at once.

        Args:
            query (SalesforceContractQueryModel):
                The search criteria (the identifiers are alternatives, the other criteria narrow the result),
                the fields to read and the limit.

        Returns:
            list[SalesforceContractResponseModel] | None:
                The contracts (an empty list if none match), or None in case of an error.

        """

        records = self.iter_contracts(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce contracts.", len(results))

        return results

    # end method definition

    def iter_assets(self, query: SalesforceAssetQueryModel) -> SalesforceRecordIterator[SalesforceAssetResponseModel]:
        """Iterate over Salesforce assets - reading them page by page from Salesforce, ordered by name.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceAssetQueryModel):
                The search criteria (the identifiers are alternatives, name_contains, product codes and
                statuses narrow the result), the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceAssetResponseModel]:
                The iterator over the assets.

        """

        return self._iter_records(query=query, model=SalesforceAssetResponseModel, label="assets")

    # end method definition

    def get_assets(self, query: SalesforceAssetQueryModel) -> list[SalesforceAssetResponseModel] | None:
        """Get Salesforce assets (the products customers own) as a list, ordered by name.

        All matching assets are read (see iter_assets()) and returned at once.

        Args:
            query (SalesforceAssetQueryModel):
                The search criteria (the identifiers are alternatives, name_contains, product codes and
                statuses narrow the result), the fields to read and the limit.

        Returns:
            list[SalesforceAssetResponseModel] | None:
                The assets (an empty list if none match), or None in case of an error.

        """

        records = self.iter_assets(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce assets.", len(results))

        return results

    # end method definition

    def iter_quotes(self, query: SalesforceQuoteQueryModel) -> SalesforceRecordIterator[SalesforceQuoteResponseModel]:
        """Iterate over Salesforce quotes - reading them page by page, sorted on the server (sort_by).

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceQuoteQueryModel):
                The search criteria (the identifiers are alternatives, the other criteria narrow the result),
                the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceQuoteResponseModel]:
                The iterator over the quotes.

        """

        return self._iter_records(query=query, model=SalesforceQuoteResponseModel, label="quotes")

    # end method definition

    def get_quotes(self, query: SalesforceQuoteQueryModel) -> list[SalesforceQuoteResponseModel] | None:
        """Get Salesforce quotes (standard Quote object) as a list - by default newest first (sort_by / sort_direction).

        All matching quotes are read (see iter_quotes()) and returned at once.

        Args:
            query (SalesforceQuoteQueryModel):
                The search criteria (the identifiers are alternatives, the other criteria narrow the result),
                the fields to read and the limit.

        Returns:
            list[SalesforceQuoteResponseModel] | None:
                The quotes (an empty list if none match), or None in case of an error.

        """

        records = self.iter_quotes(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce quotes.", len(results))

        return results

    # end method definition

    def iter_quote_lines(
        self, query: SalesforceQuoteLineQueryModel
    ) -> SalesforceRecordIterator[SalesforceQuoteLineResponseModel]:
        """Iterate over the product lines of quotes - reading them page by page from Salesforce.

        Use this for large result sets: only one page is held in memory at a time. Errors are logged and end
        the iteration (check the 'failed' attribute of the returned iterator afterwards).

        Args:
            query (SalesforceQuoteLineQueryModel):
                The search criteria (all given criteria must match), the fields to read and the limit.

        Returns:
            SalesforceRecordIterator[SalesforceQuoteLineResponseModel]:
                The iterator over the quote lines.

        """

        return self._iter_records(query=query, model=SalesforceQuoteLineResponseModel, label="quote lines")

    # end method definition

    def get_quote_lines(self, query: SalesforceQuoteLineQueryModel) -> list[SalesforceQuoteLineResponseModel] | None:
        """Get the product lines of quotes as a list.

        All matching lines are read (see iter_quote_lines()) and returned at once.

        Args:
            query (SalesforceQuoteLineQueryModel):
                The search criteria (all given criteria must match), the fields to read and the limit. The default
                fields are the quote, product, quantity, prices and discount.

        Returns:
            list[SalesforceQuoteLineResponseModel] | None:
                The lines (an empty list if none match); None if a criterion needs a field the field map lacks, or
                in case of an error.

        """

        records = self.iter_quote_lines(query=query)
        results = list(records)
        if records.failed:
            return None

        self.logger.info("Got %d Salesforce quote lines.", len(results))

        return results

    # end method definition

    def get_object_by_id(
        self, object_type: str, record_id: str, fields: list[str] | None = None
    ) -> SalesforceRecordResponseModel | None:
        """Get one record of any object type by its ID through the sObject REST resource (no query).

        Args:
            object_type (str):
                The API name of the object, e.g. "Account", "Opportunity" or "My_Object__c".
            record_id (str):
                The 15 or 18 character Salesforce ID.
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceRecordResponseModel | None:
                The record (all fields except the ID are extra fields, see get_field()), or None in case of an
                error or an invalid name or ID.

        Example:
            {"Id": "006xx000004TmiQAAS", "Name": "Acme - Content Aviator", "StageName": "5. Propose Solution", ...}

        """

        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", object_type or "") or not re.fullmatch(
            SALESFORCE_ID_PATTERN, record_id or ""
        ):
            self.logger.error("Invalid Salesforce object type -> '%s' or ID -> '%s'!", object_type, record_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["objectUrl"] + object_type + "/" + record_id

        self.logger.debug("Get Salesforce %s -> %s; calling -> %s", object_type, record_id, request_url)

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce {} with ID -> {}".format(object_type, record_id),
        )
        if response is None:
            return None

        try:
            return SalesforceRecordResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret Salesforce %s -> %s; error -> %s", object_type, record_id, str(validation_error)
            )
            return None

    # end method definition

    def get_account(self, account_id: str, fields: list[str] | None = None) -> SalesforceAccountResponseModel | None:
        """Get a Salesforce account based on its ID (sObject REST resource). `get_accounts()` searches.

        Args:
            account_id (str):
                The 15 or 18 character ID of the account ("001...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceAccountResponseModel | None:
                The account, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, account_id or ""):
            self.logger.error("Invalid Salesforce account ID -> '%s'!", account_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["accountUrl"] + account_id

        self.logger.debug(
            "Get Salesforce account with ID -> %s; calling -> %s",
            account_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce account with ID -> {}".format(
                account_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceAccountResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce account -> %s; error -> %s", account_id, validation_error)
            return None

    # end method definition

    def get_opportunity(
        self, opportunity_id: str, fields: list[str] | None = None
    ) -> SalesforceOpportunityResponseModel | None:
        """Get a Salesforce opportunity based on its ID (sObject REST resource). `get_opportunities()` searches.

        Args:
            opportunity_id (str):
                The 15 or 18 character ID of the opportunity ("006...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceOpportunityResponseModel | None:
                The opportunity, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, opportunity_id or ""):
            self.logger.error("Invalid Salesforce opportunity ID -> '%s'!", opportunity_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["opportunityUrl"] + opportunity_id

        self.logger.debug(
            "Get Salesforce opportunity with ID -> %s; calling -> %s",
            opportunity_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce opportunity with ID -> {}".format(
                opportunity_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceOpportunityResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret Salesforce opportunity -> %s; error -> %s", opportunity_id, validation_error
            )
            return None

    # end method definition

    def get_product(
        self, product_id: str, fields: list[str] | None = None, with_pricebook_entries: bool = True
    ) -> SalesforceProductResponseModel | None:
        """Get a Salesforce product (Product2) based on its ID (sObject REST resource). `get_products()` searches.

        Without `fields` the product comes complete: all its fields, the org-specific ones typed on the model
        (see SalesforceProductResponseModel.MAPPED_FIELDS), the related records of mapped relationship paths
        (e.g. the name of the product manager - the sObject resource returns only their IDs, so they are read
        with one search) and the active price book entries.

        Args:
            product_id (str):
                The 15 or 18 character ID of the product ("01t...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see, plus the mapped related ones).
            with_pricebook_entries (bool, optional):
                Also read the active price book entries (list price per price book and currency) into
                `pricebook_entries`. Defaults to True.

        Returns:
            SalesforceProductResponseModel | None:
                The product, or None if a request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, product_id or ""):
            self.logger.error("Invalid Salesforce product ID -> '%s'!", product_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["productUrl"] + product_id

        self.logger.debug(
            "Get Salesforce product with ID -> %s; calling -> %s",
            product_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce product with ID -> {}".format(
                product_id,
            ),
        )
        if response is None:
            return None
        record = _strip_attributes(response)

        # Mapped relationship paths (e.g. "Product_Manager__r.Name"): the sObject resource has only the lookup ID.
        paths = [
            self._field_map[key]
            for key in SalesforceProductResponseModel.MAPPED_FIELDS
            if "." in self._field_map.get(key, "")
        ]
        if paths and not fields:
            related = self.get_products(
                query=SalesforceProductQueryModel(product_ids=[product_id], active_only=False, fields=["Id", *paths])
            )
            if related is None:
                return None
            for path in paths:
                relationship = path.split(".")[0]
                if related:
                    record[relationship] = related[0].get_field(relationship)

        try:
            product = SalesforceProductResponseModel.model_validate(record, context={"field_map": self._field_map})
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce product -> %s; error -> %s", product_id, validation_error)
            return None

        if with_pricebook_entries and not self._add_pricebook_entries([product]):
            return None

        return product

    # end method definition

    def get_case(self, case_id: str, fields: list[str] | None = None) -> SalesforceCaseResponseModel | None:
        """Get a Salesforce case based on its ID (sObject REST resource). `get_cases()` searches.

        Args:
            case_id (str):
                The 15 or 18 character ID of the case ("500...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceCaseResponseModel | None:
                The case, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, case_id or ""):
            self.logger.error("Invalid Salesforce case ID -> '%s'!", case_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["caseUrl"] + case_id

        self.logger.debug(
            "Get Salesforce case with ID -> %s; calling -> %s",
            case_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce case with ID -> {}".format(
                case_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceCaseResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce case -> %s; error -> %s", case_id, validation_error)
            return None

    # end method definition

    def get_contact(self, contact_id: str, fields: list[str] | None = None) -> SalesforceContactResponseModel | None:
        """Get a Salesforce contact (personal data: keep only what is needed) based on its ID. `get_contacts()` searches.

        Args:
            contact_id (str):
                The 15 or 18 character ID of the contact ("003...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceContactResponseModel | None:
                The contact, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, contact_id or ""):
            self.logger.error("Invalid Salesforce contact ID -> '%s'!", contact_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["contactUrl"] + contact_id

        self.logger.debug(
            "Get Salesforce contact with ID -> %s; calling -> %s",
            contact_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce contact with ID -> {}".format(
                contact_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceContactResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce contact -> %s; error -> %s", contact_id, validation_error)
            return None

    # end method definition

    def get_contract(self, contract_id: str, fields: list[str] | None = None) -> SalesforceContractResponseModel | None:
        """Get a Salesforce contract based on its ID (sObject REST resource). `get_contracts()` searches.

        Args:
            contract_id (str):
                The 15 or 18 character ID of the contract ("800...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceContractResponseModel | None:
                The contract, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, contract_id or ""):
            self.logger.error("Invalid Salesforce contract ID -> '%s'!", contract_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["contractUrl"] + contract_id

        self.logger.debug(
            "Get Salesforce contract with ID -> %s; calling -> %s",
            contract_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce contract with ID -> {}".format(
                contract_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceContractResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce contract -> %s; error -> %s", contract_id, validation_error)
            return None

    # end method definition

    def get_asset(self, asset_id: str, fields: list[str] | None = None) -> SalesforceAssetResponseModel | None:
        """Get a Salesforce asset based on its ID (sObject REST resource). `get_assets()` searches.

        Args:
            asset_id (str):
                The 15 or 18 character ID of the asset ("02i...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceAssetResponseModel | None:
                The asset, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, asset_id or ""):
            self.logger.error("Invalid Salesforce asset ID -> '%s'!", asset_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["assetUrl"] + asset_id

        self.logger.debug(
            "Get Salesforce asset with ID -> %s; calling -> %s",
            asset_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce asset with ID -> {}".format(
                asset_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceAssetResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce asset -> %s; error -> %s", asset_id, validation_error)
            return None

    # end method definition

    def get_quote(self, quote_id: str, fields: list[str] | None = None) -> SalesforceQuoteResponseModel | None:
        """Get a Salesforce quote based on its ID (sObject REST resource). `get_quotes()` searches.

        Args:
            quote_id (str):
                The 15 or 18 character ID of the quote ("0Q0...").
            fields (list[str] | None, optional):
                The fields to read. Defaults to None (all fields the user can see).

        Returns:
            SalesforceQuoteResponseModel | None:
                The quote, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, quote_id or ""):
            self.logger.error("Invalid Salesforce quote ID -> '%s'!", quote_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["quoteUrl"] + quote_id

        self.logger.debug(
            "Get Salesforce quote with ID -> %s; calling -> %s",
            quote_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"fields": ",".join(fields)} if fields else None,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce quote with ID -> {}".format(
                quote_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceQuoteResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce quote -> %s; error -> %s", quote_id, validation_error)
            return None

    # end method definition

    def describe_report(self, report_id: str) -> dict | None:
        """Get the metadata of a report: columns, filters, date filter, aggregates (no data).

        The "reportMetadata" part can be changed (e.g. its "standardDateFilter") and passed to run_report().

        Args:
            report_id (str):
                The ID of the report (15 or 18 characters, starting with "00O").

        Returns:
            dict | None:
                The describe result ("reportMetadata", "reportExtendedMetadata", "reportTypeMetadata"),
                or None in case of an error.

        Example:
            {
                'reportMetadata': {
                    'id': '00Oxx000000aBcDEAU',
                    'name': 'Won Opportunities by Product',
                    'reportFormat': 'TABULAR',
                    'reportType': {'type': 'OpportunityProduct', 'label': 'Opportunities with Products'},
                    'currency': 'USD',
                    'detailColumns': ['ACCOUNT_NAME', 'STAGE_NAME', 'OpportunityLineItem.Contract_Value__c.CONVERT', ...],
                    'aggregates': ['s!OpportunityLineItem.Contract_Value__c.CONVERT', 'RowCount'],
                    'reportFilters': [
                        {'column': 'WON', 'filterType': 'fieldValue', 'operator': 'equals', 'value': 'True'},
                        ...
                    ],
                    'standardDateFilter': {
                        'column': 'CLOSE_DATE', 'durationValue': 'CUSTOM', 'startDate': '2022-07-01', 'endDate': None
                    },
                    ...
                },
                'reportExtendedMetadata': {
                    'detailColumnInfo': {
                        'ACCOUNT_NAME': {'label': 'Account Name', 'dataType': 'string'},
                        'OpportunityLineItem.Contract_Value__c.CONVERT': {'label': 'Contract Value (converted)', 'dataType': 'currency'},
                        ...
                    },
                    ...
                },
                'reportTypeMetadata': {...}
            }

        """

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()

        request_url = self.config()["reportsUrl"] + report_id + "/describe"

        self.logger.debug("Describe Salesforce report with ID -> %s; calling -> %s", report_id, request_url)

        return self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to describe Salesforce report with ID -> {}".format(report_id),
        )

    # end method definition

    def run_report(
        self,
        report_id: str,
        report_metadata: dict | None = None,
        include_details: bool = True,
        asynchronous: bool = True,
        poll_interval: float = 5.0,
        timeout: float = 900.0,
        first_poll: float = 0.5,
    ) -> dict | None:
        """Run a report and return its result. Read-only: running a report changes no data.

        Asynchronous (default): starts a report instance (POST .../instances) and polls it until it is done -
        the right choice for slow reports. Synchronous: one request (GET for the saved report, POST when
        `report_metadata` is given), limited by Salesforce's request timeout.

        The Reports API returns at most 2,000 detail rows per run. Check `report_totals(result)["all_data"]`
        and split the run (e.g. by date range in `report_metadata["standardDateFilter"]`) when it is False.

        Args:
            report_id (str):
                The ID of the report.
            report_metadata (dict | None, optional):
                A changed "reportMetadata" (typically from describe_report()), e.g. with another date filter.
                Defaults to None (the report as saved).
            include_details (bool, optional):
                Return the detail rows, not only the aggregates. Defaults to True.
            asynchronous (bool, optional):
                Run as a report instance and poll for it. Defaults to True.
            poll_interval (float, optional):
                The longest wait in seconds between status checks of an asynchronous run. Defaults to 5.
            timeout (float, optional):
                Give up waiting for an asynchronous run after this many seconds. Defaults to 900.
            first_poll (float, optional):
                Seconds before the first status check; the wait then doubles up to `poll_interval`. Most report
                runs finish within one or two seconds. Defaults to 0.5.

        Returns:
            dict | None:
                The report result, or None in case of an error. Use report_rows() and report_totals() to read it.

        Example:
            {
                'attributes': {'id': '0LGPa00000ZzLDjOAN', 'status': 'Success', 'completionDate': '2026-11-27T05:00:12Z', ...},
                'allData': True,
                'hasDetailRows': True,
                'reportMetadata': {'detailColumns': [...], 'aggregates': [...], 'standardDateFilter': {...}, ...},
                'reportExtendedMetadata': {'detailColumnInfo': {...}, 'aggregateColumnInfo': {...}},
                'factMap': {
                    'T!T': {
                        'aggregates': [{'label': 'USD 1,234,567.00', 'value': 1234567.0}, {'label': '723', 'value': 723}],
                        'rows': [
                            {
                                'dataCells': [
                                    {'label': 'Acme Corporation', 'value': '001xx000003DGb1AAG'},
                                    {'label': 'Won and Closed', 'value': 'Won and Closed'},
                                    {'label': 'USD 12,000.00', 'value': {'amount': 12000.0, 'currency': 'USD'}},
                                    ...
                                ]
                            },
                            ...
                        ]
                    }
                }
            }

        """

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()

        request_url = self.config()["reportsUrl"] + report_id
        params = {"includeDetails": "true" if include_details else "false"}
        body = {"reportMetadata": report_metadata} if report_metadata else {}

        if not asynchronous:
            method = "POST" if report_metadata else "GET"
            self.logger.debug("Run Salesforce report with ID -> %s; calling -> %s", report_id, request_url)
            return self.do_request(
                method=method,
                url=request_url,
                headers=request_header,
                params=params,
                json_data=body if report_metadata else None,
                timeout=REQUEST_TIMEOUT,
                failure_message="Failed to run Salesforce report with ID -> {}".format(report_id),
            )

        self.logger.debug(
            "Start asynchronous run of Salesforce report with ID -> %s; calling -> %s",
            report_id,
            request_url + "/instances",
        )
        instance = self.do_request(
            method="POST",
            url=request_url + "/instances",
            headers=request_header,
            params=params,
            json_data=body,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to start Salesforce report with ID -> {}".format(report_id),
        )
        instance_id = (instance or {}).get("id")
        if not instance_id:
            return None

        instance_url = "{}/instances/{}".format(request_url, instance_id)
        deadline = time.time() + timeout
        wait = min(first_poll, poll_interval)
        while time.time() < deadline:
            time.sleep(wait)
            wait = min(wait * 2, poll_interval)
            result = self.do_request(
                method="GET",
                url=instance_url,
                headers=self.request_header(),  # the token may have been renewed meanwhile
                timeout=REQUEST_TIMEOUT,
                failure_message="Failed to read run -> {} of Salesforce report with ID -> {}".format(
                    instance_id,
                    report_id,
                ),
            )
            status = ((result or {}).get("attributes") or {}).get("status")
            self.logger.debug(
                "Run -> %s of Salesforce report with ID -> %s has status -> %s", instance_id, report_id, status
            )
            if status == "Success":
                return result
            if status == "Error" or result is None:
                self.logger.error(
                    "Run -> %s of Salesforce report with ID -> %s failed (status -> %s)!",
                    instance_id,
                    report_id,
                    status,
                )
                return None

        self.logger.error(
            "Run -> %s of Salesforce report with ID -> %s did not finish within %s seconds!",
            instance_id,
            report_id,
            timeout,
        )

        return None

    # end method definition

    @staticmethod
    def report_rows(result: dict, by_column: bool = False) -> list[dict]:
        """Get the detail rows of a report result as dictionaries keyed by column label (or column name).

        Cell values by the column's data type:

        * currency: two keys, as Salesforce's own export has them - "<label>" = the amount,
          "<label> Currency" = the ISO currency code (None for an empty cell)
        * int, double, percent, boolean: the value
        * date, datetime, time: the ISO value (the label would depend on the user's locale)
        * everything else (string, picklist, reference, ...): the display label - e.g. the account name,
          not the account ID
        * empty cells: None

        With `by_column=True` the keys are the column names of the report type (e.g. "OPPORTUNITY_ID",
        "OpportunityLineItem.MCV__c.CONVERT") - unique, where labels can repeat - and "id" cells give the record
        ID: their label would be the record's name (e.g. the opportunity or account name).

        Works for tabular and summary reports (rows of all groupings, in report order).

        Args:
            result (dict):
                The result of run_report().
            by_column (bool, optional):
                Key the rows by column name and give record IDs for "id" columns. Defaults to False (labels).

        Returns:
            list[dict]:
                One dictionary per detail row.

        Example:
            [
                {
                    'Account Name': 'Acme Corporation',
                    'Stage': 'Won and Closed',
                    'Contract Value (converted)': 12000.0,
                    'Contract Value (converted) Currency': 'USD',
                    'Contract Term (months)': 36,
                    'Close Date': '2026-06-30'
                },
                ...
            ]

        """

        metadata = result.get("reportMetadata", {})
        info = result.get("reportExtendedMetadata", {}).get("detailColumnInfo", {})
        columns = [
            (
                column if by_column else info.get(column, {}).get("label", column),
                info.get(column, {}).get("dataType", ""),
            )
            for column in metadata.get("detailColumns", [])
        ]
        value_types = REPORT_VALUE_TYPES | {"id"} if by_column else REPORT_VALUE_TYPES

        rows = []
        for fact in result.get("factMap", {}).values():
            for row in fact.get("rows", []):
                out = {}
                for (label, data_type), cell in zip(columns, row.get("dataCells", []), strict=False):
                    value = cell.get("value")
                    if data_type == "currency":
                        out[label] = value.get("amount") if isinstance(value, dict) else value
                        out["{} Currency".format(label)] = value.get("currency") if isinstance(value, dict) else None
                    elif value is None or data_type in value_types:
                        out[label] = value
                    else:
                        out[label] = cell.get("label")
                rows.append(out)

        return rows

    # end method definition

    @staticmethod
    def report_totals(result: dict) -> dict:
        """Get the grand totals of a report result.

        The aggregates are computed by Salesforce over all rows of the run - also when the detail rows were
        cut at 2,000 - so they serve as a control total for the rows read with report_rows().

        Args:
            result (dict):
                The result of run_report().

        Returns:
            dict:
                "all_data" (False = detail rows were cut), "row_count" (from the RowCount aggregate, None
                if the report has none) and "aggregates" (aggregate name -> grand-total value).

        Example:
            {
                'all_data': True,
                'row_count': 723,
                'aggregates': {
                    's!Opportunity.Services_Value__c.CONVERT': 2345678.0,
                    's!OpportunityLineItem.Contract_Value__c.CONVERT': 98765432.1,
                    'RowCount': 723
                }
            }

        """

        names = result.get("reportMetadata", {}).get("aggregates", [])
        values = result.get("factMap", {}).get("T!T", {}).get("aggregates", [])
        aggregates = {name: cell.get("value") for name, cell in zip(names, values, strict=False)}
        row_count = aggregates.get("RowCount")

        return {
            "all_data": bool(result.get("allData", False)),
            "row_count": int(row_count) if row_count is not None else None,
            "aggregates": aggregates,
        }

    # end method definition

    @staticmethod
    def report_groups(result: dict) -> list[dict]:
        """Get the innermost groups of a summary report result with their aggregates.

        Works without detail rows (`run_report(..., include_details=False)`), so the 2,000-row limit does not
        apply. Use report_totals() for the grand total.

        Args:
            result (dict):
                The result of run_report() for a report with "groupingsDown".

        Returns:
            list[dict]:
                One dictionary per innermost group, in report order: "labels" and "values" of its groupings
                (outermost first; a value is e.g. the ISO date or the picklist value, a label its display text),
                "columns" (the grouping columns) and "aggregates" (aggregate name -> value). A report without
                groupings gives an empty list.

        Example:
            [
                {
                    'columns': ['FISCAL_QUARTER', 'FORECAST_CATEGORY'],
                    'labels': ['Q2-2027', 'Commit'],
                    'values': ['Q2-2027', 'Commit'],
                    'aggregates': {'s!OpportunityLineItem.MCV__c.CONVERT': 1250000.0, 'RowCount': 42}
                },
                ...
            ]

        """

        metadata = result.get("reportMetadata", {})
        names = metadata.get("aggregates", [])
        columns = [g.get("name") for g in metadata.get("groupingsDown", [])]
        fact = result.get("factMap", {})
        out = []

        def walk(groups: list, labels: list, values: list) -> None:
            for group in groups:
                lab, val = [*labels, group.get("label")], [*values, group.get("value")]
                if group.get("groupings"):
                    walk(group["groupings"], lab, val)
                    continue
                cells = fact.get("{}!T".format(group.get("key")), {}).get("aggregates", [])
                out.append(
                    {
                        "columns": columns[: len(lab)],
                        "labels": lab,
                        "values": val,
                        "aggregates": {n: c.get("value") for n, c in zip(names, cells, strict=False)},
                    },
                )

        walk((result.get("groupingsDown") or {}).get("groupings", []), [], [])

        return out

    # end method definition

    def run_report_groups(
        self,
        report_id: str,
        groupings: list[str],
        report_metadata: dict | None = None,
        check_sums: list[str] | None = None,
        **kwargs: object,
    ) -> dict | None:
        """Run a saved report grouped by the given columns and return its innermost groups with the grand totals.

        Aggregates only (no detail rows), so the 2,000-row limit does not apply. The groups' aggregates are
        checked against Salesforce's grand totals: a report that does not add up is an error, not a result.

        Args:
            report_id (str):
                The ID of the report.
            groupings (list[str]):
                The grouping columns, outermost first, e.g. ["FISCAL_QUARTER", "FORECAST_CATEGORY"]. A summary
                report allows three levels.
            report_metadata (dict | None, optional):
                The report's "reportMetadata" to change (from `describe_report()`). Defaults to None: it is
                read with `describe_report()`.
            check_sums (list[str] | None, optional):
                The aggregates whose groups must add up to the grand total. Defaults to None: "RowCount" and
                every other aggregate of the report.
            **kwargs (object):
                More changes of the run, passed on to `modify_report_metadata()` (e.g. `start_date`, `end_date`,
                `aggregates`).

        Returns:
            dict | None:
                "groups" (see `report_groups()`) and "totals" (see `report_totals()`); None in case of an error
                or if the groups do not add up to the totals (logged).

        """

        if report_metadata is None:
            described = self.describe_report(report_id)
            if not described:
                return None
            report_metadata = described["reportMetadata"]

        changed = self.modify_report_metadata(report_metadata, groupings=groupings, **kwargs)
        result = self.run_report(report_id, changed, include_details=False)
        if result is None:
            return None

        groups = self.report_groups(result)
        totals = self.report_totals(result)

        for name in check_sums if check_sums is not None else list(totals["aggregates"]):
            want = totals["aggregates"].get(name) or 0.0
            got = sum(group["aggregates"].get(name) or 0.0 for group in groups)
            if abs(got - want) > max(0.01, abs(want) * 1e-9):
                self.logger.error(
                    "Salesforce report with ID -> %s grouped by %s: the groups' %s add up to %s, Salesforce to %s!",
                    report_id, groupings, name, got, want,
                )  # fmt: skip
                return None

        return {"groups": groups, "totals": totals}

    # end method definition

    @staticmethod
    def modify_report_metadata(
        report_metadata: dict,
        start_date: dt.date | str | None = None,
        end_date: dt.date | str | None = None,
        groupings: list[str] | None = None,
        columns: list[str] | None = None,
        add_columns: list[str] | None = None,
        aggregates: list[str] | None = None,
    ) -> dict:
        """Get a changed copy of a report's metadata for one run of run_report() - the saved report stays as it is.

        Aggregates on columns that are no longer detail columns are dropped: Salesforce refuses a run with them
        ("... is not a valid aggregate because it was not selected in the detail columns").

        Args:
            report_metadata (dict):
                The "reportMetadata" of describe_report() (or of an earlier result). Not changed.
            start_date (datetime.date | str | None, optional):
                Start of the report's date filter (its "standardDateFilter" column), inclusive. Together with
                end_date it makes the date filter CUSTOM. Defaults to None (date filter unchanged).
            end_date (datetime.date | str | None, optional):
                End of the date filter, inclusive. Defaults to None.
            groupings (list[str] | None, optional):
                Group by these columns (outermost first): a SUMMARY report; the columns leave the detail columns,
                as Salesforce requires. An empty list makes the report TABULAR. Defaults to None (unchanged).
            columns (list[str] | None, optional):
                The detail columns to use instead of the saved ones. Defaults to None (unchanged).
            add_columns (list[str] | None, optional):
                Detail columns to add (those already there are kept once). Defaults to None.
            aggregates (list[str] | None, optional):
                The aggregates to use (e.g. ["RowCount", "s!Amount"]). Defaults to None (the saved ones).

        Returns:
            dict:
                The changed copy.

        Example:
            md = sf.describe_report(report_id)["reportMetadata"]
            run_md = sf.modify_report_metadata(md, start_date="2026-10-01", end_date="2026-12-31",
                                               groupings=["FISCAL_QUARTER", "FORECAST_CATEGORY"])
            result = sf.run_report(report_id, run_md, include_details=False)

        """

        md = copy.deepcopy(report_metadata)
        if start_date or end_date:
            date_filter = md.get("standardDateFilter") or {}
            if not date_filter.get("column"):
                msg = "the report has no date filter column - start_date / end_date cannot be applied"
                raise ValueError(msg)
            md["standardDateFilter"] = {
                "column": date_filter["column"],
                "durationValue": "CUSTOM",
                "startDate": str(start_date) if start_date else None,
                "endDate": str(end_date) if end_date else None,
            }
        if columns is not None:
            md["detailColumns"] = list(columns)
        for column in add_columns or []:
            if column not in md.get("detailColumns", []):
                md.setdefault("detailColumns", []).append(column)
        if groupings is not None:
            md["groupingsDown"] = [{"name": g, "sortOrder": "Asc", "dateGranularity": "None"} for g in groupings]
            md["reportFormat"] = "SUMMARY" if groupings else "TABULAR"
            md["detailColumns"] = [c for c in md.get("detailColumns", []) if c not in groupings]
        if aggregates is not None:
            md["aggregates"] = list(aggregates)
        shown = set(md.get("detailColumns", []))
        md["aggregates"] = [a for a in md.get("aggregates", []) if a == "RowCount" or a.split("!", 1)[-1] in shown]

        return md

    # end method definition

    def run_report_all_rows(
        self,
        report_id: str,
        report_metadata: dict | None = None,
        start_date: dt.date | str | None = None,
        end_date: dt.date | str | None = None,
        by_column: bool = False,
        check_sums: list[str] | None = None,
        max_rows: int = REPORT_MAX_ROWS,
        max_workers: int = 4,
        **kwargs: dict,
    ) -> list[dict] | None:
        """Get all detail rows of a report - also more than the 2,000 a single run returns.

        The report runs once over the whole date range. When it has more rows than `max_rows`, the totals still
        count all of them, so the range is cut into as many date parts as that count needs (with a margin), run in
        parallel; a part that is still too large is split the same way. Every run that is kept is checked: its
        rows must match Salesforce's own row count and add up to each sum aggregate named in `check_sums`.
        Read-only, like run_report().

        Only sums of fields that belong to the report's row can be checked against the rows. In a report type with
        a parent object - e.g. "Opportunities with Products", one row per product line - Salesforce sums a parent
        field (an opportunity field such as Amount) once per parent record, while each row repeats its value.

        Args:
            report_id (str):
                The ID of the report.
            report_metadata (dict | None, optional):
                The "reportMetadata" to run (e.g. from modify_report_metadata()). Defaults to None (the report as
                saved, from describe_report()).
            start_date (datetime.date | str | None, optional):
                First day to read. Defaults to None: the start of the date filter in the metadata (describe_report()
                resolves relative filters such as THIS_AND_NEXT_N_FISCAL_QUARTERS:3 to dates).
            end_date (datetime.date | str | None, optional):
                Last day to read. Defaults to None: the end of the date filter in the metadata.
            by_column (bool, optional):
                Rows keyed by column name with record IDs for "id" columns (see report_rows()). Defaults to False.
            check_sums (list[str] | None, optional):
                Sum aggregates whose rows must add up per run, e.g. ["s!OpportunityLineItem.MCV__c.CONVERT"] - each
                must be an aggregate of the metadata, on a detail column at the row level. Defaults to None (row
                count only).
            max_rows (int, optional):
                Rows per run before a date range is split. Defaults to 2,000 (the Reports API limit).
            max_workers (int, optional):
                Date parts run at the same time (per split). Defaults to 4; 1 = one after the other.
            kwargs (dict):
                Passed on to run_report() (e.g. poll_interval, timeout).

        Returns:
            list[dict] | None:
                All rows in date order (see report_rows()), or None when a run fails, a check does not add up,
                the date filter has no start or end, a `check_sums` entry is no aggregate on a detail column, or
                more than `max_rows` rows fall on a single day.

        Example:
            md = sf.modify_report_metadata(sf.describe_report(report_id)["reportMetadata"], groupings=[],
                                           columns=["OPPORTUNITY_ID", "CLOSE_DATE", "OpportunityLineItem.MCV__c.CONVERT"],
                                           aggregates=["RowCount", "s!OpportunityLineItem.MCV__c.CONVERT"])
            rows = sf.run_report_all_rows(report_id, md, by_column=True)

        """

        if report_metadata is None:
            described = self.describe_report(report_id)
            if not described:
                return None
            report_metadata = described["reportMetadata"]
        date_filter = report_metadata.get("standardDateFilter") or {}
        start, end = start_date or date_filter.get("startDate"), end_date or date_filter.get("endDate")
        if not start or not end:
            self.logger.error(
                "Salesforce report with ID -> %s: the date filter has no start or end date - pass start_date and end_date!",
                report_id,
            )
            return None
        start, end = dt.date.fromisoformat(str(start)), dt.date.fromisoformat(str(end))
        md = self.modify_report_metadata(report_metadata, groupings=[])
        unknown = [a for a in check_sums or [] if a not in md.get("aggregates", []) or not a.startswith("s!")]
        if unknown:
            self.logger.error(
                "Salesforce report with ID -> %s: %s are no sum aggregates on detail columns - cannot check them!",
                report_id,
                unknown,
            )
            return None

        def parts(first: dt.date, last: dt.date, count: int) -> list[tuple[dt.date, dt.date]]:
            """Cut [first, last] into date ranges of about equal length, enough for `count` rows (80 % filled)."""
            days = (last - first).days + 1
            n = min(days, max(2, -(-count // max(1, int(max_rows * 0.8)))))
            cuts = [first + dt.timedelta(days=i * days // n) for i in range(n + 1)]
            return [(cuts[i], cuts[i + 1] - dt.timedelta(days=1)) for i in range(n - 1)] + [(cuts[n - 1], last)]

        def read(first: dt.date, last: dt.date) -> list[dict] | None:
            run_md = self.modify_report_metadata(md, start_date=first, end_date=last)
            result = self.run_report(report_id, run_md, include_details=True, **kwargs)
            if result is None:
                return None
            totals = self.report_totals(result)
            if not totals["all_data"] or (totals["row_count"] or 0) > max_rows:
                if first >= last:
                    self.logger.error(
                        "Salesforce report with ID -> %s has more than %d rows on %s - cannot split further!",
                        report_id,
                        max_rows,
                        first,
                    )
                    return None
                ranges = parts(first, last, totals["row_count"] or max_rows + 1)
                if max_workers > 1:
                    with ThreadPoolExecutor(max_workers=min(max_workers, len(ranges))) as pool:
                        pieces = list(pool.map(lambda r: read(*r), ranges))
                else:
                    pieces = [read(*r) for r in ranges]
                if any(p is None for p in pieces):
                    return None
                return [row for piece in pieces for row in piece]
            rows = self.report_rows(result, by_column=True)
            if totals["row_count"] is not None and len(rows) != totals["row_count"]:
                self.logger.error(
                    "Salesforce report with ID -> %s, %s..%s: read %d rows, Salesforce counts %d!",
                    report_id, first, last, len(rows), totals["row_count"],
                )  # fmt: skip
                return None
            for name in check_sums or []:
                want, column = totals["aggregates"].get(name), name.split("!", 1)[-1]
                got = sum(r.get(column) or 0.0 for r in rows)
                if abs(got - (want or 0.0)) > max(0.01, abs(want or 0.0) * 1e-9):
                    self.logger.error(
                        "Salesforce report with ID -> %s, %s..%s: the rows' %s add up to %s, Salesforce to %s!",
                        report_id, first, last, column, got, want,
                    )  # fmt: skip
                    return None
            return rows if by_column else self.report_rows(result)

        rows = read(start, end)

        return rows

    # end method definition

    def get_object_id_by_name(
        self,
        object_type: str,
        name: str,
        name_field: str = "Name",
    ) -> str | None:
        """Get the ID of a given Salesforce object with a given type and name.

        Args:
            object_type (str):
                The Salesforce object type, like "Account", "Case", ...
            name (str):
                The name of the Salesforce object.
            name_field (str, optional):
                The field where the name is stored. Defaults to "Name".

        Returns:
            str | None:
                Object ID or None if the request fails.

        """

        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", object_type or "") or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*", name_field or ""
        ):
            self.logger.error("Invalid Salesforce object type -> '%s' or field -> '%s'!", object_type, name_field)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["queryUrl"]

        query = f"SELECT Id FROM {object_type} WHERE {name_field} = {_soql_string(name)}"

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            params={"q": query},
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce object ID for object type -> '{}' and object name -> '{}'".format(
                object_type,
                name,
            ),
        )
        if not response:
            return None

        return self.get_result_value(response, "Id")

    # end method definition

    def get_object(
        self,
        object_type: str,
        search_field: str,
        search_value: str,
        result_fields: list | None,
        limit: int = 200,
    ) -> list[SalesforceRecordResponseModel] | None:
        """Get Salesforce records of any object type that have a given field value.

        Args:
            object_type (str):
                The Salesforce Business Object type. Such as "Account" or "Case".
            search_field (str):
                The object field to search in.
            search_value (str):
                The value to search for.
            result_fields (list | None):
                The list of fields to return. If None, then all standard fields
                of the object will be returned.
            limit (int, optional):
                The maximum number of records to return. Salesforce enforces 200 as upper limit.

        Returns:
            list[SalesforceRecordResponseModel] | None:
                The records found (an empty list if none match), or None in case of an error or an invalid name.

        Example:
            [{"Id": "006xx000004TmiQAAS"}, {"Id": "006xx000004TmiRAAS"}]

        """

        if search_field and not search_value:
            self.logger.error(
                "No search value has been provided for search field -> %s!",
                search_field,
            )
            return None
        if not result_fields:
            self.logger.debug(
                "No result fields defined. Using 'FIELDS(STANDARD)' to deliver all standard fields of the object.",
            )
            result_fields = ["FIELDS(STANDARD)"]

        names = [
            object_type,
            *([search_field] if search_field else []),
            # FIELDS(ALL) / FIELDS(CUSTOM) / FIELDS(STANDARD) are SOQL functions, not field names:
            *(f for f in result_fields if f not in ("FIELDS(ALL)", "FIELDS(CUSTOM)", "FIELDS(STANDARD)")),
        ]
        if not all(re.fullmatch(SOQL_NAME_PATTERN, name or "") for name in names):
            self.logger.error("Invalid Salesforce object or field name in -> %s!", names)
            return None

        query = "SELECT {} FROM {}".format(", ".join(result_fields), object_type)
        if search_field and search_value:
            query += " WHERE {}={}".format(search_field, _soql_string(search_value))
        query += " LIMIT {}".format(int(limit))

        records = self.iter_query(soql=query)
        results = list(records)
        if records.failed:
            return None

        try:
            return [SalesforceRecordResponseModel.model_validate(record) for record in results]
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce %s records; error -> %s", object_type, validation_error)
            return None

    # end method definition

    def create_object(self, object_type: str, data: dict) -> SalesforceSaveResultModel | None:
        """Create a Salesforce record of a supported type - dispatches to the create method of the type.

        Used by the payload processing, whose business object properties name the fields. Their names are the
        Salesforce API names, plus a few payload names that are translated (see PAYLOAD_FIELD_NAMES).

        Args:
            object_type (str):
                "Account", "Product", "Opportunity", "Case", "Contract", "Contact" or "Asset".
            data (dict):
                The fields of the new record (Salesforce API names or attribute names of the create model of the
                type, e.g. SalesforceAccountModel).

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new record, or None if the type is unsupported, the data is invalid
                or the request fails.

        """

        fields = {PAYLOAD_FIELD_NAMES.get(object_type, {}).get(key, key): value for key, value in data.items()}

        match object_type:
            case "Account":
                return self.create_account(account=fields)
            case "Product":
                return self.create_product(product=fields)
            case "Opportunity":
                return self.create_opportunity(opportunity=fields)
            case "Case":
                return self.create_case(case=fields)
            case "Contract":
                return self.create_contract(contract=fields)
            case "Contact":
                return self.create_contact(contact=fields)
            case "Asset":
                return self.create_asset(asset=fields)
            case _:
                self.logger.error("Unsupported Salesforce business object -> %s!", object_type)

        return None

    # end method definition

    def update_record(self, object_type: str, record_id: str, changes: dict) -> bool:
        """Update individual fields of a Salesforce record of any object type (sObject update).

        For the object types of CREATE_MODELS (e.g. "Account" or "Opportunity") the changes are validated with the
        field definitions of the create model; for other types the keys must be Salesforce API names.

        Args:
            object_type (str):
                The API name of the object, e.g. "Opportunity" or "Invoice__c".
            record_id (str):
                The Salesforce ID of the record.
            changes (dict):
                The fields to change - attribute names of the create model or Salesforce API names, e.g.
                {"stage_name": "Closed Won", "NCV__c": 1000}. None clears a field that is not required.

        Returns:
            bool:
                True if Salesforce updated the record (or there is nothing to change), False if the object type, ID
                or changes are invalid or the request fails.

        Example:
            >>> sf.update_record("Opportunity", "006...", {"stage_name": "Closed Won", "close_date": "2026-12-31"})

        """

        if not re.fullmatch(SOQL_NAME_PATTERN, object_type or "") or "." in object_type:
            self.logger.error("Invalid Salesforce object type -> '%s'!", object_type)
            return False
        if not re.fullmatch(SALESFORCE_ID_PATTERN, record_id or ""):
            self.logger.error("Invalid Salesforce %s ID -> '%s'!", object_type, record_id)
            return False

        try:
            payload = CREATE_MODELS.get(object_type, SalesforceCreateModel).to_salesforce_update(changes)
        except ValueError as value_error:
            self.logger.error(
                "Invalid changes for Salesforce %s -> '%s'; error -> %s", object_type, record_id, value_error
            )
            return False
        if not payload:
            self.logger.warning(
                "No changes given for Salesforce %s -> '%s' - nothing to update.", object_type, record_id
            )
            return True

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["objectUrl"] + "{}/{}".format(object_type, record_id)
        self.logger.debug("Update Salesforce %s with ID -> %s; calling -> %s", object_type, record_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            headers=self.request_header(),
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update Salesforce {} with ID -> {}".format(object_type, record_id),
        )

        return response is not None

    # end method definition

    def upsert_record(
        self, object_type: str, external_id_field: str, external_id: str, data: dict
    ) -> SalesforceSaveResultModel | None:
        """Create or update a Salesforce record by an external ID (sObject upsert).

        Salesforce updates the record whose external ID field has the value, or creates one if there is none (the
        external ID field is set automatically). The data is validated like the changes of update_record(); the
        required fields of a new record are checked by Salesforce.

        Args:
            object_type (str):
                The API name of the object, e.g. "Account".
            external_id_field (str):
                The API name of a field marked as "External ID" (or "Id"), e.g. "SAPCustomerNumber__c".
            external_id (str):
                The value of the external ID, e.g. "10013964".
            data (dict):
                The fields to set - attribute names of the create model or Salesforce API names.

        Returns:
            SalesforceSaveResultModel | None:
                The result: `created` is True for a new record and False for an updated one. None if the input is
                invalid, more than one record has the external ID (HTTP 300) or the request fails.

        Example:
            >>> sf.upsert_record("Account", "SAPCustomerNumber__c", "10013964", {"name": "SNCF RESEAU"})

        """

        names = (object_type, external_id_field)
        if not all(re.fullmatch(SOQL_NAME_PATTERN, name or "") and "." not in name for name in names):
            self.logger.error("Invalid Salesforce object type or field name in -> %s!", names)
            return None
        if not external_id:
            self.logger.error("Missing external ID for the upsert of a Salesforce %s!", object_type)
            return None

        try:
            payload = CREATE_MODELS.get(object_type, SalesforceCreateModel).to_salesforce_update(data)
        except ValueError as value_error:
            self.logger.error(
                "Invalid data for Salesforce %s -> '%s'; error -> %s", object_type, external_id, value_error
            )
            return None
        payload.pop(external_id_field, None)  # it is in the URL - Salesforce rejects it in the body

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["objectUrl"] + "{}/{}/{}".format(
            object_type, external_id_field, urllib.parse.quote(str(external_id), safe="")
        )
        self.logger.debug("Upsert Salesforce %s -> '%s'; calling -> %s", object_type, external_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            headers=self.request_header(),
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to upsert Salesforce {} -> '{}'".format(object_type, external_id),
            parse_request_response=False,
        )
        if response is None:
            return None
        if response.status_code == HTTPStatus.MULTIPLE_CHOICES:
            self.logger.error("More than one Salesforce %s has the external ID -> '%s'!", object_type, external_id)
            return None
        if not response.text:  # older API versions answer an update with 204 No Content
            return SalesforceSaveResultModel(success=True, created=False)

        try:
            return SalesforceSaveResultModel.model_validate(response.json())
        except (ValueError, ValidationError) as error:
            self.logger.error(
                "Cannot interpret the result of the upsert of a Salesforce %s; error -> %s", object_type, error
            )
            return None

    # end method definition

    def delete_record(self, object_type: str, record_id: str) -> bool:
        """Delete a Salesforce record of any object type (sObject delete - it goes to the recycle bin).

        Args:
            object_type (str):
                The API name of the object, e.g. "Opportunity".
            record_id (str):
                The Salesforce ID of the record.

        Returns:
            bool:
                True if Salesforce deleted the record, False if the object type or ID is invalid or the request fails
                (e.g. the record doesn't exist or is referenced by other records).

        """

        if not re.fullmatch(SOQL_NAME_PATTERN, object_type or "") or "." in object_type:
            self.logger.error("Invalid Salesforce object type -> '%s'!", object_type)
            return False
        if not re.fullmatch(SALESFORCE_ID_PATTERN, record_id or ""):
            self.logger.error("Invalid Salesforce %s ID -> '%s'!", object_type, record_id)
            return False

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["objectUrl"] + "{}/{}".format(object_type, record_id)
        self.logger.debug("Delete Salesforce %s with ID -> %s; calling -> %s", object_type, record_id, request_url)

        response = self.do_request(
            method="DELETE",
            url=request_url,
            headers=self.request_header(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to delete Salesforce {} with ID -> {}".format(object_type, record_id),
            parse_request_response=False,
        )

        return response is not None

    # end method definition

    def get_group_id(self, group_name: str) -> str | None:
        """Get a group ID by group name.

        Args:
            group_name (str):
                The name of the Group.

        Returns:
            str | None:
                The technical Salesforce ID of the group.

        """

        return self.get_object_id_by_name(
            object_type="Group",
            name=group_name,
            name_field="Name",
        )

    # end method definition

    def get_group(self, group_id: str) -> SalesforceGroupResponseModel | None:
        """Get a Salesforce group based on its ID.

        Args:
            group_id (str):
                The ID of the Salesforce group to retrieve.

        Returns:
            SalesforceGroupResponseModel | None:
                The group, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, group_id or ""):
            self.logger.error("Invalid Salesforce group ID -> '%s'!", group_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["groupUrl"] + group_id

        self.logger.debug(
            "Get Salesforce group with ID -> %s; calling -> %s",
            group_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce group with ID -> {}".format(
                group_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceGroupResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce group -> %s; error -> %s", group_id, validation_error)
            return None

    # end method definition

    def add_group(self, group: SalesforceGroupModel | dict) -> SalesforceSaveResultModel | None:
        """Add a new Salesforce public group (sObject create).

        Args:
            group (SalesforceGroupModel | dict):
                The new group. A dict is validated against SalesforceGroupModel (attribute or Salesforce field
                names), e.g. {"name": "Sales"} - the type defaults to "Regular" (a public group).

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new group, or None if the data is invalid or the request fails.

        Example:
            SalesforceSaveResultModel(id='00GDn000000KWE0MAO', success=True, errors=[])

        """

        if isinstance(group, dict):
            try:
                group = SalesforceGroupModel.model_validate(group)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce group; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["groupUrl"]
        self.logger.debug("Adding Salesforce group -> '%s'; calling -> %s", group.name, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=group.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add Salesforce group -> '{}'".format(group.name),
        )

        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret the result of adding a Salesforce group; error -> %s", validation_error)
            return None

    # end method definition

    def update_group(self, group_id: str, changes: dict) -> bool:
        """Update individual fields of a Salesforce group (sObject update).

        The changes are validated with the field definitions of SalesforceGroupModel (types, lengths).

        Args:
            group_id (str):
                The Salesforce ID of the group.
            changes (dict):
                The fields to change - snake case attribute names of SalesforceGroupModel or Salesforce API names,
                e.g. {"name": "Sales EMEA", "does_include_bosses": False}. Custom fields use their Salesforce API name.

        Returns:
            bool:
                True if Salesforce updated the group (or there is nothing to change), False if the ID or the changes
                are invalid or the request fails.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, group_id or ""):
            self.logger.error("Invalid Salesforce group ID -> '%s'!", group_id)
            return False

        try:
            payload = SalesforceGroupModel.to_salesforce_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for Salesforce group -> '%s'; error -> %s", group_id, value_error)
            return False
        if not payload:
            self.logger.warning("No changes given for Salesforce group -> '%s' - nothing to update.", group_id)
            return True

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["groupUrl"] + group_id
        self.logger.debug("Update Salesforce group with ID -> %s; calling -> %s", group_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            headers=self.request_header(),
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update Salesforce group with ID -> {}".format(group_id),
        )

        return response is not None

    # end method definition

    def get_group_members(self, group_id: str) -> list[SalesforceGroupMemberResponseModel] | None:
        """Get the members (users and groups) of a Salesforce group.

        The REST API has no resource for the members of a group, so they are read with a query on GroupMember.

        Args:
            group_id (str):
                The ID of the group to retrieve the members.

        Returns:
            list[SalesforceGroupMemberResponseModel] | None:
                The memberships (an empty list if the group has no members), or None if the request fails or the
                ID is invalid.

        Example:
            [{"Id": "011Dn000000ELhwIAG", "GroupId": "00GDn000000KWE0MAO", "UserOrGroupId": "00GDn000000KWE5MAO"}]

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, group_id or ""):
            self.logger.error("Invalid Salesforce group ID -> '%s'!", group_id)
            return None

        self.logger.debug("Get members of Salesforce group with ID -> %s", group_id)

        records = self.iter_query(
            soql="SELECT Id, GroupId, UserOrGroupId FROM GroupMember WHERE GroupId = {}".format(_soql_string(group_id))
        )
        results = list(records)
        if records.failed:
            return None

        try:
            return [SalesforceGroupMemberResponseModel.model_validate(record) for record in results]
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the members of Salesforce group -> %s; error -> %s", group_id, validation_error
            )
            return None

    # end method definition

    def add_group_member(self, group_id: str, member_id: str) -> SalesforceSaveResultModel | None:
        """Add a user or group to a Salesforce group.

        Args:
            group_id (str):
                The ID of the Salesforce Group to add member to.
            member_id (str):
                The ID of the user or group.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new record, or None if the request fails.

        Example:
            The `id` is the membership ID.

            {
                'id': '011Dn000000ELhwIAG',
                'success': True,
                'errors': []
            }

        """

        if not all(re.fullmatch(SALESFORCE_ID_PATTERN, value or "") for value in (group_id, member_id)):
            self.logger.error("Invalid Salesforce group ID -> '%s' or member ID -> '%s'!", group_id, member_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["groupMemberUrl"]

        request_header = self.request_header()

        payload = {"GroupId": group_id, "UserOrGroupId": member_id}

        self.logger.debug(
            "Add member with ID -> %s to Salesforce group with ID -> %s; calling -> %s",
            member_id,
            group_id,
            request_url,
        )

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=request_header,
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add member with ID -> {} to Salesforce group with ID -> {}".format(
                member_id,
                group_id,
            ),
        )

        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of adding a Salesforce group member; error -> %s", validation_error
            )
            return None

    # end method definition

    def get_all_user_profiles(self) -> list[SalesforceProfileResponseModel] | None:
        """Get all user profiles.

        The REST API has no resource that lists the profiles, so they are read with a query on Profile.

        Returns:
            list[SalesforceProfileResponseModel] | None:
                The user profiles (the permission fields "Permissions..." are extra fields), or None in case of
                an error.

        Example:
            [
                {
                    "Id": "00eDn000001msL8IAI",
                    "Name": "Standard User",
                    "CreatedById": "005xx000001Sv6AAAS",
                    "CreatedDate": "2022-11-30T15:30:54Z",
                    "PermissionsCustomizeApplication": False,
                    "PermissionsEditTask": True,
                    ...
                },
                ...
            ]

        """

        records = self.iter_query(
            soql=(
                "SELECT Id, Name, CreatedById, CreatedDate, Description, LastModifiedById, LastModifiedDate, "
                "PermissionsCustomizeApplication, PermissionsEditTask, PermissionsImportLeads FROM Profile"
            )
        )
        results = list(records)
        if records.failed:
            return None

        try:
            return [SalesforceProfileResponseModel.model_validate(record) for record in results]
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret the Salesforce user profiles; error -> %s", validation_error)
            return None

    # end method definition

    def get_user_profile_id(self, profile_name: str) -> str | None:
        """Get a user profile ID by profile name.

        Args:
            profile_name (str):
                The name of the User Profile.

        Returns:
            str | None:
                The technical ID of the user profile.

        """

        return self.get_object_id_by_name(object_type="Profile", name=profile_name)

    # end method definition

    def get_user_id(self, username: str) -> str | None:
        """Get a user ID by user name.

        Args:
            username (str):
                Name of the User.

        Returns:
            str | None:
                Technical ID of the user.

        """

        return self.get_object_id_by_name(
            object_type="User",
            name=username,
            name_field="Username",
        )

    # end method definition

    def get_user(self, user_id: str) -> SalesforceUserResponseModel | None:
        """Get a Salesforce user based on its ID.

        Args:
            user_id (str):
                The ID of the Salesforce user.

        Returns:
            SalesforceUserResponseModel | None:
                The user, or None if the request fails or the ID is invalid.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, user_id or ""):
            self.logger.error("Invalid Salesforce user ID -> '%s'!", user_id)
            return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()
        request_url = self.config()["userUrl"] + user_id

        self.logger.debug(
            "Get Salesforce user with ID -> %s; calling -> %s",
            user_id,
            request_url,
        )

        response = self.do_request(
            method="GET",
            url=request_url,
            headers=request_header,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to get Salesforce user with ID -> {}".format(
                user_id,
            ),
        )
        if response is None:
            return None

        try:
            return SalesforceUserResponseModel.model_validate(_strip_attributes(response))
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret Salesforce user -> %s; error -> %s", user_id, validation_error)
            return None

    # end method definition

    def add_user(self, user: SalesforceUserModel | dict) -> SalesforceSaveResultModel | None:
        """Add a new Salesforce user (sObject create). The password has to be set separately.

        Args:
            user (SalesforceUserModel | dict):
                The new user. A dict is validated against SalesforceUserModel (attribute or Salesforce field
                names), e.g. {"username": "jdoe@example.com", "email": "jdoe@example.com", "first_name": "John",
                "last_name": "Doe", "profile_name": "Standard User"}. If only profile_name is given, the profile ID
                is looked up by the name (see get_user_profile_id()). Custom fields use their Salesforce API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new user, or None if the data is invalid, the profile doesn't exist
                or the request fails.

        """

        if isinstance(user, dict):
            try:
                user = SalesforceUserModel.model_validate(user)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce user; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        payload = user.to_salesforce()
        # if just a profile name is given then we determine the profile ID by the name:
        if not user.profile_id:
            profile_id = self.get_user_profile_id(user.profile_name)
            if not profile_id:
                self.logger.error(
                    "Cannot add Salesforce user -> '%s'; profile -> '%s' not found!", user.username, user.profile_name
                )
                return None
            payload["ProfileId"] = profile_id

        request_url = self.config()["userUrl"]
        self.logger.debug("Adding Salesforce user -> '%s'; calling -> %s", user.username, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to add Salesforce user -> '{}'".format(user.username),
        )

        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error("Cannot interpret the result of adding a Salesforce user; error -> %s", validation_error)
            return None

    # end method definition

    def update_user(self, user_id: str, changes: dict) -> bool:
        """Update individual fields of a Salesforce user (sObject update).

        The changes are validated with the field definitions of SalesforceUserModel (types, lengths).

        Args:
            user_id (str):
                The Salesforce ID of the user.
            changes (dict):
                The fields to change - snake case attribute names of SalesforceUserModel or Salesforce API names,
                e.g. {"title": "Manager", "department": "Sales", "Region__c": "EMEA"}. Custom fields use their Salesforce API name.

        Returns:
            bool:
                True if Salesforce updated the user (or there is nothing to change), False if the ID or the changes
                are invalid or the request fails.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, user_id or ""):
            self.logger.error("Invalid Salesforce user ID -> '%s'!", user_id)
            return False

        try:
            payload = SalesforceUserModel.to_salesforce_update(changes)
        except ValueError as value_error:
            self.logger.error("Invalid changes for Salesforce user -> '%s'; error -> %s", user_id, value_error)
            return False
        if not payload:
            self.logger.warning("No changes given for Salesforce user -> '%s' - nothing to update.", user_id)
            return True

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["userUrl"] + user_id
        self.logger.debug("Update Salesforce user with ID -> %s; calling -> %s", user_id, request_url)

        response = self.do_request(
            method="PATCH",
            url=request_url,
            headers=self.request_header(),
            json_data=payload,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update Salesforce user with ID -> {}".format(user_id),
        )

        return response is not None

    # end method definition

    def update_user_password(
        self,
        user_id: str,
        password: str,
    ) -> bool:
        """Update the password of a Salesforce user.

        Args:
            user_id (str):
                The Salesforce user ID.
            password (str):
                The new user password.

        Returns:
            bool:
                True if Salesforce set the password, False otherwise.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, user_id or ""):
            self.logger.error("Invalid Salesforce user ID -> '%s'!", user_id)
            return False

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_header = self.request_header()

        request_url = self.config()["userUrl"] + "{}/password".format(user_id)

        self.logger.debug(
            "Update password of Salesforce user with ID -> %s; calling -> %s",
            user_id,
            request_url,
        )

        update_data = {"NewPassword": password}

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=request_header,
            json_data=update_data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update password of Salesforce user with ID -> {}".format(
                user_id,
            ),
        )

        return response is not None

    # end method definition

    def update_user_photo(
        self,
        user_id: str,
        photo_path: str,
    ) -> bool:
        """Update the Salesforce user photo.

        Args:
            user_id (str):
                The Salesforce ID of the user.
            photo_path (str):
                A file system path with the location of the photo.

        Returns:
            bool:
                True if Salesforce stored the photo, False if the file can't be read or the request fails.

        """

        if not re.fullmatch(SALESFORCE_ID_PATTERN, user_id or ""):
            self.logger.error("Invalid Salesforce user ID -> '%s'!", user_id)
            return False

        if not self._access_token or not self._instance_url:
            self.authenticate()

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
                "Error reading photo file -> '%s'!",
                photo_path,
            )
            return False

        # Content Type = None is important as upload calls need
        # a multipart header that is automatically selected if None is used:
        request_header = self.request_header(content_type=None)

        data = {"json": json.dumps({"cropX": 0, "cropY": 0, "cropSize": 200})}
        request_url = self.config()["connectUrl"] + f"user-profiles/{user_id}/photo"
        files = {
            "fileUpload": (
                photo_path,
                photo_data,
                "application/octet-stream",
            ),
        }

        self.logger.debug(
            "Update profile photo of Salesforce user with ID -> %s; calling -> %s",
            user_id,
            request_url,
        )

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=request_header,
            files=files,
            data=data,
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to update profile photo of Salesforce user with ID -> {}".format(
                user_id,
            ),
            verify=False,
        )

        return response is not None

    # end method definition

    def create_account(self, account: SalesforceAccountModel | dict) -> SalesforceSaveResultModel | None:
        """Create an account in Salesforce (sObject create).

        Args:
            account (SalesforceAccountModel | dict):
                The data of the new account. A dictionary is validated against SalesforceAccountModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new account, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_account({"name": "Acme AG", "account_number": "4711", "industry": "Energy", "SAPCustomerNumber__c": "100"})

        """

        if isinstance(account, dict):
            try:
                account = SalesforceAccountModel.model_validate(account)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce account; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["accountUrl"]

        self.logger.debug("Create Salesforce account -> '%s'; calling -> %s", account.name, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=account.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce account -> '{}'".format(account.name),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce account; error -> %s", validation_error
            )
            return None

    # end method definition

    def create_product(self, product: SalesforceProductModel | dict) -> SalesforceSaveResultModel | None:
        """Create a product in Salesforce (sObject create).

        Args:
            product (SalesforceProductModel | dict):
                The data of the new product. A dictionary is validated against SalesforceProductModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new product, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_product({"name": "Content Aviator", "product_code": "1000048237", "is_active": True})

        """

        if isinstance(product, dict):
            try:
                product = SalesforceProductModel.model_validate(product)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce product; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["productUrl"]

        self.logger.debug("Create Salesforce product -> '%s'; calling -> %s", product.name, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=product.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce product -> '{}'".format(product.name),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce product; error -> %s", validation_error
            )
            return None

    # end method definition

    def create_opportunity(self, opportunity: SalesforceOpportunityModel | dict) -> SalesforceSaveResultModel | None:
        """Create an opportunity in Salesforce (sObject create).

        Args:
            opportunity (SalesforceOpportunityModel | dict):
                The data of the new opportunity. A dictionary is validated against SalesforceOpportunityModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new opportunity, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_opportunity({"name": "Acme - Content Aviator", "stage_name": "Prospecting", "close_date": "2026-12-31", "account_id": "001..."})

        """

        if isinstance(opportunity, dict):
            try:
                opportunity = SalesforceOpportunityModel.model_validate(opportunity)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce opportunity; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["opportunityUrl"]

        self.logger.debug("Create Salesforce opportunity -> '%s'; calling -> %s", opportunity.name, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=opportunity.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce opportunity -> '{}'".format(opportunity.name),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce opportunity; error -> %s", validation_error
            )
            return None

    # end method definition

    def create_case(self, case: SalesforceCaseModel | dict) -> SalesforceSaveResultModel | None:
        """Create a case in Salesforce (sObject create).

        Args:
            case (SalesforceCaseModel | dict):
                The data of the new case. A dictionary is validated against SalesforceCaseModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new case, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_case({"subject": "Login fails", "priority": "High", "origin": "Email", "account_id": "001..."})

        """

        if isinstance(case, dict):
            try:
                case = SalesforceCaseModel.model_validate(case)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce case; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["caseUrl"]

        self.logger.debug("Create Salesforce case -> '%s'; calling -> %s", case.subject, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=case.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce case -> '{}'".format(case.subject),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce case; error -> %s", validation_error
            )
            return None

    # end method definition

    def create_asset(self, asset: SalesforceAssetModel | dict) -> SalesforceSaveResultModel | None:
        """Create an asset in Salesforce (sObject create).

        Args:
            asset (SalesforceAssetModel | dict):
                The data of the new asset. A dictionary is validated against SalesforceAssetModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new asset, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_asset({"name": "Content Aviator license", "account_id": "001...", "product_id": "01t...", "status": "Purchased"})

        """

        if isinstance(asset, dict):
            try:
                asset = SalesforceAssetModel.model_validate(asset)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce asset; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["assetUrl"]

        self.logger.debug("Create Salesforce asset -> '%s'; calling -> %s", asset.name, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=asset.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce asset -> '{}'".format(asset.name),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce asset; error -> %s", validation_error
            )
            return None

    # end method definition

    def create_contract(self, contract: SalesforceContractModel | dict) -> SalesforceSaveResultModel | None:
        """Create a contract in Salesforce (sObject create).

        Args:
            contract (SalesforceContractModel | dict):
                The data of the new contract. A dictionary is validated against SalesforceContractModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new contract, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_contract({"account_id": "001...", "start_date": "2026-01-01", "contract_term": 36})

        """

        if isinstance(contract, dict):
            try:
                contract = SalesforceContractModel.model_validate(contract)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce contract; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["contractUrl"]

        self.logger.debug("Create Salesforce contract -> '%s'; calling -> %s", contract.account_id, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=contract.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce contract -> '{}'".format(contract.account_id),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce contract; error -> %s", validation_error
            )
            return None

    # end method definition

    def create_contact(self, contact: SalesforceContactModel | dict) -> SalesforceSaveResultModel | None:
        """Create a contact in Salesforce (sObject create).

        Args:
            contact (SalesforceContactModel | dict):
                The data of the new contact. A dictionary is validated against SalesforceContactModel and can use
                the snake case attribute names or the Salesforce API names; fields that are not modelled (e.g. custom
                fields of the org) are set with their API name.

        Returns:
            SalesforceSaveResultModel | None:
                The result with the ID of the new contact, or None if the data is invalid or the request fails.

        Example:
            >>> sf.create_contact({"first_name": "Jane", "last_name": "Doe", "email": "jane.doe@example.com", "account_id": "001..."})

        """

        if isinstance(contact, dict):
            try:
                contact = SalesforceContactModel.model_validate(contact)
            except ValidationError as validation_error:
                self.logger.error("Invalid data for a new Salesforce contact; error -> %s", validation_error)
                return None

        if not self._access_token or not self._instance_url:
            self.authenticate()

        request_url = self.config()["contactUrl"]

        self.logger.debug("Create Salesforce contact -> '%s'; calling -> %s", contact.last_name, request_url)

        response = self.do_request(
            method="POST",
            url=request_url,
            headers=self.request_header(),
            json_data=contact.to_salesforce(),
            timeout=REQUEST_TIMEOUT,
            failure_message="Failed to create Salesforce contact -> '{}'".format(contact.last_name),
        )
        if response is None:
            return None

        try:
            return SalesforceSaveResultModel.model_validate(response)
        except ValidationError as validation_error:
            self.logger.error(
                "Cannot interpret the result of creating a Salesforce contact; error -> %s", validation_error
            )
            return None

    # end method definition

"""Pydantic models for the Microsoft Graph API used by the M365 class (see m365.py).

The module contains:
* OData foundation (Graph is an OData V4 service): odata_literal() formats values for $filter, ODataCondition
  marks the fields of the query models that become $filter conditions, M365QueryModel builds the query options
  ($filter, $select, $orderby, $expand, $search, $top) and M365ODataIterator reads collections page by page
  (following @odata.nextLink). This part has no dependency on other pyxecm classes.
* Query models (e.g. M365UserQueryModel) - the criteria of the list methods M365.get_<objects>() / iter_<objects>().
* Response models (e.g. M365UserResponseModel) - typed results of the read and create methods.
* Create models (e.g. M365UserModel) - validated input of M365.add_user() / add_group(), converted into the
  request body with to_graph().

Class hierarchy - the subclasses mostly declare fields, the behavior comes from the base classes:

    M365ResponseModel                 parse Graph entities, keep unmodelled properties, str() = compact JSON
    └── *ResponseModel                results of M365.get_*() / iter_*() / add_*()
    M365QueryModel                    to_odata() = $filter / $select / $orderby / $expand / $search
    └── *QueryModel                   criteria of M365.get_*s() / iter_*s()
    M365CreateModel                   validated input, to_graph() = request body
    └── *Model                        data of M365.add_user() / add_group()

Graph property names are camel case ("userPrincipalName"); the attributes of the models are the snake case
names ("user_principal_name"). Both can be used to initialize the models; serialization uses the Graph names.
Properties that are not modelled are kept as they are (M365ResponseModel.get_field()).

See https://learn.microsoft.com/en-us/graph/query-parameters for the OData query options of Graph and
https://learn.microsoft.com/en-us/graph/aad-advanced-queries for the "advanced queries" on directory objects.
"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Annotated, Any, ClassVar, Literal
from urllib.parse import quote, urlencode

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, field_validator, model_validator
from pydantic.alias_generators import to_camel

# ---------------------------------------------------------------------------
# OData foundation (OData V4 - no dependency on other pyxecm classes)
# ---------------------------------------------------------------------------

# Entities requested per page if the endpoint supports $top. Graph allows up to 999 for directory objects:
ODATA_PAGE_SIZE = 100

# Operators that need an "advanced query" on directory objects (header ConsistencyLevel: eventual and $count=true):
ODATA_ADVANCED_OPERATORS = ("ne", "endswith")

# A Graph property that is not modelled but may be changed by an update: a camel case name ("mobilePhone") or a
# directory extension property ("extension_<app ID without dashes>_<name>"):
GRAPH_PROPERTY_PATTERN = r"[a-z][A-Za-z0-9]*|extension_[0-9a-f]{32}_[A-Za-z0-9_]+"

# A property path of $select / $orderby / $expand, e.g. "displayName" or "teamsAppDefinition/displayName":
ODataProperty = Annotated[str, StringConstraints(pattern=r"^[A-Za-z@][A-Za-z0-9_.@]*(/[A-Za-z][A-Za-z0-9_.]*)*$")]


def odata_literal(value: str | bool | float | Decimal | date | datetime) -> str:
    """Format a value as OData V4 URI literal (for $filter conditions).

    Args:
        value (str | bool | float | Decimal | date | datetime):
            The Python value.

    Returns:
        str:
            The literal: 'O''Brien' (strings quoted, quotes doubled), true / false, 42,
            2026-10-10 (dates) or 2026-10-10T08:00:00Z (date-times, converted to UTC; naive ones taken as UTC).

    """

    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, int | float | Decimal):
        return str(value)

    return "'{}'".format(str(value).replace("'", "''"))


# end function definition


def odata_query_string(params: dict[str, str]) -> str:
    """Encode query options for a Graph URL - spaces as %20 and the OData syntax characters unescaped.

    Graph doesn't read "+" as a space in all expressions (requests encodes spaces as "+"), so the query string
    is built here and appended to the URL.

    Args:
        params (dict[str, str]):
            The query options, e.g. {"$filter": "displayName eq 'Sales'", "$top": "100"}.

    Returns:
        str:
            The query string without "?", e.g. "$filter=displayName%20eq%20'Sales'&$top=100".

    """

    return urlencode(params, quote_via=quote, safe="$,'()/:@*")


# end function definition


@dataclass(frozen=True)
class ODataCondition:
    """Describes how a field of a query model becomes a condition of the OData $filter.

    Used as metadata of the query model fields, e.g. Annotated[str | None, ODataCondition("department")].
    Fields that are None (or empty lists) are not part of the filter.

    Attributes:
        property (str):
            The OData property (path), e.g. "department" or "teamsAppDefinition/displayName".
        operator (Literal["eq", "ne", "ge", "le", "startswith", "endswith", "contains", "any"]):
            "eq" (default - a list of values becomes "property in (...)"), "ne", "ge" / "le" (ranges),
            "startswith" / "endswith" / "contains" (text functions - a list matches any of the values) or
            "any" (a collection property contains the value, e.g. groupTypes/any(x:x eq 'Unified')).
        value (object):
            A fixed value for bool fields: the condition is used if the field is True, e.g.
            ODataCondition("groupTypes", "any", value="Unified"). None = the field value is used.

    """

    property: str
    operator: Literal["eq", "ne", "ge", "le", "startswith", "endswith", "contains", "any"] = "eq"
    value: object = None

    def is_advanced(self) -> bool:
        """Check whether the condition needs an advanced query on directory objects.

        Returns:
            bool:
                True for the operators "ne" and "endswith".

        """

        return self.operator in ODATA_ADVANCED_OPERATORS

    def to_filter(self, value: object) -> str | None:
        """Return the $filter condition for a field value.

        Args:
            value (object):
                The (not empty) value of the query model field.

        Returns:
            str | None:
                The condition, e.g. "department in ('Sales', 'Finance')", or None if a field with a fixed value
                is False (no condition).

        """

        if self.value is not None:
            if value is not True:
                return None
            value = self.value

        values = value if isinstance(value, list | tuple) else [value]

        if self.operator == "eq" and len(values) > 1:
            return "{} in ({})".format(self.property, ", ".join(odata_literal(item) for item in values))

        def condition(single_value: object) -> str:
            literal = odata_literal(single_value)
            match self.operator:
                case "startswith" | "endswith" | "contains":
                    return "{}({}, {})".format(self.operator, self.property, literal)
                case "any":
                    return "{}/any(x:x eq {})".format(self.property, literal)
                case _:
                    return "{} {} {}".format(self.property, self.operator, literal)

        result = " or ".join(condition(single_value) for single_value in values)

        return "({})".format(result) if len(values) > 1 else result

    # end method definition


class M365ODataReadError(Exception):
    """Raised by the page reader of M365ODataIterator to end the iteration because of an error."""


class M365ODataIterator[T: BaseModel](Iterator[T]):
    """Iterator over the entities of a Graph collection (e.g. users) - read page by page while iterating.

    Only one page is held in memory at a time. Errors are logged and end the iteration; afterwards the attribute
    'failed' tells whether the iteration ended because of an error (True) or because all entities have been
    read (False).

    Example:
        >>> users = m365.iter_users(query=M365UserQueryModel(department="Sales"))
        >>> for user in users:
        ...     print(user.display_name, user.mail)
        >>> if users.failed:
        ...     print("Not all users could be read!")

    """

    def __init__(self, entities: Iterator[T]) -> None:
        """Initialize the iterator.

        Args:
            entities (Iterator[T]):
                The underlying generator that reads the entities page by page.

        """

        self._entities = entities
        self.failed = False

    # end method definition

    def __next__(self) -> T:
        """Return the next entity (reading the next page from Graph if required).

        Returns:
            T:
                The next entity.

        Raises:
            StopIteration:
                If all entities have been read or an error occurred (see 'failed').

        """

        try:
            return next(self._entities)
        except M365ODataReadError:
            self.failed = True
            raise StopIteration from None

    # end method definition


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------


class M365ResponseModel(BaseModel):
    """Base class of all models for entities read from Microsoft Graph.

    The common properties are typed; every other property is kept as it is (pydantic "extra" fields, see
    get_field()). The "@odata.context" annotation of single entities is dropped; "@odata.type" is kept as
    odata_type (it tells e.g. users and groups apart in group memberships).

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    odata_type: str | None = Field(
        default=None, alias="@odata.type", description="OData type, e.g. '#microsoft.graph.user'."
    )

    @model_validator(mode="before")
    @classmethod
    def drop_odata_context(cls, data: object) -> object:
        """Drop the "@odata.context" annotation (the metadata URL of the response).

        Args:
            data (object):
                The entity as Graph returns it.

        Returns:
            object:
                The entity without the annotation.

        """

        if isinstance(data, dict) and "@odata.context" in data:
            return {key: value for key, value in data.items() if key != "@odata.context"}

        return data

    # end method definition

    def get_field(self, name: str) -> object:
        """Get a property of the entity by its Graph name or attribute name - modelled or not.

        Args:
            name (str):
                The Graph property name (e.g. "userPrincipalName", "onPremisesSamAccountName") or the attribute
                name (e.g. "user_principal_name").

        Returns:
            object:
                The value, or None if the entity doesn't have the property.

        """

        for attribute, info in type(self).model_fields.items():
            if name in (attribute, info.alias):
                return getattr(self, attribute)

        return (self.model_extra or {}).get(name)

    # end method definition

    def __repr__(self) -> str:
        """Return the entity as compact JSON with the Graph names, without empty (None) values.

        This is also what str() returns - for single models and for lists of models.

        """

        return self.model_dump_json(by_alias=True, exclude_none=True)

    # end method definition

    __str__ = __repr__


class M365QueryModel(BaseModel):
    """Base class of the query models of the M365 list methods (get_<objects>() / iter_<objects>()).

    The fields of the subclasses are the search criteria. Fields with an ODataCondition in their metadata become
    conditions of the $filter (all conditions must match); fields that are None (or empty lists) are ignored.
    to_odata() returns the query options; the limit and the page size control the paging
    (see M365._iter_collection()). The base class itself (no criteria) reads a whole collection.

    The subclasses define (all optional):
    * DEFAULT_SELECT: the properties read if 'select' is not given (Graph returns a default set otherwise).
    * SORT_PROPERTIES: the $orderby properties of the sort_by values.
    * EXPAND: the $expand expression that is always used (e.g. the app definitions of Teams apps).
    * SUPPORTS_TOP: whether the endpoint supports $top - otherwise the limit is applied while reading.
    * ADVANCED_QUERIES: whether the endpoint supports advanced queries (directory objects: users, groups,
      members) - needed for $search, $count, "ne", "endswith" and for $orderby together with $filter.

    """

    model_config = ConfigDict(
        extra="forbid",
        validate_default=True,
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    DEFAULT_SELECT: ClassVar[list[str]] = []
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {}
    EXPAND: ClassVar[str] = ""
    SUPPORTS_TOP: ClassVar[bool] = False
    ADVANCED_QUERIES: ClassVar[bool] = False

    select: list[ODataProperty] | None = Field(
        default=None, description="The properties to read ($select) - replaces the default properties."
    )
    extra_fields: list[ODataProperty] | None = Field(
        default=None, description="Further properties to read in addition to the default properties."
    )
    filter: str | None = Field(
        default=None,
        description="An additional OData $filter expression, combined with the criteria by 'and', "
        'e.g. "createdDateTime ge 2026-01-01T00:00:00Z".',
    )
    limit: int | None = Field(default=None, ge=1, description="Maximum number of results. None = all results.")
    sort_direction: Literal["asc", "desc"] = Field(default="asc", description="Sort direction.")
    page_size: int = Field(
        default=ODATA_PAGE_SIZE, ge=1, le=999, description="Entities requested per page ($top), if supported."
    )

    def conditions(self) -> list[str]:
        """Return the $filter conditions of the criteria (fields with an ODataCondition) and of 'filter'.

        Returns:
            list[str]:
                The conditions, e.g. ["department eq 'Sales'", "accountEnabled eq true"].

        """

        conditions = []
        for name, info in type(self).model_fields.items():
            marker = next((item for item in info.metadata if isinstance(item, ODataCondition)), None)
            value = getattr(self, name)
            if marker is None or value is None or value == []:
                continue
            condition = marker.to_filter(value=value)
            if condition:
                conditions.append(condition)
        if self.filter:
            conditions.append("({})".format(self.filter) if " or " in self.filter else self.filter)

        return conditions

    # end method definition

    def is_advanced(self) -> bool:
        """Check whether the query needs an advanced query (header ConsistencyLevel: eventual and $count=true).

        Returns:
            bool:
                True for queries with $search, with "ne" / "endswith" conditions or with a sort order and a
                filter - on endpoints that support advanced queries (ADVANCED_QUERIES).

        """

        if not self.ADVANCED_QUERIES:
            return False
        if getattr(self, "search", None):
            return True
        if getattr(self, "sort_by", None) and self.conditions():
            return True
        for name, info in type(self).model_fields.items():
            marker = next((item for item in info.metadata if isinstance(item, ODataCondition)), None)
            value = getattr(self, name)
            if marker and marker.is_advanced() and value is not None and value != [] and value is not False:
                return True

        return False

    # end method definition

    def search_expression(self) -> str | None:
        """Return the $search expression - for the query models that have a 'search' field.

        Returns:
            str | None:
                E.g. '"displayName:sales" OR "mail:sales"' (the search term in each SEARCH_PROPERTIES
                property - tokenized, case-insensitive), or None without a search term.

        """

        term = getattr(self, "search", None)
        properties = getattr(self, "SEARCH_PROPERTIES", ["displayName"])
        if not term:
            return None
        term = term.replace('"', "")

        return " OR ".join('"{}:{}"'.format(prop, term) for prop in properties)

    # end method definition

    def to_odata(self) -> dict[str, str]:
        """Return the OData query options of the query (without $top, which the paging sets).

        Returns:
            dict[str, str]:
                The query options, e.g. {"$filter": "department eq 'Sales'", "$select": "id,displayName",
                "$orderby": "displayName asc"}.

        """

        params: dict[str, str] = {}
        conditions = self.conditions()
        if conditions:
            params["$filter"] = " and ".join(conditions)
        select = list(dict.fromkeys([*(self.select or self.DEFAULT_SELECT), *(self.extra_fields or [])]))
        if select:
            params["$select"] = ",".join(select)
        sort_by = getattr(self, "sort_by", None)
        if sort_by:
            params["$orderby"] = "{} {}".format(self.SORT_PROPERTIES[sort_by], self.sort_direction)
        if self.EXPAND:
            params["$expand"] = self.EXPAND
        search = self.search_expression() if self.ADVANCED_QUERIES else None
        if search:
            params["$search"] = search
        if self.is_advanced():
            params["$count"] = "true"

        return params

    # end method definition


class M365CreateModel(BaseModel):
    """Base class of the models for entities created in Microsoft Graph.

    to_graph() returns the body of the create request, to_graph_update() validates the changes of an update.
    The aliases of the fields are the Graph property names (camel case, explicit aliases where the names differ,
    e.g. first_name -> "givenName"); both names can be used to initialize the models and in updates.

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        extra="forbid",
        validate_by_name=True,
        validate_by_alias=True,
        str_strip_whitespace=True,
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    # Fields that can't be changed with an update (PATCH) - with the reason, e.g. a method to use instead:
    NOT_UPDATABLE: ClassVar[dict[str, str]] = {}

    @classmethod
    def to_graph_update(cls, changes: dict) -> dict:
        """Return the body to update (PATCH) individual properties of an existing entity.

        Each changed value of a modelled field is validated and serialized with the definition of that field
        (type, length, pattern) - so updates get the same treatment as creates. Validations that span several
        fields are not applied, as the other properties of the entity are not known. Properties that are not
        modelled are passed on with their Graph name (camel case, e.g. "mobilePhone", or a directory extension
        "extension_<app ID>_<name>"). None clears a property that is not required.

        Args:
            changes (dict):
                The properties to change - with snake case attribute names or Graph names, e.g.
                {"department": "Sales", "jobTitle": "Manager", "mobilePhone": "+49 123"}.

        Returns:
            dict:
                The body with Graph property names.

        Raises:
            ValueError:
                If a property is unknown (not a Graph name), can't be changed (NOT_UPDATABLE), is given twice or
                has an invalid value (pydantic.ValidationError is a ValueError).

        Example:
            >>> M365UserModel.to_graph_update({"first_name": "Jane", "location": "de", "mobilePhone": "+49 123"})
            {'givenName': 'Jane', 'usageLocation': 'DE', 'mobilePhone': '+49 123'}

        """

        fields = {}
        for name, info in cls.model_fields.items():
            fields[name] = (name, info)
            if info.alias:
                fields[info.alias] = (name, info)

        body = {}
        for key, value in changes.items():
            name, info = fields.get(key, (None, None))
            if info is None:
                if not re.fullmatch(GRAPH_PROPERTY_PATTERN, str(key)):
                    message = (
                        "Unknown property -> '{}' for {} - use the modelled fields or the Graph name of a property "
                        "(e.g. 'mobilePhone')".format(key, cls.__name__)
                    )
                    raise ValueError(message)
                if key in body:
                    message = "Property -> '{}' given twice, with the attribute and the Graph name".format(key)
                    raise ValueError(message)
                body[key] = value
                continue
            if name in cls.NOT_UPDATABLE:
                message = "Field -> '{}' of {} cannot be changed - {}".format(
                    key, cls.__name__, cls.NOT_UPDATABLE[name]
                )
                raise ValueError(message)
            graph_name = info.alias or name
            if graph_name in body:
                message = "Property -> '{}' given twice, with the attribute and the Graph name".format(graph_name)
                raise ValueError(message)
            if value is None:
                if info.is_required():
                    message = "Field -> '{}' of {} is required and cannot be cleared".format(key, cls.__name__)
                    raise ValueError(message)
                body[graph_name] = None
                continue
            adapter = TypeAdapter(info.rebuild_annotation())
            validated = adapter.validate_python(value.strip() if isinstance(value, str) else value)
            body[graph_name] = adapter.dump_python(validated, mode="json")

        return body

    # end method definition


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


# Inherits from M365ResponseModel. Result of M365.get_user(), get_users(), iter_users(), add_user() and
# assign_license_to_user().
class M365UserResponseModel(M365ResponseModel):
    """A Microsoft 365 (Entra ID) user."""

    id: str | None = Field(default=None, description="ID (GUID) of the user.")
    display_name: str | None = Field(default=None, description="Display name, e.g. 'Bob Davis'.")
    given_name: str | None = Field(default=None, description="First name.")
    surname: str | None = Field(default=None, description="Last name.")
    user_principal_name: str | None = Field(default=None, description="Sign-in name, e.g. 'bdavis@example.com'.")
    mail: str | None = Field(default=None, description="Email address.")
    job_title: str | None = Field(default=None, description="Job title.")
    department: str | None = Field(default=None, description="Department.")
    company_name: str | None = Field(default=None, description="Company name.")
    office_location: str | None = Field(default=None, description="Office location.")
    mobile_phone: str | None = Field(default=None, description="Mobile phone number.")
    business_phones: list[str] | None = Field(default=None, description="Business phone numbers.")
    preferred_language: str | None = Field(default=None, description="Preferred language, e.g. 'en-US'.")
    usage_location: str | None = Field(default=None, description="Usage location (ISO country code) for licenses.")
    country: str | None = Field(default=None, description="Country.")
    city: str | None = Field(default=None, description="City.")
    account_enabled: bool | None = Field(default=None, description="Whether the account is enabled.")
    user_type: str | None = Field(default=None, description="'Member' or 'Guest'.")
    employee_id: str | None = Field(default=None, description="Employee ID.")
    created_date_time: datetime | None = Field(default=None, description="Creation time.")


# Inherits from M365QueryModel. Query of M365.get_users() and iter_users().
class M365UserQueryModel(M365QueryModel):
    """Criteria of a user search. All given criteria must match."""

    SUPPORTS_TOP: ClassVar[bool] = True
    ADVANCED_QUERIES: ClassVar[bool] = True
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {
        "display_name": "displayName",
        "user_principal_name": "userPrincipalName",
    }
    SEARCH_PROPERTIES: ClassVar[list[str]] = ["displayName", "mail", "userPrincipalName"]

    display_name: Annotated[str | list[str] | None, ODataCondition("displayName")] = Field(
        default=None, description="Exact display name(s)."
    )
    display_name_starts_with: Annotated[str | None, ODataCondition("displayName", "startswith")] = Field(
        default=None, description="Start of the display name (case-insensitive)."
    )
    user_principal_name: Annotated[str | list[str] | None, ODataCondition("userPrincipalName")] = Field(
        default=None, description="Exact sign-in name(s)."
    )
    mail: Annotated[str | list[str] | None, ODataCondition("mail")] = Field(
        default=None, description="Exact email address(es)."
    )
    given_name: Annotated[str | None, ODataCondition("givenName")] = Field(default=None, description="First name.")
    surname: Annotated[str | None, ODataCondition("surname")] = Field(default=None, description="Last name.")
    department: Annotated[str | list[str] | None, ODataCondition("department")] = Field(
        default=None, description="Department(s)."
    )
    job_title: Annotated[str | None, ODataCondition("jobTitle")] = Field(default=None, description="Job title.")
    company_name: Annotated[str | None, ODataCondition("companyName")] = Field(
        default=None, description="Company name."
    )
    country: Annotated[str | None, ODataCondition("country")] = Field(default=None, description="Country.")
    account_enabled: Annotated[bool | None, ODataCondition("accountEnabled")] = Field(
        default=None, description="True = only enabled, False = only disabled accounts."
    )
    user_type: Annotated[Literal["Member", "Guest"] | None, ODataCondition("userType")] = Field(
        default=None, description="Members or guests."
    )
    search: str | None = Field(
        default=None, description="Search term - in display name, email and sign-in name (word start, any case)."
    )
    sort_by: Literal["display_name", "user_principal_name"] | None = Field(default=None, description="Sort order.")


# Inherits from M365CreateModel. Input of M365.add_user().
class M365UserModel(M365CreateModel):
    """Data of a new Microsoft 365 user."""

    email: Annotated[str, StringConstraints(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")] = Field(
        alias="userPrincipalName", description="Sign-in name and email address - the unique identifier of the user."
    )
    password: str = Field(min_length=1, description="Initial password.")
    first_name: str = Field(default="", alias="givenName", description="First name.")
    last_name: str = Field(default="", alias="surname", description="Last name.")
    location: Annotated[str, StringConstraints(pattern=r"^[A-Za-z]{2}$", to_upper=True)] = Field(
        default="US",
        alias="usageLocation",
        description="Usage location - ISO 3166-1 alpha-2 country code (needed for licenses).",
    )
    department: str = Field(default="", description="Department.")
    company_name: str = Field(default="Innovate", description="Company name.")
    job_title: str = Field(default="", description="Job title.")
    account_enabled: bool = Field(default=True, description="Whether the account is enabled.")
    force_change_password: bool = Field(
        default=False,
        alias="forceChangePasswordNextSignIn",
        description="Whether to change the password at next sign-in.",
    )

    def to_graph(self) -> dict[str, Any]:
        """Return the body of the create request.

        Returns:
            dict[str, Any]:
                The user properties in Graph names.

        """

        body: dict[str, Any] = {
            "accountEnabled": self.account_enabled,
            "displayName": " ".join(name for name in (self.first_name, self.last_name) if name) or self.email,
            "mailNickname": self.email.split("@", maxsplit=1)[0],
            "userPrincipalName": self.email,
            "passwordProfile": {
                "forceChangePasswordNextSignIn": self.force_change_password,
                "password": self.password,
            },
            "usageLocation": self.location,
        }
        optional = {
            "givenName": self.first_name,
            "surname": self.last_name,
            "department": self.department,
            "companyName": self.company_name,
            "jobTitle": self.job_title,
        }
        body.update({key: value for key, value in optional.items() if value})

        return body

    # end method definition

    @classmethod
    def to_graph_update(cls, changes: dict) -> dict:
        """Return the body to update (PATCH) individual properties of an existing user.

        Like M365CreateModel.to_graph_update() - password and force_change_password become the passwordProfile.

        Args:
            changes (dict):
                The properties to change - with snake case attribute names or Graph names, e.g.
                {"password": "...", "force_change_password": False} or {"department": "Sales"}.

        Returns:
            dict:
                The body with Graph property names.

        Raises:
            ValueError:
                If a property is unknown, is given twice or has an invalid value.

        Example:
            >>> M365UserModel.to_graph_update({"password": "Secret1!", "department": "Sales"})
            {'department': 'Sales', 'passwordProfile': {'password': 'Secret1!'}}

        """

        changes = dict(changes)
        profile = {}
        for name, graph_name in (("password", "password"), ("force_change_password", "forceChangePasswordNextSignIn")):
            if name in changes and graph_name in changes and name != graph_name:
                message = "Property -> '{}' given twice, with the attribute and the Graph name".format(graph_name)
                raise ValueError(message)
            if name in changes or graph_name in changes:
                value = changes.pop(name) if name in changes else changes.pop(graph_name)
                adapter = TypeAdapter(cls.model_fields[name].rebuild_annotation())
                profile[graph_name] = adapter.validate_python(value)

        body = super().to_graph_update(changes)
        if profile:
            if "passwordProfile" in body:
                message = "Password given twice, as password / force_change_password and as passwordProfile"
                raise ValueError(message)
            body["passwordProfile"] = profile

        return body

    # end method definition


# Inherits from M365ResponseModel. Part of M365LicenseDetailResponseModel.
class M365ServicePlanResponseModel(M365ResponseModel):
    """A service plan of a license, e.g. 'TEAMS1'."""

    service_plan_id: str | None = Field(default=None, description="ID of the service plan.")
    service_plan_name: str | None = Field(default=None, description="Name of the service plan.")
    provisioning_status: str | None = Field(default=None, description="E.g. 'Success' or 'Disabled'.")
    applies_to: str | None = Field(default=None, description="'User' or 'Company'.")


# Inherits from M365ResponseModel. Result of M365.get_user_licenses().
class M365LicenseDetailResponseModel(M365ResponseModel):
    """A license (SKU) assigned to a user."""

    id: str | None = Field(default=None, description="ID of the license detail.")
    sku_id: str | None = Field(default=None, description="ID (GUID) of the SKU.")
    sku_part_number: str | None = Field(default=None, description="Name of the SKU, e.g. 'ENTERPRISEPREMIUM'.")
    service_plans: list[M365ServicePlanResponseModel] | None = Field(default=None, description="Service plans.")


# Inherits from M365ResponseModel. Result of M365.get_user_drive() and get_sharepoint_site_drive().
class M365DriveResponseModel(M365ResponseModel):
    """A drive - the OneDrive of a user or a document library of a SharePoint site."""

    id: str | None = Field(default=None, description="ID of the drive.")
    name: str | None = Field(default=None, description="Name, e.g. 'OneDrive' or 'Documents'.")
    description: str | None = Field(default=None, description="Description.")
    drive_type: str | None = Field(default=None, description="'personal', 'business' or 'documentLibrary'.")
    web_url: str | None = Field(default=None, description="URL of the drive.")
    created_date_time: datetime | None = Field(default=None, description="Creation time.")
    last_modified_date_time: datetime | None = Field(default=None, description="Time of the last change.")
    owner: dict[str, Any] | None = Field(default=None, description="Owner (identity set).")
    quota: dict[str, Any] | None = Field(default=None, description="Storage quota (total, used, remaining, ...).")


# ---------------------------------------------------------------------------
# Groups and memberships
# ---------------------------------------------------------------------------


# Inherits from M365ResponseModel. Result of M365.get_group(), get_groups(), iter_groups() and add_group().
class M365GroupResponseModel(M365ResponseModel):
    """A Microsoft 365 (Entra ID) group."""

    id: str | None = Field(default=None, description="ID (GUID) of the group - also the ID of its team.")
    display_name: str | None = Field(default=None, description="Name of the group.")
    description: str | None = Field(default=None, description="Description.")
    mail: str | None = Field(default=None, description="Email address.")
    mail_nickname: str | None = Field(default=None, description="Email alias.")
    mail_enabled: bool | None = Field(default=None, description="Whether the group has a mailbox.")
    security_enabled: bool | None = Field(default=None, description="Whether it is a security group.")
    group_types: list[str] | None = Field(default=None, description="E.g. ['Unified'] for Microsoft 365 groups.")
    visibility: str | None = Field(default=None, description="'Public', 'Private' or 'HiddenMembership'.")
    resource_provisioning_options: list[str] | None = Field(
        default=None, description="E.g. ['Team'] if the group has a team."
    )
    created_date_time: datetime | None = Field(default=None, description="Creation time.")


# Inherits from M365QueryModel. Query of M365.get_groups() and iter_groups().
class M365GroupQueryModel(M365QueryModel):
    """Criteria of a group search. All given criteria must match."""

    SUPPORTS_TOP: ClassVar[bool] = True
    ADVANCED_QUERIES: ClassVar[bool] = True
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {"display_name": "displayName"}
    SEARCH_PROPERTIES: ClassVar[list[str]] = ["displayName", "mail", "description"]

    display_name: Annotated[str | list[str] | None, ODataCondition("displayName")] = Field(
        default=None, description="Exact group name(s)."
    )
    display_name_starts_with: Annotated[str | None, ODataCondition("displayName", "startswith")] = Field(
        default=None, description="Start of the group name (case-insensitive)."
    )
    mail: Annotated[str | list[str] | None, ODataCondition("mail")] = Field(
        default=None, description="Exact email address(es)."
    )
    mail_nickname: Annotated[str | None, ODataCondition("mailNickname")] = Field(
        default=None, description="Email alias."
    )
    unified: Annotated[bool | None, ODataCondition("groupTypes", "any", value="Unified")] = Field(
        default=None, description="True = only Microsoft 365 (unified) groups."
    )
    has_team: Annotated[bool | None, ODataCondition("resourceProvisioningOptions", "any", value="Team")] = Field(
        default=None, description="True = only groups with a team."
    )
    security_enabled: Annotated[bool | None, ODataCondition("securityEnabled")] = Field(
        default=None, description="Only security groups (True) or only other groups (False)."
    )
    mail_enabled: Annotated[bool | None, ODataCondition("mailEnabled")] = Field(
        default=None, description="Only groups with (True) or without (False) a mailbox."
    )
    search: str | None = Field(
        default=None, description="Search term - in name, email and description (word start, any case)."
    )
    sort_by: Literal["display_name"] | None = Field(default=None, description="Sort order.")


# Inherits from M365CreateModel. Input of M365.add_group().
class M365GroupModel(M365CreateModel):
    """Data of a new Microsoft 365 (unified) group."""

    NOT_UPDATABLE: ClassVar[dict[str, str]] = {
        "owners": "use M365.add_group_owner()",
        "members": "use M365.add_group_member()",
        "resource_behavior_options": "it can only be set when the group is created",
    }

    name: str = Field(min_length=1, alias="displayName", description="Name (display name) of the group.")
    description: str = Field(default="", description="Description.")
    security_enabled: bool = Field(default=False, description="Whether it is also a security group.")
    mail_enabled: bool = Field(default=True, description="Whether the group has a mailbox.")
    visibility: Literal["Public", "Private", "HiddenMembership"] = Field(default="Public", description="Visibility.")
    mail_nickname: str = Field(default="", description="Email alias. Default: the name without spaces.")
    owners: list[str] = Field(default_factory=list, description="IDs of the owners (users).")
    members: list[str] = Field(default_factory=list, description="IDs of the members (users or groups).")
    resource_behavior_options: list[str] = Field(
        default_factory=list, description="E.g. ['WelcomeEmailDisabled', 'HideGroupInOutlook']."
    )

    def to_graph(self, directory_objects_url: str) -> dict[str, Any]:
        """Return the body of the create request.

        Args:
            directory_objects_url (str):
                The URL of the directoryObjects collection - the owners and members are bound by their URL.

        Returns:
            dict[str, Any]:
                The group properties in Graph names.

        """

        body: dict[str, Any] = {
            "displayName": self.name,
            "mailEnabled": self.mail_enabled,
            "mailNickname": self.mail_nickname or self.name.replace(" ", ""),
            "securityEnabled": self.security_enabled,
            "groupTypes": ["Unified"],
            "visibility": self.visibility,
        }
        if self.description:
            body["description"] = self.description
        if self.owners:
            body["owners@odata.bind"] = [directory_objects_url + "/" + owner for owner in self.owners]
        if self.members:
            body["members@odata.bind"] = [directory_objects_url + "/" + member for member in self.members]
        if self.resource_behavior_options:
            body["resourceBehaviorOptions"] = self.resource_behavior_options

        return body

    # end method definition


# Inherits from M365ResponseModel. Result of M365.get_group_members() and get_group_owners().
class M365DirectoryObjectResponseModel(M365ResponseModel):
    """A member or owner of a group - a user, a group or another directory object (see object_type)."""

    id: str | None = Field(default=None, description="ID (GUID) of the directory object.")
    display_name: str | None = Field(default=None, description="Display name.")
    mail: str | None = Field(default=None, description="Email address.")
    user_principal_name: str | None = Field(default=None, description="Sign-in name (users only).")

    @property
    def object_type(self) -> str | None:
        """The type of the directory object, e.g. 'user', 'group' or 'servicePrincipal'."""

        return self.odata_type.removeprefix("#microsoft.graph.") if self.odata_type else None


# Inherits from M365QueryModel. Query of M365.get_group_members() and get_group_owners().
class M365GroupMemberQueryModel(M365QueryModel):
    """Criteria for the members or owners of a group. All given criteria must match."""

    SUPPORTS_TOP: ClassVar[bool] = True
    ADVANCED_QUERIES: ClassVar[bool] = True
    DEFAULT_SELECT: ClassVar[list[str]] = ["id", "displayName", "mail", "userPrincipalName"]
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {"display_name": "displayName"}

    member_type: Literal["user", "group"] | None = Field(
        default=None, description="Only users or only groups (the members are read with a type cast)."
    )
    display_name_starts_with: Annotated[str | None, ODataCondition("displayName", "startswith")] = Field(
        default=None, description="Start of the display name (case-insensitive)."
    )
    sort_by: Literal["display_name"] | None = Field(default=None, description="Sort order.")

    def is_advanced(self) -> bool:
        """Check whether the query needs an advanced query - members can only be filtered or cast with one.

        Returns:
            bool:
                True if there are conditions, a type cast or a sort order.

        """

        return bool(self.conditions() or self.member_type or self.sort_by) or super().is_advanced()

    # end method definition


# ---------------------------------------------------------------------------
# Teams, channels and tabs
# ---------------------------------------------------------------------------


# Inherits from M365ResponseModel. Result of M365.get_team().
class M365TeamResponseModel(M365ResponseModel):
    """A Microsoft Teams team (its ID is the ID of its group)."""

    id: str | None = Field(default=None, description="ID of the team (= ID of the group).")
    display_name: str | None = Field(default=None, description="Name of the team.")
    description: str | None = Field(default=None, description="Description.")
    visibility: str | None = Field(default=None, description="'public' or 'private'.")
    web_url: str | None = Field(default=None, description="Link to the team in Teams.")
    is_archived: bool | None = Field(default=None, description="Whether the team is archived.")
    internal_id: str | None = Field(default=None, description="Internal ID of the team.")
    member_settings: dict[str, Any] | None = Field(default=None, description="Member settings.")
    guest_settings: dict[str, Any] | None = Field(default=None, description="Guest settings.")
    messaging_settings: dict[str, Any] | None = Field(default=None, description="Messaging settings.")
    fun_settings: dict[str, Any] | None = Field(default=None, description="Fun settings (giphy, stickers, ...).")


# Inherits from M365ResponseModel. Result of M365.get_team_channels().
class M365ChannelResponseModel(M365ResponseModel):
    """A channel of a team."""

    id: str | None = Field(default=None, description="ID of the channel.")
    display_name: str | None = Field(default=None, description="Name, e.g. 'General'.")
    description: str | None = Field(default=None, description="Description.")
    membership_type: str | None = Field(default=None, description="'standard', 'private' or 'shared'.")
    email: str | None = Field(default=None, description="Email address of the channel.")
    web_url: str | None = Field(default=None, description="Link to the channel in Teams.")
    created_date_time: datetime | None = Field(default=None, description="Creation time.")


# Inherits from M365QueryModel. Query of M365.get_team_channels().
class M365ChannelQueryModel(M365QueryModel):
    """Criteria for the channels of a team. All given criteria must match."""

    display_name: Annotated[str | None, ODataCondition("displayName")] = Field(
        default=None, description="Exact channel name."
    )
    membership_type: Annotated[Literal["standard", "private", "shared"] | None, ODataCondition("membershipType")] = (
        Field(default=None, description="Membership type.")
    )


# Inherits from M365ResponseModel. Part of M365TeamsAppResponseModel and M365TeamsAppInstallationResponseModel.
class M365TeamsAppDefinitionResponseModel(M365ResponseModel):
    """A definition (version) of a Teams app."""

    id: str | None = Field(default=None, description="ID of the app definition.")
    teams_app_id: str | None = Field(default=None, description="ID of the app in the catalog.")
    display_name: str | None = Field(default=None, description="Name of the app.")
    version: str | None = Field(default=None, description="Version of the app, e.g. '24.4.0'.")
    description: str | None = Field(default=None, description="Description.")
    publishing_state: str | None = Field(default=None, description="'submitted', 'rejected' or 'published'.")
    last_modified_date_time: datetime | None = Field(default=None, description="Time of the last change.")


# Inherits from M365ResponseModel. Result of M365.get_teams_apps(), get_teams_app() and upload_teams_app().
class M365TeamsAppResponseModel(M365ResponseModel):
    """A Teams app in the app catalog of the tenant."""

    id: str | None = Field(default=None, description="ID of the app in the catalog (the internal app ID).")
    external_id: str | None = Field(default=None, description="ID from the app manifest (the external app ID).")
    display_name: str | None = Field(default=None, description="Name of the app.")
    distribution_method: str | None = Field(default=None, description="'store', 'organization' or 'sideloaded'.")
    app_definitions: list[M365TeamsAppDefinitionResponseModel] | None = Field(
        default=None, description="The definitions (versions) of the app."
    )

    @property
    def version(self) -> str | None:
        """The version of the (first) app definition - the version in the catalog."""

        return self.app_definitions[0].version if self.app_definitions else None


# Inherits from M365QueryModel. Query of M365.get_teams_apps().
class M365TeamsAppQueryModel(M365QueryModel):
    """Criteria of a search in the app catalog. All given criteria must match."""

    EXPAND: ClassVar[str] = "appDefinitions"

    external_id: Annotated[str | None, ODataCondition("externalId")] = Field(
        default=None, description="External app ID (from the app manifest)."
    )
    display_name: Annotated[str | None, ODataCondition("displayName")] = Field(
        default=None, description="Exact app name."
    )
    display_name_contains: Annotated[str | None, ODataCondition("displayName", "contains")] = Field(
        default=None, description="Part of the app name."
    )
    distribution_method: Annotated[
        Literal["store", "organization", "sideloaded"] | None, ODataCondition("distributionMethod")
    ] = Field(default=None, description="How the app is distributed.")


# Inherits from M365ResponseModel. Result of M365.get_teams_apps_of_user() and get_teams_apps_of_team().
class M365TeamsAppInstallationResponseModel(M365ResponseModel):
    """A Teams app installed for a user or a team."""

    id: str | None = Field(default=None, description="ID of the installation.")
    teams_app: M365TeamsAppResponseModel | None = Field(default=None, description="The app.")
    teams_app_definition: M365TeamsAppDefinitionResponseModel | None = Field(
        default=None, description="The installed definition (version) of the app."
    )


# Inherits from M365QueryModel. Query of M365.get_teams_apps_of_user() and get_teams_apps_of_team().
class M365TeamsAppInstallationQueryModel(M365QueryModel):
    """Criteria for the installed apps of a user or a team. All given criteria must match."""

    EXPAND: ClassVar[str] = "teamsApp,teamsAppDefinition"

    app_id: Annotated[str | None, ODataCondition("teamsApp/id")] = Field(
        default=None, description="ID of the app in the catalog (internal app ID)."
    )
    app_external_id: Annotated[str | None, ODataCondition("teamsApp/externalId")] = Field(
        default=None, description="External app ID (from the app manifest)."
    )
    app_display_name: Annotated[str | None, ODataCondition("teamsAppDefinition/displayName")] = Field(
        default=None, description="Exact app name."
    )
    app_display_name_contains: Annotated[str | None, ODataCondition("teamsAppDefinition/displayName", "contains")] = (
        Field(default=None, description="Part of the app name.")
    )


# Inherits from M365ResponseModel. Result of M365.get_team_channel_tabs() and add_teams_app_to_channel().
class M365ChannelTabResponseModel(M365ResponseModel):
    """A tab of a channel."""

    id: str | None = Field(default=None, description="ID of the tab.")
    display_name: str | None = Field(default=None, description="Name of the tab.")
    web_url: str | None = Field(default=None, description="Link to the tab in Teams.")
    configuration: dict[str, Any] | None = Field(
        default=None, description="Configuration (entityId, contentUrl, websiteUrl, removeUrl)."
    )
    teams_app: M365TeamsAppResponseModel | None = Field(default=None, description="The app of the tab.")


# Inherits from M365QueryModel. Query of M365.get_team_channel_tabs().
class M365ChannelTabQueryModel(M365QueryModel):
    """Query for the tabs of a channel - reads the app of each tab in the same request."""

    EXPAND: ClassVar[str] = "teamsApp"


# ---------------------------------------------------------------------------
# SharePoint sites, pages, sections and web parts
# ---------------------------------------------------------------------------


# Inherits from M365ResponseModel. Result of the M365.get_sharepoint_site*() methods.
class M365SiteResponseModel(M365ResponseModel):
    """A SharePoint site."""

    id: str | None = Field(default=None, description="ID of the site: '<host name>,<site collection ID>,<web ID>'.")
    name: str | None = Field(default=None, description="Name (URL segment) of the site.")
    display_name: str | None = Field(default=None, description="Title of the site.")
    description: str | None = Field(default=None, description="Description.")
    web_url: str | None = Field(default=None, description="URL of the site.")
    site_collection: dict[str, Any] | None = Field(
        default=None, description="Site collection (hostname, root) - for root sites."
    )
    created_date_time: datetime | None = Field(default=None, description="Creation time.")
    last_modified_date_time: datetime | None = Field(default=None, description="Time of the last change.")


# Inherits from M365QueryModel. Query of M365.get_sharepoint_sites() and iter_sharepoint_sites().
class M365SiteQueryModel(M365QueryModel):
    """Criteria of a search for SharePoint sites."""

    SUPPORTS_TOP: ClassVar[bool] = True

    search: str | None = Field(
        default=None, description="Search term (the 'search' parameter of /sites - name, title and URL)."
    )
    root_sites_only: bool | None = Field(
        default=None, description="True = only the root sites of the site collections ('siteCollection/root ne null')."
    )

    def conditions(self) -> list[str]:
        """Return the $filter conditions - root_sites_only becomes "siteCollection/root ne null".

        Returns:
            list[str]:
                The conditions.

        """

        conditions = [] if not self.root_sites_only else ["siteCollection/root ne null"]
        if self.filter:
            conditions.append(self.filter)

        return conditions

    # end method definition

    def to_odata(self) -> dict[str, str]:
        """Return the query options - with the 'search' parameter of the sites endpoint (not $search).

        Returns:
            dict[str, str]:
                The query options.

        """

        params = super().to_odata()
        if self.search:
            params["search"] = self.search

        return params

    # end method definition


# Inherits from M365ResponseModel. Result of M365.get_sharepoint_pages(), get_sharepoint_page() and
# add_sharepoint_page().
class M365SitePageResponseModel(M365ResponseModel):
    """A (modern) page of a SharePoint site."""

    id: str | None = Field(default=None, description="ID of the page.")
    name: str | None = Field(default=None, description="File name, e.g. 'Home.aspx'.")
    title: str | None = Field(default=None, description="Title of the page.")
    web_url: str | None = Field(default=None, description="URL of the page.")
    page_layout: str | None = Field(default=None, description="E.g. 'article' or 'home'.")
    promotion_kind: str | None = Field(default=None, description="E.g. 'page' or 'newsPost'.")
    publishing_state: dict[str, Any] | None = Field(default=None, description="Publishing state (level, version).")
    created_date_time: datetime | None = Field(default=None, description="Creation time.")
    last_modified_date_time: datetime | None = Field(default=None, description="Time of the last change.")


# Inherits from M365ResponseModel. Result of M365.get_sharepoint_sections(), get_sharepoint_section() and
# add_sharepoint_section().
class M365PageSectionResponseModel(M365ResponseModel):
    """A horizontal or vertical section of a SharePoint page."""

    id: str | None = Field(default=None, description="ID of the (horizontal) section, e.g. '1'.")
    layout: str | None = Field(default=None, description="E.g. 'oneColumn' or 'twoColumns'.")
    emphasis: str | None = Field(default=None, description="E.g. 'none', 'neutral', 'soft' or 'strong'.")
    columns: list[dict[str, Any]] | None = Field(default=None, description="Columns (with their web parts).")
    webparts: list[dict[str, Any]] | None = Field(default=None, description="Web parts (vertical sections).")

    @field_validator("id", mode="before")
    @classmethod
    def id_as_text(cls, value: object) -> object:
        """Read numeric section IDs as text."""

        return str(value) if isinstance(value, int) else value


# Inherits from M365ResponseModel. Result of M365.get_sharepoint_webparts(), get_sharepoint_webpart() and
# add_sharepoint_webpart().
class M365WebPartResponseModel(M365ResponseModel):
    """A web part on a SharePoint page (odata_type '#microsoft.graph.standardWebPart' or '...textWebPart')."""

    id: str | None = Field(default=None, description="ID of the web part.")
    web_part_type: str | None = Field(default=None, description="ID of the web part type (standard web parts).")
    data: dict[str, Any] | None = Field(default=None, description="Data: title, description, properties, ...")
    inner_html: str | None = Field(default=None, description="HTML content (text web parts).")

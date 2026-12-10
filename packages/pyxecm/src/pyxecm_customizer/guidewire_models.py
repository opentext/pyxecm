"""Pydantic models for the Guidewire Cloud API used by the Guidewire class (see guidewire.py).

The module contains:
* Query models (e.g. GuidewireAccountQueryModel) - fields, filters and paging of the list methods
  Guidewire.get_<objects>() / iter_<objects>(); typed criteria become Guidewire filters ("attribute:op:value").
* Search models (e.g. GuidewireAccountSearchModel) - the body of the search resources
  Guidewire.search_<objects>().
* Response models (e.g. GuidewireAccountResponseModel) - typed results of the read methods.
* Create models (e.g. GuidewireAccountModel) - validated data of the create methods, converted into the
  request body with to_guidewire(); to_guidewire_update() validates the changes of the update methods.

Class hierarchy - the subclasses mostly declare fields, the behavior comes from the base classes:

    GuidewireResponseModel            parse Guidewire resources, keep unmodelled fields, str() = compact JSON
    ├── *ResponseModel                results of Guidewire.get_*() / iter_*() / search_*() / create_*()
    ├── GuidewireReferenceResponseModel   a reference to another resource ({"id", "displayName", ...})
    └── GuidewireTypekeyResponseModel     a typekey value ({"code", "name"})
    GuidewireQueryModel               to_params() = fields, filters, sort and page size of a list request
    └── *QueryModel                   criteria of Guidewire.get_*s() / iter_*s()
    GuidewireSearchModel              to_guidewire() = the body of a search request
    └── *SearchModel                  criteria of Guidewire.search_*()
    GuidewireCreateModel              to_guidewire() / to_guidewire_update() = the body of a create / update
    └── *Model                        data of Guidewire.create_*(), changes of Guidewire.update_*()

Guidewire resources are open-ended: every installation has its own extension fields ("..._Ext"), and the field
sets of a request ("*default", "*all" or field names) decide what comes back. The response models therefore
type the standard fields and keep every other field as it is (pydantic "extra" fields, see
GuidewireResponseModel.get_field()).

The Python attribute names are snake case, the aliases the Guidewire attribute names in camel case
("accountNumber"). Both can be used to initialize the models; serialization uses the Guidewire names.
"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import re
from dataclasses import dataclass
from datetime import date, datetime
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    model_validator,
)
from pydantic.alias_generators import to_camel

# ---------------------------------------------------------------------------
# Names, IDs and filters
# ---------------------------------------------------------------------------

# A Guidewire attribute name ("accountNumber", "Score_Ext") - also of an extension field:
GUIDEWIRE_NAME_PATTERN = r"[A-Za-z][A-Za-z0-9_]*"
# A field of a list request: an attribute (also a path such as "accountHolder.displayName") or a field set:
GUIDEWIRE_FIELD_PATTERN = (
    r"\*(all|default|summary|detail)|" + GUIDEWIRE_NAME_PATTERN + r"(\." + GUIDEWIRE_NAME_PATTERN + ")*"
)
# A Guidewire resource ID, e.g. "pc:S_I-NOU3hb3FU0qTfu8fd", "pc:ds:1" or "systemTables:1" (no "/"):
GUIDEWIRE_ID_PATTERN = r"[A-Za-z0-9_.:\-]+"

GuidewireName = Annotated[str, StringConstraints(pattern="^" + GUIDEWIRE_NAME_PATTERN + "$")]
GuidewireField = Annotated[str, StringConstraints(pattern="^(" + GUIDEWIRE_FIELD_PATTERN + ")$")]
GuidewireSort = Annotated[str, StringConstraints(pattern="^-?" + GUIDEWIRE_NAME_PATTERN + "$")]

# The filter operators of the Guidewire Cloud API:
GuidewireFilterOperator = Literal["eq", "ne", "lt", "gt", "le", "ge", "in", "ni", "sw", "cn"]


def _as_typekey(value: object) -> object:
    """Accept a typekey as its code ("GA") or as a typekey object ({"code": "GA", "name": "Georgia"})."""

    return {"code": value} if isinstance(value, str) else value


def _as_reference(value: object) -> object:
    """Accept a reference as the ID of the referenced resource ("pc:123") or as a reference object."""

    return {"id": value} if isinstance(value, str) else value


# A typekey in a request body: the code, e.g. "GA" -> {"code": "GA"}:
GuidewireTypekeyInput = Annotated[dict[str, str], BeforeValidator(_as_typekey)]
# A reference in a request body: the ID, e.g. "pc:123" -> {"id": "pc:123"}:
GuidewireReferenceInput = Annotated[dict[str, str], BeforeValidator(_as_reference)]


@dataclass(frozen=True)
class GuidewireFilterCondition:
    """Marker of a query model field: the Guidewire filter it becomes ("attribute:op:value").

    A list value is joined with commas (operators "in" / "ni"), a bool becomes "true" / "false".

    Attributes:
        attribute (str):
            The Guidewire attribute to filter on, e.g. "accountNumber".
        op (str):
            The filter operator (see GuidewireFilterOperator). Defaults to "eq".

    """

    attribute: str
    op: str = "eq"


def _filter_value(value: object) -> str:
    """Format a filter value: lists comma-separated, bools in lower case, dates ISO."""

    if isinstance(value, list | tuple):
        return ",".join(_filter_value(item) for item in value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, date):
        return value.isoformat()

    return str(value)


class GuidewireFilter(BaseModel):
    """A generic Guidewire filter condition for attributes that a query model has no criterion for."""

    model_config = ConfigDict(extra="forbid")

    attribute: GuidewireName = Field(description="The attribute to filter on, e.g. 'accountStatus'.")
    op: GuidewireFilterOperator = Field(default="eq", description="The filter operator, e.g. 'eq', 'in' or 'sw'.")
    value: str | int | float | bool | date | list[str] = Field(
        description="The value - a list for the operators 'in' and 'ni'."
    )

    def to_param(self) -> str:
        """Return the filter as the value of a "filter" query parameter, e.g. "accountStatus:eq:active".

        Returns:
            str:
                The filter parameter value.

        """

        return "{}:{}:{}".format(self.attribute, self.op, _filter_value(self.value))

    # end method definition


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------


class GuidewireResponseModel(BaseModel):
    """Base class of all models for resources read from Guidewire.

    The Python attribute names are snake case, the aliases the Guidewire attribute names (camel case). The
    standard fields are typed; every other field - extension fields ("..._Ext") and fields of other field sets -
    is kept as it is (pydantic "extra" fields, see get_field()).

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    def get_field(self, path: str) -> object:
        """Get a field of the resource by its Guidewire name - modelled or not - also through nested objects.

        Args:
            path (str):
                The Guidewire attribute name or a path, e.g. "accountNumber", "Score_Ext" or
                "accountHolder.displayName".

        Returns:
            object:
                The value, or None if the resource (or a nested object on the path) doesn't have the field.

        """

        value: object = self
        for part in path.split("."):
            if isinstance(value, GuidewireResponseModel):
                name = next(
                    (name for name, info in type(value).model_fields.items() if part in (name, info.alias)),
                    None,
                )
                value = getattr(value, name) if name else (value.model_extra or {}).get(part)
            elif isinstance(value, dict):
                value = value.get(part)
            else:
                return None

        return value

    # end method definition

    def __repr__(self) -> str:
        """Return the resource as compact JSON with the Guidewire names, without empty (None) values.

        This is also what str() returns - for single models and for lists of models.

        """

        return self.model_dump_json(by_alias=True, exclude_none=True)

    # end method definition

    __str__ = __repr__


class GuidewireReferenceResponseModel(GuidewireResponseModel):
    """A reference to another Guidewire resource, e.g. the organization of a user."""

    id: str | None = Field(default=None, description="ID of the referenced resource.")
    display_name: str | None = Field(default=None, description="Display name of the referenced resource.")
    type: str | None = Field(default=None, description="Resource type, e.g. 'Group', 'User' or 'Organization'.")
    uri: str | None = Field(default=None, description="Path of the referenced resource.")


class GuidewireTypekeyResponseModel(GuidewireResponseModel):
    """A typekey value - a code of a Guidewire typelist with its display name."""

    code: str | None = Field(default=None, description="The code, e.g. 'active'.")
    name: str | None = Field(default=None, description="The display name, e.g. 'Active'.")


class GuidewireQueryModel(BaseModel):
    """Base class of the query models of the Guidewire list methods (get_<objects>() / iter_<objects>()).

    The subclasses declare typed criteria with a GuidewireFilterCondition marker; `filters` adds generic filter
    conditions for other attributes. All conditions must match. to_params() turns the query into the query
    parameters of the list request.

    """

    model_config = ConfigDict(extra="forbid")

    fields: list[GuidewireField] | None = Field(
        default=None,
        description="The fields to return: field sets ('*default', '*summary', '*detail', '*all') or names.",
    )
    filters: list[GuidewireFilter] | None = Field(
        default=None, description="Further filter conditions (attribute, operator, value)."
    )
    sort: list[GuidewireSort] | None = Field(
        default=None, description="The sort order: attribute names, '-' for descending, e.g. ['-createdDate']."
    )
    page_size: int = Field(default=25, ge=1, le=1000, description="Resources per request (page).")
    limit: int | None = Field(default=None, ge=1, description="Maximum number of results. None = all results.")

    def to_params(self) -> list[tuple[str, str]]:
        """Return the query parameters of the list request (a "filter" parameter per condition).

        Returns:
            list[tuple[str, str]]:
                The parameters, e.g. [("fields", "*default"), ("filter", "accountNumber:in:C1,C2"),
                ("pageSize", "25")].

        """

        params: list[tuple[str, str]] = []
        if self.fields:
            params.append(("fields", ",".join(self.fields)))
        for name, info in type(self).model_fields.items():
            value = getattr(self, name)
            marker = next((m for m in info.metadata if isinstance(m, GuidewireFilterCondition)), None)
            if marker and value is not None and value != []:
                params.append(("filter", "{}:{}:{}".format(marker.attribute, marker.op, _filter_value(value))))
        params += [("filter", condition.to_param()) for condition in self.filters or []]
        if self.sort:
            params.append(("sort", ",".join(self.sort)))
        params.append(("pageSize", str(min(self.page_size, self.limit or self.page_size))))

        return params

    # end method definition


class GuidewireSearchModel(BaseModel):
    """Base class of the search models (the body of the Guidewire search resources).

    The subclasses declare the documented search attributes; other attributes can be given with their Guidewire
    name (e.g. "Score_Ext"). At least one criterion is required.

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
    )

    @model_validator(mode="after")
    def check_criteria(self) -> Self:
        """Require at least one criterion and Guidewire names for the attributes that are not modelled.

        Returns:
            Self:
                The validated search.

        Raises:
            ValueError:
                If no criterion is given or an attribute name is invalid.

        """

        bad = sorted(key for key in self.model_extra or {} if not re.fullmatch(GUIDEWIRE_NAME_PATTERN, key))
        if bad:
            message = "Invalid search attribute(s) -> {}".format(bad)
            raise ValueError(message)
        if not self.model_dump(exclude_none=True):
            message = "A Guidewire search needs at least one criterion"
            raise ValueError(message)

        return self

    # end method definition

    def to_guidewire(self) -> dict:
        """Return the body of the search request: {"data": {"attributes": {...}}}.

        Returns:
            dict:
                The request body with the Guidewire attribute names.

        """

        return {"data": {"attributes": self.model_dump(mode="json", exclude_none=True)}}

    # end method definition


class GuidewireCreateModel(BaseModel):
    """Base class of the models used to create Guidewire resources (and to validate changes of updates).

    Serialization uses the Guidewire attribute names, so to_guidewire() returns the request body as the Cloud
    API expects it ({"data": {"attributes": {...}}}). Typekeys can be given as their code ("active") and
    references as the ID of the referenced resource ("pc:123"). Attributes that are not modelled - e.g.
    extension fields ("Score_Ext") - are passed on with their Guidewire name; a name that isn't one (e.g. with a
    space) is rejected. Guidewire itself rejects unknown attributes - and creates nothing.

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
    )

    @model_validator(mode="before")
    @classmethod
    def check_extra_field_names(cls, data: object) -> object:
        """Accept attributes that are not modelled only with a Guidewire name, and each attribute only once.

        Args:
            data (object):
                The input data of the model (a dict with attribute or Guidewire names).

        Returns:
            object:
                The data, unchanged.

        Raises:
            ValueError:
                If a name is invalid or an attribute is given with both names.

        """

        if not isinstance(data, dict):
            return data

        bad = sorted(str(key) for key in data if not re.fullmatch(GUIDEWIRE_NAME_PATTERN, str(key)))
        if bad:
            message = "Invalid attribute name(s) -> {} for {}".format(bad, cls.__name__)
            raise ValueError(message)
        twice = sorted(
            name
            for name, info in cls.model_fields.items()
            if info.alias != name and name in data and info.alias in data
        )
        if twice:
            message = "Attribute(s) -> {} given twice, with the Python and the Guidewire name".format(twice)
            raise ValueError(message)

        return data

    # end method definition

    def to_guidewire(self) -> dict:
        """Return the body of the create request: {"data": {"attributes": {...}}}.

        Returns:
            dict:
                The request body; unset (None) attributes are omitted, dates are ISO strings.

        """

        return {"data": {"attributes": self.model_dump(mode="json", exclude_none=True)}}

    # end method definition

    @classmethod
    def to_guidewire_update(cls, changes: dict) -> dict:
        """Return the attributes of an update (PATCH), each validated with the definition of its field.

        Validations that span several fields are not applied. Attributes that are not modelled are passed on
        with their Guidewire name. None clears an attribute that is not required.

        Args:
            changes (dict):
                The attributes to change - snake case or Guidewire names, e.g. {"description": "New"}.

        Returns:
            dict:
                The attributes with their Guidewire names.

        Raises:
            ValueError:
                If a name is invalid, an attribute is given twice or a value is invalid
                (pydantic.ValidationError is a ValueError).

        """

        fields = {}
        for name, info in cls.model_fields.items():
            fields[name] = info
            fields[info.alias or name] = info

        attributes = {}
        for key, value in changes.items():
            info = fields.get(key)
            if info is None:
                if not re.fullmatch(GUIDEWIRE_NAME_PATTERN, str(key)):
                    message = "Invalid attribute name -> '{}' for {}".format(key, cls.__name__)
                    raise ValueError(message)
                attributes[key] = value
                continue
            alias = info.alias or key
            if alias in attributes:
                message = "Attribute -> '{}' given twice, with the Python and the Guidewire name".format(alias)
                raise ValueError(message)
            adapter = TypeAdapter(info.rebuild_annotation())
            attributes[alias] = adapter.dump_python(adapter.validate_python(value), mode="json")

        return attributes

    # end method definition


# ---------------------------------------------------------------------------
# Groups and users (Admin API)
# ---------------------------------------------------------------------------


# Inherits from GuidewireResponseModel. Result of Guidewire.get_group(), get_groups() and iter_groups().
class GuidewireGroupResponseModel(GuidewireResponseModel):
    """A Guidewire group (Admin API) - a unit of the organization, e.g. an underwriting region."""

    id: str | None = Field(default=None, description="ID of the group, e.g. 'pc:S_I-NOU3hb3FU0qTfu8fd'.")
    name: str | None = Field(default=None, description="Name of the group.")
    display_name: str | None = Field(default=None, description="Display name of the group.")
    group_type: GuidewireTypekeyResponseModel | None = Field(default=None, description="Type of the group.")
    load_factor: int | None = Field(default=None, description="Load factor for work assignment (percent).")
    organization: GuidewireReferenceResponseModel | None = Field(default=None, description="The organization.")
    parent: GuidewireReferenceResponseModel | None = Field(default=None, description="The parent group.")
    security_zone: GuidewireReferenceResponseModel | None = Field(default=None, description="The security zone.")
    supervisor: GuidewireReferenceResponseModel | None = Field(default=None, description="The supervisor (a user).")
    checksum: str | None = Field(default=None, description="Version of the resource (for optimistic locking).")


# Search criteria of Guidewire.get_groups() and iter_groups(). All given criteria must match.
class GuidewireGroupQueryModel(GuidewireQueryModel):
    """Query for Guidewire groups - all given criteria must match."""

    names: Annotated[list[str] | None, GuidewireFilterCondition("name", "in")] = Field(
        default=None, description="Exact group names."
    )
    name_starts_with: Annotated[str | None, GuidewireFilterCondition("name", "sw")] = Field(
        default=None, description="The beginning of the group name."
    )


class GuidewirePhoneResponseModel(GuidewireResponseModel):
    """A phone number of a Guidewire user or contact."""

    display_name: str | None = Field(default=None, description="Formatted number, e.g. '213-555-8164'.")
    number: str | None = Field(default=None, description="Digits of the number.")


# Inherits from GuidewireResponseModel. Result of Guidewire.get_user(), get_users() and iter_users().
class GuidewireUserResponseModel(GuidewireResponseModel):
    """A Guidewire user (Admin API)."""

    id: str | None = Field(default=None, description="ID of the user, e.g. 'pc:Si6MBM-35EAhneDubeFsl'.")
    username: str | None = Field(default=None, description="Login name, e.g. 'aapplegate'.")
    display_name: str | None = Field(default=None, description="Full name.")
    first_name: str | None = Field(default=None, description="First name.")
    last_name: str | None = Field(default=None, description="Last name.")
    email_address1: str | None = Field(default=None, description="Main email address.")
    active: bool | None = Field(default=None, description="Whether the user can log in.")
    external_user: bool | None = Field(default=None, description="Whether the user is external (e.g. an agent).")
    organization: GuidewireReferenceResponseModel | None = Field(default=None, description="The organization.")
    groups: list[GuidewireReferenceResponseModel] | None = Field(default=None, description="The user's groups.")
    roles: list[GuidewireReferenceResponseModel] | None = Field(default=None, description="The user's roles.")
    user_type: GuidewireTypekeyResponseModel | None = Field(default=None, description="Type, e.g. 'underwriter'.")
    vacation_status: GuidewireTypekeyResponseModel | None = Field(default=None, description="Vacation status.")
    work_phone: GuidewirePhoneResponseModel | None = Field(default=None, description="Work phone number.")
    use_org_address: bool | None = Field(default=None, description="Whether the organization's address is used.")
    use_producer_code_security: bool | None = Field(default=None, description="Producer code security on/off.")
    checksum: str | None = Field(default=None, description="Version of the resource (for optimistic locking).")


# Search criteria of Guidewire.get_users() and iter_users(). All given criteria must match.
class GuidewireUserQueryModel(GuidewireQueryModel):
    """Query for Guidewire users - all given criteria must match."""

    usernames: Annotated[list[str] | None, GuidewireFilterCondition("username", "in")] = Field(
        default=None, description="Login names."
    )
    last_names: Annotated[list[str] | None, GuidewireFilterCondition("lastName", "in")] = Field(
        default=None, description="Exact last names."
    )
    active: Annotated[bool | None, GuidewireFilterCondition("active")] = Field(
        default=None, description="Only active (True) or only inactive (False) users. None = all."
    )


# Inherits from GuidewireCreateModel: the field definitions of Guidewire.update_user().
class GuidewireUserModel(GuidewireCreateModel):
    """Attributes of a Guidewire user, used to validate the changes of Guidewire.update_user()."""

    first_name: str | None = Field(default=None, max_length=30, description="First name.")
    last_name: str | None = Field(default=None, max_length=30, description="Last name.")
    email_address1: str | None = Field(default=None, description="Main email address.")
    active: bool | None = Field(default=None, description="Whether the user can log in.")
    external_user: bool | None = Field(default=None, description="Whether the user is external.")
    user_type: GuidewireTypekeyInput | None = Field(default=None, description="Type code, e.g. 'underwriter'.")
    vacation_status: GuidewireTypekeyInput | None = Field(default=None, description="Vacation status code.")
    organization: GuidewireReferenceInput | None = Field(default=None, description="ID of the organization.")


# ---------------------------------------------------------------------------
# Accounts (Account API, PolicyCenter)
# ---------------------------------------------------------------------------


# Inherits from GuidewireResponseModel. Result of Guidewire.get_account(), get_accounts(), iter_accounts(),
# search_accounts() and create_account().
class GuidewireAccountResponseModel(GuidewireResponseModel):
    """A Guidewire account (PolicyCenter) - the customer that holds policies."""

    id: str | None = Field(default=None, description="ID of the account, e.g. 'pc:ds:1'.")
    account_number: str | None = Field(default=None, description="Account number, e.g. 'C000212105'.")
    account_holder: GuidewireReferenceResponseModel | None = Field(
        default=None, description="The account holder (a contact)."
    )
    account_status: GuidewireTypekeyResponseModel | None = Field(default=None, description="Status of the account.")
    business_operations_description: str | None = Field(default=None, description="Description of the business.")
    created_date: datetime | None = Field(default=None, description="Creation time.")
    frozen: bool | None = Field(default=None, description="Whether the account is frozen.")
    industry_code: GuidewireReferenceResponseModel | None = Field(default=None, description="Industry code.")
    number_of_contacts: int | None = Field(default=None, description="Number of contacts.")
    organization_type: GuidewireTypekeyResponseModel | None = Field(default=None, description="Organization type.")
    preferred_coverage_currency: GuidewireTypekeyResponseModel | None = Field(default=None, description="Currency.")
    preferred_settlement_currency: GuidewireTypekeyResponseModel | None = Field(default=None, description="Currency.")
    primary_language: GuidewireTypekeyResponseModel | None = Field(default=None, description="Primary language.")
    primary_locale: GuidewireTypekeyResponseModel | None = Field(default=None, description="Primary locale.")
    primary_location: GuidewireReferenceResponseModel | None = Field(default=None, description="Primary location.")
    producer_codes: list[GuidewireReferenceResponseModel] | None = Field(default=None, description="Producer codes.")
    checksum: str | None = Field(default=None, description="Version of the resource (for optimistic locking).")


# Search criteria of Guidewire.get_accounts() and iter_accounts(). All given criteria must match.
class GuidewireAccountQueryModel(GuidewireQueryModel):
    """Query for Guidewire accounts - all given criteria must match."""

    account_numbers: Annotated[list[str] | None, GuidewireFilterCondition("accountNumber", "in")] = Field(
        default=None, description="Account numbers."
    )
    account_status: Annotated[str | None, GuidewireFilterCondition("accountStatus")] = Field(
        default=None, description="Status code, e.g. 'Active'."
    )
    frozen: Annotated[bool | None, GuidewireFilterCondition("frozen")] = Field(
        default=None, description="Only frozen (True) or only unfrozen (False) accounts. None = all."
    )


# The body of Guidewire.search_accounts() (POST /account/v1/search/accounts).
class GuidewireAccountSearchModel(GuidewireSearchModel):
    """Search criteria for Guidewire accounts (the account search resource)."""

    account_number: str | None = Field(default=None, description="Account number.")
    company_name: str | None = Field(default=None, description="Company name of the account holder.")
    first_name: str | None = Field(default=None, description="First name of the account holder (a person).")
    last_name: str | None = Field(default=None, description="Last name of the account holder (a person).")
    address_line1: str | None = Field(default=None, description="First address line.")
    address_line2: str | None = Field(default=None, description="Second address line.")
    city: str | None = Field(default=None, description="City.")
    country: str | None = Field(default=None, description="Country code, e.g. 'US'.")
    postal_code: str | None = Field(default=None, description="Postal code.")
    official_id: str | None = Field(default=None, description="Official ID, e.g. a tax ID.")


# Inherits from GuidewireCreateModel: the account of Guidewire.create_account(), field definitions of
# update_account().
class GuidewireAccountModel(GuidewireCreateModel):
    """Data of a new Guidewire account. Attributes that are not modelled can be set with their Guidewire name."""

    account_holder: dict = Field(
        description=(
            "The account holder contact, e.g. {'contactSubtype': 'Company', 'companyName': 'Acme', "
            "'primaryAddress': {...}}."
        )
    )
    primary_location: dict | None = Field(default=None, description="The primary location (an address).")
    producer_codes: list[GuidewireReferenceInput] | None = Field(
        default=None, description="IDs of the producer codes, e.g. ['pc:6']."
    )
    organization_type: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'commonownership'.")
    industry_code: GuidewireReferenceInput | None = Field(default=None, description="ID of the industry code.")
    business_operations_description: str | None = Field(default=None, description="Description of the business.")
    preferred_coverage_currency: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'usd'.")
    preferred_settlement_currency: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'usd'.")
    primary_language: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'en_US'.")
    primary_locale: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'en_US'.")


# ---------------------------------------------------------------------------
# Policies (Policy API, PolicyCenter)
# ---------------------------------------------------------------------------


# Inherits from GuidewireResponseModel. Result of Guidewire.get_policy(), get_policies(), iter_policies() and
# search_policies(). The list resource and the search resource return different attribute sets - both are modelled.
class GuidewirePolicyResponseModel(GuidewireResponseModel):
    """A Guidewire policy (PolicyCenter)."""

    id: str | None = Field(default=None, description="ID of the policy (list resource).")
    policy_id: str | None = Field(default=None, description="ID of the policy (search resource).")
    policy_number: str | None = Field(default=None, description="Policy number, e.g. '5050680845'.")
    account: GuidewireReferenceResponseModel | None = Field(default=None, description="The account (list resource).")
    account_number: str | None = Field(default=None, description="Account number (search resource).")
    product: GuidewireReferenceResponseModel | None = Field(default=None, description="The product.")
    insured_name: str | None = Field(default=None, description="Name of the insured (search resource).")
    primary_insured_name: str | None = Field(default=None, description="Name of the primary insured (list).")
    policy_address: str | None = Field(default=None, description="Address of the policy (search resource).")
    effective_date: datetime | None = Field(default=None, description="Start of the policy period (search).")
    expiration_date: datetime | None = Field(default=None, description="End of the policy period (search).")
    period_start: datetime | None = Field(default=None, description="Start of the policy period (list).")
    period_end: datetime | None = Field(default=None, description="End of the policy period (list).")
    producer_of_record_name: str | None = Field(default=None, description="Producer of record.")
    producer_of_service_name: str | None = Field(default=None, description="Producer of service.")
    checksum: str | None = Field(default=None, description="Version of the resource (for optimistic locking).")


# Search criteria of Guidewire.get_policies() and iter_policies(). All given criteria must match.
class GuidewirePolicyQueryModel(GuidewireQueryModel):
    """Query for Guidewire policies - all given criteria must match."""

    policy_numbers: Annotated[list[str] | None, GuidewireFilterCondition("policyNumber", "in")] = Field(
        default=None, description="Policy numbers."
    )


# The body of Guidewire.search_policies() (POST /policy/v1/search/policies).
class GuidewirePolicySearchModel(GuidewireSearchModel):
    """Search criteria for Guidewire policies (the policy search resource)."""

    policy_number: str | None = Field(default=None, description="Policy number.")
    company_name: str | None = Field(default=None, description="Company name of the insured.")
    first_name: str | None = Field(default=None, description="First name of the insured (a person).")
    last_name: str | None = Field(default=None, description="Last name of the insured (a person).")
    street: str | None = Field(default=None, description="Street of the policy address.")
    city: str | None = Field(default=None, description="City of the policy address.")
    state: GuidewireTypekeyInput | None = Field(
        default=None, description="State - its code ('GA') or {'code': 'GA', 'name': 'Georgia'}."
    )
    country: str | None = Field(default=None, description="Country code, e.g. 'US'.")
    postal_code: str | None = Field(default=None, description="Postal code.")
    official_id: str | None = Field(default=None, description="Official ID, e.g. a tax ID.")


# ---------------------------------------------------------------------------
# Claims (Claim API, ClaimCenter)
# ---------------------------------------------------------------------------


# Inherits from GuidewireResponseModel. Result of Guidewire.get_claim(), get_claims(), iter_claims(),
# search_claims() and create_claim().
class GuidewireClaimResponseModel(GuidewireResponseModel):
    """A Guidewire claim (ClaimCenter)."""

    id: str | None = Field(default=None, description="ID of the claim.")
    claim_number: str | None = Field(default=None, description="Claim number.")
    policy_number: str | None = Field(default=None, description="Number of the policy of the claim.")
    loss_date: datetime | None = Field(default=None, description="Time of the loss.")
    reported_date: datetime | None = Field(default=None, description="Time the loss was reported.")
    loss_cause: GuidewireTypekeyResponseModel | None = Field(default=None, description="Cause of the loss.")
    loss_type: GuidewireTypekeyResponseModel | None = Field(default=None, description="Type of the loss.")
    state: GuidewireTypekeyResponseModel | None = Field(default=None, description="State, e.g. 'open'.")
    description: str | None = Field(default=None, description="Description of the loss.")
    insured: GuidewireReferenceResponseModel | None = Field(default=None, description="The insured.")
    assigned_user: GuidewireReferenceResponseModel | None = Field(default=None, description="The assigned adjuster.")
    checksum: str | None = Field(default=None, description="Version of the resource (for optimistic locking).")


# Search criteria of Guidewire.get_claims() and iter_claims() (claim infos). All given criteria must match.
class GuidewireClaimQueryModel(GuidewireQueryModel):
    """Query for Guidewire claims - all given criteria must match."""

    claim_numbers: Annotated[list[str] | None, GuidewireFilterCondition("claimNumber", "in")] = Field(
        default=None, description="Claim numbers."
    )
    policy_numbers: Annotated[list[str] | None, GuidewireFilterCondition("policyNumber", "in")] = Field(
        default=None, description="Policy numbers."
    )


# The body of Guidewire.search_claims() (POST /claim/v1/search/claims-v2).
class GuidewireClaimSearchModel(GuidewireSearchModel):
    """Search criteria for Guidewire claims (the claim search resource)."""

    claim_number: str | None = Field(default=None, description="Claim number.")
    policy_number: str | None = Field(default=None, description="Policy number.")
    company_name: str | None = Field(default=None, description="Company name of the insured.")
    first_name: str | None = Field(default=None, description="First name of the insured (a person).")
    last_name: str | None = Field(default=None, description="Last name of the insured (a person).")


# Inherits from GuidewireCreateModel: the claim of Guidewire.create_claim() (first notice of loss), field
# definitions of update_claim().
class GuidewireClaimModel(GuidewireCreateModel):
    """Data of a new Guidewire claim. Attributes that are not modelled can be set with their Guidewire name."""

    policy_number: str = Field(min_length=1, description="Number of the policy of the claim.")
    loss_date: datetime = Field(description="Time of the loss, e.g. '2026-11-30T10:00:00Z'.")
    loss_cause: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'vehcollision'.")
    loss_type: GuidewireTypekeyInput | None = Field(default=None, description="Code, e.g. 'AUTO'.")
    description: str | None = Field(default=None, description="Description of the loss.")
    reporter: dict | None = Field(default=None, description="The reporting contact.")
    loss_location: dict | None = Field(default=None, description="Where the loss happened (an address).")
    reported_date: datetime | None = Field(default=None, description="Time the loss was reported.")

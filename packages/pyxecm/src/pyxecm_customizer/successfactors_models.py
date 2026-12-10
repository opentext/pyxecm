"""Pydantic models for the SuccessFactors OData V2 API used by the SuccessFactors class (see successfactors.py).

The module contains:
* Query models (e.g. SuccessFactorsUserQueryModel) - the criteria, fields and limit of the list methods
  SuccessFactors.get_<objects>() / iter_<objects>(); the criteria become an OData $filter.
* Response models (e.g. SuccessFactorsUserResponseModel) - typed results of the read methods.
* SuccessFactorsUserModel - the field definitions that validate the changes of SuccessFactors.update_user().

Class hierarchy - the subclasses mostly declare fields, the behavior comes from the base classes:

    SuccessFactorsResponseModel       parse OData entities, keep unmodelled fields, str() = compact JSON
    └── *ResponseModel                results of SuccessFactors.get_*() / iter_*()
    SuccessFactorsQueryModel          to_params() = $filter, $select and $top of a list request
    └── *QueryModel                   criteria of SuccessFactors.get_*s() / iter_*s()
    SuccessFactorsUserModel           to_successfactors_update() = the body of a user update (MERGE)

SuccessFactors entities are open-ended: every tenant has its own custom fields, and $select decides what comes
back. The response models therefore type the standard properties and keep every other property as it is
(pydantic "extra" fields, see SuccessFactorsResponseModel.get_field()). OData dates ("/Date(1388534400000)/")
are read as date / datetime.

The Python attribute names are snake case, the aliases the SuccessFactors property names in camel case
("personIdExternal"). Both can be used to initialize the models; serialization uses the SuccessFactors names.
"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import re
from dataclasses import dataclass
from typing import Annotated, ClassVar

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, model_validator
from pydantic.alias_generators import to_camel

from .sap_models import ODataDate, ODataDateTime

# ---------------------------------------------------------------------------
# Names and filters
# ---------------------------------------------------------------------------

# A SuccessFactors entity or property name ("PerPerson", "personIdExternal", "custom01", "externalName_en_US"):
SUCCESSFACTORS_NAME_PATTERN = r"[A-Za-z][A-Za-z0-9_]*"
# A property of $select - also of an expanded navigation property ("personalInfoNav/firstName"):
SUCCESSFACTORS_FIELD_PATTERN = SUCCESSFACTORS_NAME_PATTERN + r"(/" + SUCCESSFACTORS_NAME_PATTERN + ")*"

SuccessFactorsName = Annotated[str, StringConstraints(pattern="^" + SUCCESSFACTORS_NAME_PATTERN + "$")]
SuccessFactorsField = Annotated[str, StringConstraints(pattern="^" + SUCCESSFACTORS_FIELD_PATTERN + "$")]

# The values of the status of a user: active, inactive, active / inactive external, e (pending), d (deleted).
# SuccessFactors returns only active users unless the filter names the status.
ALL_USER_STATUSES = ["t", "f", "T", "F", "e", "d"]


def odata_string(value: object) -> str:
    """Return a value as an OData string literal - quoted, with quotes doubled ("O'Neil" -> 'O''Neil').

    Args:
        value (object):
            The value.

    Returns:
        str:
            The literal.

    """

    return "'{}'".format(str(value).replace("'", "''"))


@dataclass(frozen=True)
class SuccessFactorsFilterCondition:
    """Marker of a query model field: the property it filters on.

    A list value becomes "property in 'a','b'", a single value "property eq 'a'".

    Attributes:
        name (str):
            The SuccessFactors property to filter on, e.g. "userId".

    """

    name: str


def _condition(name: str, value: object) -> str:
    """Return the OData condition of a property: "in" for a list, "eq" for a single value."""

    if isinstance(value, list | tuple):
        return "{} in {}".format(name, ",".join(odata_string(item) for item in value))
    if isinstance(value, bool):
        return "{} eq {}".format(name, "true" if value else "false")

    return "{} eq {}".format(name, odata_string(value))


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------


class SuccessFactorsResponseModel(BaseModel):
    """Base class of all models for entities read from SuccessFactors.

    The Python attribute names are snake case, the aliases the SuccessFactors property names (camel case). The
    standard properties are typed; every other property - custom fields and properties of other entities - is
    kept as it is (pydantic "extra" fields, see get_field()). The OData metadata ("__metadata") and navigation
    properties that were not expanded ({"__deferred": ...}) are dropped.

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    @model_validator(mode="before")
    @classmethod
    def drop_odata_metadata(cls, data: object) -> object:
        """Drop "__metadata" and navigation properties that are not expanded ({"__deferred": {...}}).

        Args:
            data (object):
                The entity as SuccessFactors returns it.

        Returns:
            object:
                The entity without the OData metadata.

        """

        if not isinstance(data, dict):
            return data

        return {
            key: value
            for key, value in data.items()
            if key != "__metadata" and not (isinstance(value, dict) and "__deferred" in value)
        }

    # end method definition

    def get_field(self, path: str) -> object:
        """Get a property of the entity by its SuccessFactors name - modelled or not - also of expanded entities.

        Args:
            path (str):
                The property name or a path through expanded navigation properties, e.g. "personIdExternal",
                "custom01" or "personalInfoNav/firstName".

        Returns:
            object:
                The value, or None if the entity (or an entity on the path) doesn't have the property.

        """

        value: object = self
        for part in path.split("/"):
            if isinstance(value, dict) and "results" in value:  # an expanded navigation property (a list)
                value = (value["results"] or [None])[0]
            if isinstance(value, SuccessFactorsResponseModel):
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
        """Return the entity as compact JSON with the SuccessFactors names, without empty (None) values.

        This is also what str() returns - for single models and for lists of models.

        """

        return self.model_dump_json(by_alias=True, exclude_none=True)

    # end method definition

    __str__ = __repr__


class SuccessFactorsQueryModel(BaseModel):
    """Base class of the query models of the SuccessFactors list methods (get_<objects>() / iter_<objects>()).

    The subclasses declare typed criteria with a SuccessFactorsFilterCondition marker; `filters` adds conditions
    for other properties. All conditions must match. to_params() turns the query into the OData query options.

    """

    model_config = ConfigDict(extra="forbid")

    # The entity set of the query (e.g. "User"):
    ENTITY: ClassVar[str] = ""

    filters: dict[SuccessFactorsName, str | int | bool | list[str]] | None = Field(
        default=None,
        description="Further conditions: property -> value (eq) or list of values (in), e.g. {'department': 'HR'}.",
    )
    fields: list[SuccessFactorsField] | None = Field(
        default=None, description="The properties to return ($select). None = all properties."
    )
    limit: int | None = Field(default=None, ge=1, description="Maximum number of results. None = all results.")

    def conditions(self) -> list[str]:
        """Return the OData conditions of the query (they are joined with "and").

        Returns:
            list[str]:
                The conditions, e.g. ["userId in '106020','106021'"].

        """

        conditions = []
        for name, info in type(self).model_fields.items():
            value = getattr(self, name)
            marker = next((m for m in info.metadata if isinstance(m, SuccessFactorsFilterCondition)), None)
            if marker and value is not None and value != []:
                conditions.append(_condition(marker.name, value))
        conditions += [_condition(name, value) for name, value in (self.filters or {}).items()]

        return conditions

    # end method definition

    def to_params(self) -> dict[str, str]:
        """Return the OData query options of the list request ($filter, $select, $top, $format).

        Returns:
            dict[str, str]:
                The query options.

        """

        params = {"$format": "json"}
        conditions = self.conditions()
        if conditions:
            params["$filter"] = " and ".join(conditions)
        if self.fields:
            params["$select"] = ",".join(self.fields)
        if self.limit is not None:
            params["$top"] = str(self.limit)

        return params

    # end method definition


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_user(), get_users() and iter_users().
class SuccessFactorsUserResponseModel(SuccessFactorsResponseModel):
    """A SuccessFactors user (entity User)."""

    user_id: str | None = Field(default=None, description="ID of the user, e.g. '106020' (not the login name).")
    username: str | None = Field(default=None, description="Login name, e.g. 'mburke'.")
    display_name: str | None = Field(default=None, description="Full name.")
    first_name: str | None = Field(default=None, description="First name.")
    last_name: str | None = Field(default=None, description="Last name.")
    email: str | None = Field(default=None, description="Email address.")
    title: str | None = Field(default=None, description="Job title.")
    department: str | None = Field(default=None, description="Department.")
    division: str | None = Field(default=None, description="Division.")
    location: str | None = Field(default=None, description="Location, e.g. 'Sydney (8510-0001)'.")
    country: str | None = Field(default=None, description="Country, e.g. 'Australia'.")
    status: str | None = Field(default=None, description="Status: 't' = active, 'f' = inactive, ...")
    default_locale: str | None = Field(default=None, description="Locale, e.g. 'en_US'.")
    time_zone: str | None = Field(default=None, description="Time zone, e.g. 'Australia/Sydney'.")
    hire_date: ODataDateTime = Field(default=None, description="Hire date.")
    last_modified_date_time: ODataDateTime = Field(default=None, description="Last change.")


# Search criteria of SuccessFactors.get_users() and iter_users(). All given criteria must match.
class SuccessFactorsUserQueryModel(SuccessFactorsQueryModel):
    """Query for SuccessFactors users - all given criteria must match. Only active users unless include_inactive."""

    ENTITY: ClassVar[str] = "User"

    user_ids: Annotated[list[str] | None, SuccessFactorsFilterCondition("userId")] = Field(
        default=None, description="User IDs (not login names), e.g. ['106020']."
    )
    usernames: Annotated[list[str] | None, SuccessFactorsFilterCondition("username")] = Field(
        default=None, description="Login names."
    )
    emails: Annotated[list[str] | None, SuccessFactorsFilterCondition("email")] = Field(
        default=None, description="Email addresses."
    )
    last_names: Annotated[list[str] | None, SuccessFactorsFilterCondition("lastName")] = Field(
        default=None, description="Exact last names."
    )
    departments: Annotated[list[str] | None, SuccessFactorsFilterCondition("department")] = Field(
        default=None, description="Departments."
    )
    include_inactive: bool = Field(default=False, description="Also return inactive (and pending) users.")

    def conditions(self) -> list[str]:
        """Return the OData conditions - with the status condition that includes inactive users if requested.

        Returns:
            list[str]:
                The conditions.

        """

        conditions = super().conditions()
        if self.include_inactive:
            conditions.append(_condition("status", ALL_USER_STATUSES))

        return conditions

    # end method definition


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_user_account().
class SuccessFactorsUserAccountResponseModel(SuccessFactorsResponseModel):
    """A SuccessFactors user account (entity UserAccount) - the login of a person."""

    username: str | None = Field(default=None, description="Login name, e.g. 'twalker'.")
    person_id_external: str | None = Field(default=None, description="External ID of the person, e.g. '82094'.")
    account_id: str | None = Field(default=None, description="ID of the account.")
    account_uuid: str | None = Field(default=None, description="UUID of the account.")
    account_status: str | None = Field(default=None, description="Status, e.g. 'ACTIVE'.")
    account_is_locked: str | None = Field(default=None, description="'TRUE' or 'FALSE'.")
    user_type: str | None = Field(default=None, description="Type, e.g. 'employee'.")
    email: str | None = Field(default=None, description="Email address.")
    default_locale: str | None = Field(default=None, description="Locale, e.g. 'en_US'.")
    time_zone: str | None = Field(default=None, description="Time zone, e.g. 'US/Eastern'.")
    created_date_time: ODataDateTime = Field(default=None, description="Creation time.")
    last_modified_date_time: ODataDateTime = Field(default=None, description="Last change.")


# The field definitions of SuccessFactors.update_user() (the changes are validated per field).
class SuccessFactorsUserModel(BaseModel):
    """Properties of a SuccessFactors user, used to validate the changes of SuccessFactors.update_user().

    Properties that are not modelled (e.g. custom fields "custom01") are passed on with their SuccessFactors name.

    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
    )

    password: str | None = Field(default=None, min_length=1, description="New password of the user.")
    email: str | None = Field(default=None, description="Email address.")
    first_name: str | None = Field(default=None, description="First name.")
    last_name: str | None = Field(default=None, description="Last name.")
    title: str | None = Field(default=None, description="Job title.")
    department: str | None = Field(default=None, description="Department.")
    division: str | None = Field(default=None, description="Division.")
    location: str | None = Field(default=None, description="Location.")
    status: str | None = Field(default=None, description="Status: 't' = active, 'f' = inactive.")
    default_locale: str | None = Field(default=None, description="Locale, e.g. 'en_US'.")
    time_zone: str | None = Field(default=None, description="Time zone, e.g. 'Europe/Berlin'.")

    @classmethod
    def to_successfactors_update(cls, changes: dict) -> dict:
        """Return the properties of a user update (MERGE), each validated with the definition of its field.

        Args:
            changes (dict):
                The properties to change - snake case or SuccessFactors names, e.g. {"email": "a@b.com"}.

        Returns:
            dict:
                The properties with their SuccessFactors names.

        Raises:
            ValueError:
                If a name is invalid, a property is given twice or a value is invalid
                (pydantic.ValidationError is a ValueError).

        """

        fields = {}
        for name, info in cls.model_fields.items():
            fields[name] = info
            fields[info.alias or name] = info

        properties = {}
        for key, value in changes.items():
            info = fields.get(key)
            if info is None:
                if not re.fullmatch(SUCCESSFACTORS_NAME_PATTERN, str(key)):
                    message = "Invalid property name -> '{}' for {}".format(key, cls.__name__)
                    raise ValueError(message)
                properties[key] = value
                continue
            alias = info.alias or key
            if alias in properties:
                message = "Property -> '{}' given twice, with the Python and the SuccessFactors name".format(alias)
                raise ValueError(message)
            adapter = TypeAdapter(info.rebuild_annotation())
            properties[alias] = adapter.dump_python(adapter.validate_python(value), mode="json")

        return properties

    # end method definition


# ---------------------------------------------------------------------------
# Countries
# ---------------------------------------------------------------------------


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_country() and get_countries().
class SuccessFactorsCountryResponseModel(SuccessFactorsResponseModel):
    """A country of the SuccessFactors foundation data (entity Country)."""

    code: str | None = Field(default=None, description="Three-letter code, e.g. 'USA'.")
    external_name: str | None = Field(
        default=None, alias="externalName_defaultValue", description="Name, e.g. 'United States'."
    )
    two_char_country_code: str | None = Field(default=None, description="Two-letter code, e.g. 'US'.")
    numeric_country_code: str | None = Field(default=None, description="Numeric code, e.g. '840'.")
    currency: str | None = Field(default=None, description="Currency, e.g. 'USD'.")
    status: str | None = Field(default=None, description="Status, e.g. 'A' (active).")
    effective_start_date: ODataDateTime = Field(default=None, description="Start of validity.")


# ---------------------------------------------------------------------------
# Employees (Employee Central person entities)
# ---------------------------------------------------------------------------


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_employees() for entity "PerPerson".
class SuccessFactorsPersonResponseModel(SuccessFactorsResponseModel):
    """A person of Employee Central (entity PerPerson)."""

    person_id_external: str | None = Field(default=None, description="External ID of the person, e.g. '109031'.")
    person_id: str | None = Field(default=None, description="Internal ID of the person, e.g. '771'.")
    per_person_uuid: str | None = Field(default=None, description="UUID of the person.")
    date_of_birth: ODataDateTime = Field(default=None, description="Date of birth.")
    country_of_birth: str | None = Field(default=None, description="Country of birth, e.g. 'RUS'.")
    region_of_birth: str | None = Field(default=None, description="Region of birth.")
    created_date_time: ODataDateTime = Field(default=None, description="Creation time.")
    last_modified_date_time: ODataDateTime = Field(default=None, description="Last change.")


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_employees() for entity "PerPersonal".
class SuccessFactorsPersonalResponseModel(SuccessFactorsResponseModel):
    """Personal information of a person of Employee Central (entity PerPersonal) - one record per period."""

    person_id_external: str | None = Field(default=None, description="External ID of the person.")
    start_date: ODataDate = Field(default=None, description="Start of the period.")
    end_date: ODataDate = Field(default=None, description="End of the period.")
    first_name: str | None = Field(default=None, description="First name.")
    middle_name: str | None = Field(default=None, description="Middle name.")
    last_name: str | None = Field(default=None, description="Last name.")
    preferred_name: str | None = Field(default=None, description="Preferred name.")
    gender: str | None = Field(default=None, description="Gender, e.g. 'F'.")
    nationality: str | None = Field(default=None, description="Nationality, e.g. 'USA'.")
    marital_status: str | None = Field(default=None, description="Marital status (picklist option ID).")
    salutation: str | None = Field(default=None, description="Salutation (picklist option ID).")


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_employees() for entity "PerEmail".
class SuccessFactorsEmailResponseModel(SuccessFactorsResponseModel):
    """An email address of a person of Employee Central (entity PerEmail)."""

    person_id_external: str | None = Field(default=None, description="External ID of the person.")
    email_type: str | None = Field(default=None, description="Type (picklist option ID), e.g. '8448' = business.")
    email_address: str | None = Field(default=None, description="The email address.")
    is_primary: bool | None = Field(default=None, description="Whether it is the primary address.")


# Inherits from SuccessFactorsResponseModel. Result of SuccessFactors.get_employees() for other entities.
class SuccessFactorsRecordResponseModel(SuccessFactorsResponseModel):
    """An entity of any other type - all properties are kept as they are (see get_field())."""


# Search criteria of SuccessFactors.get_employees() and iter_employees(). All given criteria must match.
class SuccessFactorsEmployeeQueryModel(SuccessFactorsQueryModel):
    """Query for Employee Central person entities (PerPerson, PerPersonal, PerEmail, ...)."""

    entity: SuccessFactorsName = Field(
        default="PerPerson", description="The entity set, e.g. 'PerPerson', 'PerPersonal', 'PerEmail', 'EmpJob'."
    )
    person_ids: Annotated[list[str] | None, SuccessFactorsFilterCondition("personIdExternal")] = Field(
        default=None, description="External IDs of the persons, e.g. ['109031']."
    )

# SuccessFactors

The `SuccessFactors` class is the client for the SAP SuccessFactors OData V2 API: users, user accounts,
Employee Central person entities (`PerPerson`, `PerPersonal`, `PerEmail`, ...) and countries. The entities are
typed with the [SuccessFactors models](successfactors-models.md).

## Reading

```python
from pyxecm_customizer.successfactors import SuccessFactors
from pyxecm_customizer.successfactors_models import SuccessFactorsEmployeeQueryModel, SuccessFactorsUserQueryModel

sf = SuccessFactors(base_url="https://<tenant>.successfactors.eu", as_url="https://<api-host>/odata/v2/", ...)

account = sf.get_user_account("twalker")            # SuccessFactorsUserAccountResponseModel | None
user = sf.get_user(account.person_id_external)      # SuccessFactorsUserResponseModel | None
users = sf.get_users(SuccessFactorsUserQueryModel(departments=["Sales"], include_inactive=True))
for record in sf.iter_employees(SuccessFactorsEmployeeQueryModel(entity="PerPersonal", person_ids=["82094"])):
    print(record.first_name, record.last_name)
```

The query models build the OData `$filter` (string values are quoted and escaped); `filters` adds conditions
for further properties, `fields` selects properties (`$select`) and `limit` caps the result. Iterators read
page by page and set `failed` if the iteration ended because of an error.

## Changing

`update_user(user_id, changes)` changes user properties (validated with `SuccessFactorsUserModel`) and
`update_user_email(user_id, email_address)` sets the business email of the person. Both return `True` or
`False`.

::: pyxecm_customizer.successfactors

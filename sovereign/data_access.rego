package sovereign.data_access

import future.keywords.in

default allow := false
default column_masks := null

admin { input.context.identity.groups[_] == "/datamesh-admin" }
member(root) { input.context.identity.groups[_] == root }
member(root) { startswith(input.context.identity.groups[_], concat("", [root, "/"])) }

catalog := input.action.resource.catalog.name
catalog := input.action.resource.schema.catalogName
catalog := input.action.resource.table.catalogName
catalog := input.action.resource.column.catalogName

protected_table(t) { t.catalogName == "postgres"; t.schemaName == "public"; t.tableName == "credit_card_transactions_combined" }
approved_regions := {"NA", "EU", "APAC"}
regions[r] { some r in approved_regions; input.context.identity.groups[_] == sprintf("/fraud/%s", [r]) }

allow { admin }
allow { input.action.operation in {"ExecuteQuery", "ShowCatalogs"}; member("/mortgage") }
allow { input.action.operation in {"ExecuteQuery", "ShowCatalogs"}; member("/fraud"); count(regions) > 0 }

# Preserve mortgage read-only permissions.
allow {
    catalog == "iceberg"
    member("/mortgage")
    input.action.operation in {"AccessCatalog", "FilterCatalogs", "ShowSchemas", "FilterSchemas", "ShowTables", "FilterTables", "ShowColumns", "FilterColumns", "SelectFromColumns", "GetRowFilters", "GetColumnMask", "AccessSchema", "AccessTable", "DescribeTable"}
}

# Fraud metadata access is limited to the approved catalog and schema.
allow {
    member("/fraud")
    count(regions) > 0
    input.action.resource.catalog.name == "postgres"
    input.action.operation in {"AccessCatalog", "FilterCatalogs", "ShowSchemas"}
}
allow {
    member("/fraud")
    count(regions) > 0
    input.action.resource.schema.catalogName == "postgres"
    input.action.resource.schema.schemaName == "public"
    input.action.operation in {"FilterSchemas", "ShowTables", "AccessSchema"}
}
allow {
    member("/fraud")
    count(regions) > 0
    protected_table(input.action.resource.table)
    input.action.operation in {"FilterTables", "ShowColumns", "FilterColumns", "SelectFromColumns", "GetRowFilters", "AccessTable", "DescribeTable"}
}
allow {
    member("/fraud")
    count(regions) > 0
    protected_table(input.action.resource.column)
    input.action.operation in {"FilterColumns", "GetColumnMask"}
}

row_filters[{"expression": "FALSE"}] {
    not admin
    protected_table(input.action.resource.table)
    count(regions) == 0
}
row_filters[{"expression": expr}] {
    not admin
    protected_table(input.action.resource.table)
    count(regions) > 0
    values := sort([sprintf("'%s'", [r]) | r := regions[_]])
    expr := sprintf("region IN (%s)", [concat(", ", values)])
}
column_masks := {"expression": "NULL"} {
    not admin
    protected_table(input.action.resource.column)
    input.action.resource.column.columnName in {"card_number", "customer_id"}
}

package sovereign.data_access

request(groups, op, resource) := {"context": {"identity": {"user": "admin", "groups": groups}}, "action": {"operation": op, "resource": resource}}
table_resource := {"table": {"catalogName": "postgres", "schemaName": "public", "tableName": "credit_card_transactions_combined"}}
test_admin_group { allow with input as request(["/datamesh-admin"], "DropTable", table_resource) }
test_username_not_admin { not allow with input as request([], "DropTable", table_resource) }
test_fraud_read { allow with input as request(["/fraud/NA"], "SelectFromColumns", table_resource) }
test_fraud_no_write { not allow with input as request(["/fraud/NA"], "InsertIntoTable", table_resource) }
test_mortgage_no_fraud { not allow with input as request(["/mortgage"], "SelectFromColumns", table_resource) }
test_prefix_collision { not allow with input as request(["/fraudulent"], "SelectFromColumns", table_resource) }
test_missing_region { row_filters == {{"expression": "FALSE"}} with input as request(["/fraud"], "GetRowFilters", table_resource) }
test_region { row_filters == {{"expression": "region IN ('NA')"}} with input as request(["/fraud/NA"], "GetRowFilters", table_resource) }

test_eu_region {
    row_filters == {{"expression": "region IN ('EU')"}}
    with input as request(["/fraud/EU"], "GetRowFilters", table_resource)
}

test_apac_region {
    row_filters == {{"expression": "region IN ('APAC')"}}
    with input as request(["/fraud/APAC"], "GetRowFilters", table_resource)
}

test_multiple_regions {
    row_filters == {{"expression": "region IN ('EU', 'NA')"}}
    with input as request(["/fraud/NA", "/fraud/EU"], "GetRowFilters", table_resource)
}

test_unapproved_region {
    row_filters == {{"expression": "FALSE"}}
    with input as request(["/fraud/US"], "GetRowFilters", table_resource)
}

test_admin_no_region_filter {
    count(row_filters) == 0
    with input as request(["/datamesh-admin"], "GetRowFilters", table_resource)
}

card_resource := {
    "column": {
        "table": {
            "catalogName": "postgres",
            "schemaName": "public",
            "tableName": "credit_card_transactions_combined"
        },
        "columnName": "card_number"
    }
}

test_fraud_card_mask {
    column_masks == {"expression": "NULL"}
    with input as request(["/fraud/NA"], "GetColumnMask", card_resource)
}

test_admin_card_no_mask {
    column_masks == null
    with input as request(["/datamesh-admin"], "GetColumnMask", card_resource)
}

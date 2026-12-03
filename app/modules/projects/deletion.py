from collections import defaultdict, deque
from typing import Any

from sqlalchemy import and_, delete, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.schema import Table

from app.database.session import Base
from app.models.entities import Project


def delete_project_data(db: Session, project_id: str) -> bool:
    metadata = Base.metadata
    project_table = metadata.tables[Project.__tablename__]
    project_row = db.execute(
        select(project_table).where(project_table.c.id == project_id)
    ).mappings().first()
    if project_row is None:
        return False

    rows_by_table: dict[Table, dict[tuple[Any, ...], dict[str, Any]]] = defaultdict(dict)
    pending_tables: deque[Table] = deque()
    queued_tables: set[Table] = set()

    def remember(table: Table, row: Any) -> None:
        primary_key = tuple(table.primary_key.columns)
        if not primary_key:
            raise RuntimeError(f"Cannot safely delete rows from {table.name}: no primary key")
        values = dict(row)
        key = tuple(values[column.name] for column in primary_key)
        if key not in rows_by_table[table]:
            rows_by_table[table][key] = values
            if table not in queued_tables:
                pending_tables.append(table)
                queued_tables.add(table)

    remember(project_table, project_row)
    for table in metadata.sorted_tables:
        project_column = table.c.get("project_id")
        if table is project_table or project_column is None:
            continue
        for row in db.execute(
            select(table).where(project_column == project_id)
        ).mappings():
            remember(table, row)

    def remember_linked_rows(table_name: str, column_name: str, values: set[str]) -> None:
        if not values:
            return
        table = metadata.tables[table_name]
        conditions = [table.c[column_name].in_(values)]
        project_column = table.c.get("project_id")
        if project_column is not None:
            conditions.append(
                or_(project_column == project_id, project_column.is_(None))
            )
        for row in db.execute(select(table).where(and_(*conditions))).mappings():
            remember(table, row)

    components_table = metadata.tables["software_components"]
    project_components = list(rows_by_table[components_table].values())
    component_ids = {
        row["sbom_id"] for row in project_components if row["sbom_id"] is not None
    }
    unique_component_ids = set()
    for component_id in component_ids:
        owners = db.execute(
            select(components_table.c.project_id).where(
                components_table.c.sbom_id == component_id
            )
        ).scalars()
        if all(owner == project_id for owner in owners):
            unique_component_ids.add(component_id)

    remember_linked_rows("license_reviews", "sbom_id", unique_component_ids)
    remember_linked_rows("software_vulnerabilities", "sbom_id", unique_component_ids)
    remember_linked_rows("vex_assessments", "component_id", unique_component_ids)

    bom_table = metadata.tables["bom_documents"]
    project_bom_ids = {
        row["bom_id"]
        for row in rows_by_table[bom_table].values()
        if row["bom_id"] is not None
    }
    remember_linked_rows("vex_assessments", "bom_id", project_bom_ids)

    foreign_keys_by_parent: dict[Table, list[tuple[Table, Any]]] = defaultdict(list)
    for child_table in metadata.tables.values():
        for foreign_key in child_table.foreign_keys:
            foreign_keys_by_parent[foreign_key.column.table].append(
                (child_table, foreign_key)
            )

    while pending_tables:
        parent_table = pending_tables.popleft()
        queued_tables.remove(parent_table)
        parent_rows = list(rows_by_table[parent_table].values())
        for child_table, foreign_key in foreign_keys_by_parent[parent_table]:
            parent_values = {
                row[foreign_key.column.name]
                for row in parent_rows
                if row[foreign_key.column.name] is not None
            }
            if not parent_values:
                continue
            for row in db.execute(
                select(child_table).where(
                    foreign_key.parent.in_(parent_values)
                )
            ).mappings():
                remember(child_table, row)

    for table in reversed(metadata.sorted_tables):
        primary_key = tuple(table.primary_key.columns)
        for key in rows_by_table.get(table, {}).keys():
            db.execute(
                delete(table).where(
                    and_(*(
                        column == value
                        for column, value in zip(primary_key, key)
                    ))
                )
            )

    return True

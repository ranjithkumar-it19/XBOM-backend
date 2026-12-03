from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.core.config import settings

connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True
)

def ensure_sqlite_schema():
    """Add missing model columns to an existing SQLite database without replacing rows."""
    if not str(engine.url).startswith("sqlite"):
        return

    dialect = engine.dialect
    with engine.begin() as connection:
        from sqlalchemy import inspect, text
        inspector = inspect(connection)
        existing_tables = set(inspector.get_table_names())

        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            existing_columns = {
                column["name"] for column in inspector.get_columns(table.name)
            }
            for column in table.columns:
                if column.name in existing_columns:
                    continue
                column_type = column.type.compile(dialect=dialect)
                nullable = "" if column.nullable else " NOT NULL"
                default = ""
                if column.default is not None and hasattr(column.default, "arg"):
                    arg = column.default.arg
                    if isinstance(arg, (str, int, float, bool)):
                        default = f" DEFAULT {arg!r}" if isinstance(arg, str) else f" DEFAULT {arg}"
                connection.execute(text(
                    f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {column_type}{nullable}{default}'
                ))

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

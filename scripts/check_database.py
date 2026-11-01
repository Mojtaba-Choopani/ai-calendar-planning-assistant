
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from app.infrastructure.database.database import engine
from app.infrastructure.database.models import User


def main() -> None:
    # Verify the connected database and its tables.
    with engine.connect() as connection:
        database_name = connection.exec_driver_sql(
            "SELECT current_database()"
        ).scalar_one()

        print(f"Connected database: {database_name}")

    inspector = inspect(engine)
    table_names = set(inspector.get_table_names(schema="public"))
    table_names.discard("alembic_version")

    print(f"Application tables found: {len(table_names)}")

    if len(table_names) != 18:
        raise RuntimeError(
            f"Expected 18 application tables, found {len(table_names)}"
        )

    # Execute a query through the SQLAlchemy ORM.
    with Session(engine) as session:
        user_id = session.scalar(
            select(User.id).limit(1)
        )

        if user_id is None:
            print("ORM query successful; users table is empty.")
        else:
            print(f"ORM query successful; found user ID: {user_id}")

    print("Database and ORM checks passed.")


if __name__ == "__main__":
    main()

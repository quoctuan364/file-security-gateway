"""CLI utility to provision API keys securely for operators."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.auth.service import AuthService
from app.core.config import settings
from app.database import Base, SessionLocal, engine


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision a new Gateway API Key")
    parser.add_argument("--principal", required=True, help="Tenant or user principal identifier")
    parser.add_argument("--name", required=True, help="Descriptive name for the API key")
    parser.add_argument("--admin", action="store_true", help="Grant administrative privileges")
    args = parser.parse_args()

    settings.setup_directories()
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        service = AuthService(db)
        key_record, raw_key = service.create_api_key(
            principal_id=args.principal,
            name=args.name,
            is_admin=args.admin,
        )
        print("\n=======================================================")
        print("API KEY PROVISIONED SUCCESSFULLY")
        print("=======================================================")
        print(f"Key ID:       {key_record.id}")
        print(f"Principal:    {key_record.principal_id}")
        print(f"Name:         {key_record.name}")
        print(f"Prefix:       {key_record.prefix}")
        print(f"Is Admin:     {key_record.is_admin}")
        print(f"Plaintext Key: {raw_key}")
        print("-------------------------------------------------------")
        print("IMPORTANT: Store this key securely. It cannot be recovered!")
        print("=======================================================\n")
    finally:
        db.close()


if __name__ == "__main__":
    main()
